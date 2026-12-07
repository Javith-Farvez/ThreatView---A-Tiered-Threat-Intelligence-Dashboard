import logging
import os
import socket
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import SessionLocal
from app.ingestors import AlienVaultOTXIngestor, PhishTankIngestor
from app.models.domain import SchedulerHeartbeat
from app.services.sync_lock import (
    acquire_distributed_lock,
    acquire_sync_all,
    release_distributed_lock,
    release_sync_all,
    renew_distributed_lock,
)

logger = logging.getLogger("threatview.scheduler")

scheduler = BackgroundScheduler()
SCHEDULER_LEADER_LOCK_KEY = "threatview_scheduler_leader"
SCHEDULER_WORKER_ID = f"{socket.gethostname()}:{os.getpid()}"
_holds_leader_lock = False


def record_scheduler_heartbeat(status_str: str = "running") -> None:
    now_utc = datetime.now(timezone.utc)
    try:
        with SessionLocal() as db:
            row = db.query(SchedulerHeartbeat).filter(SchedulerHeartbeat.worker_id == SCHEDULER_WORKER_ID).first()
            if row:
                row.last_heartbeat_at = now_utc
                row.interval_minutes = settings.INGESTION_INTERVAL_MINUTES
                row.status = status_str
            else:
                db.add(
                    SchedulerHeartbeat(
                        worker_id=SCHEDULER_WORKER_ID,
                        last_heartbeat_at=now_utc,
                        interval_minutes=settings.INGESTION_INTERVAL_MINUTES,
                        status=status_str,
                    )
                )
            db.commit()
    except Exception as exc:
        logger.debug(f"Could not update scheduler heartbeat: {exc}")


def is_scheduler_alive(db: Session, max_age_seconds: int = 120) -> bool:
    """Returns True if local APScheduler OR an external singleton scheduler worker heartbeat is active."""
    if scheduler.running:
        return True
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)
        recent = (
            db.query(SchedulerHeartbeat)
            .filter(
                SchedulerHeartbeat.status == "running",
                SchedulerHeartbeat.last_heartbeat_at >= cutoff,
            )
            .first()
        )
        return recent is not None
    except Exception:
        return False


def run_all_ingestion_jobs(triggered_by: str = "scheduler") -> List[Dict[str, Any]]:
    """
    Background job function executing threat feed ingestion across real active sources.
    Each feed executes in isolation so one failing feed does not affect others.
    Prevents overlapping concurrent synchronization runs across processes.
    """
    if not acquire_sync_all():
        logger.warning("CRON_JOB: Skipping overlapping ingestion run because another global sync is already active.")
        return [{"status": "in_progress", "error": "Synchronization job already running."}]

    logger.info("CRON_JOB: Starting automated background threat ingestion pipeline (Real Sources Only)...")
    ingestors = [
        AlienVaultOTXIngestor(),
        PhishTankIngestor(),
    ]

    results = []
    try:
        with SessionLocal() as db:
            for ingestor in ingestors:
                try:
                    report = ingestor.ingest(db, triggered_by=triggered_by)
                    results.append(report)
                except Exception as e:
                    logger.error(f"CRON_JOB Error running ingestor '{ingestor.source_name}': {e}")
                    results.append({
                        "source": ingestor.source_name,
                        "status": "error",
                        "error": str(e),
                    })
    finally:
        release_sync_all()

    logger.info(
        "CRON_JOB: Ingestion pipeline execution completed. "
        f"Sources={[{'source': r.get('source'), 'status': r.get('status'), 'health_status': r.get('health_status'), 'fetched': r.get('fetched', 0), 'inserted': r.get('inserted', 0), 'updated': r.get('updated', 0), 'duplicate': r.get('duplicate', 0), 'rejected': r.get('rejected', 0), 'unsupported': r.get('unsupported', 0)} for r in results]}"
    )
    return results


def start_scheduler(require_leader_lock: bool = True) -> bool:
    """
    Initializes and starts APScheduler only if this process wins the singleton leader lock.
    Returns True if scheduler was started, False if skipped/another leader holds the lock.
    """
    global _holds_leader_lock
    if scheduler.running:
        return True

    if require_leader_lock:
        if not acquire_distributed_lock(SCHEDULER_LEADER_LOCK_KEY, ttl_seconds=180, owner_id=SCHEDULER_WORKER_ID):
            logger.info(
                f"Scheduler leader lock already held by another worker; skipping scheduler startup in {SCHEDULER_WORKER_ID}."
            )
            return False
        _holds_leader_lock = True

    scheduler.add_job(
        run_all_ingestion_jobs,
        "interval",
        minutes=settings.INGESTION_INTERVAL_MINUTES,
        id="threat_ingestion_job",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    scheduler.start()
    record_scheduler_heartbeat("running")
    logger.info(
        f"APScheduler singleton started in {SCHEDULER_WORKER_ID} "
        f"(Interval: {settings.INGESTION_INTERVAL_MINUTES} minutes)"
    )
    return True


def maintain_scheduler_lease() -> None:
    """Renews leader lock TTL and heartbeat when running in dedicated scheduler worker."""
    if scheduler.running and _holds_leader_lock:
        renew_distributed_lock(SCHEDULER_LEADER_LOCK_KEY, ttl_seconds=180, owner_id=SCHEDULER_WORKER_ID)
        record_scheduler_heartbeat("running")


def shutdown_scheduler() -> None:
    """Gracefully shuts down the background scheduler and releases leader lock."""
    global _holds_leader_lock
    if scheduler.running:
        scheduler.shutdown(wait=False)
        logger.info(f"APScheduler shut down in {SCHEDULER_WORKER_ID}.")
    if _holds_leader_lock:
        record_scheduler_heartbeat("stopped")
        release_distributed_lock(SCHEDULER_LEADER_LOCK_KEY, owner_id=SCHEDULER_WORKER_ID)
        _holds_leader_lock = False
