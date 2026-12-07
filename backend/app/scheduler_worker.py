"""
Dedicated singleton background scheduler & one-shot ingestion runner for ThreatView.

Modes:
  1. Continuous singleton scheduler worker (server/Docker):
       python -m app.scheduler_worker
  2. One-shot feed synchronization (GitHub Actions / external cron):
       python -m app.scheduler_worker --once

Uses distributed leader election (`REDIS_URL` or `distributed_sync_locks`) and per-feed
locks so only one scheduled synchronization runs at a time, while preserving HTTP 429
cooldowns and never logging secrets or connection URIs.
"""
import argparse
import logging
import signal
import sys
import time
from typing import Any, Dict, List

import app.models  # noqa: F401 - register SQLAlchemy models
from app.core.config import settings
from app.database.session import Base, engine
from app.ingestors.base import redact_secrets
from app.services.scheduler import (
    SCHEDULER_LEADER_LOCK_KEY,
    SCHEDULER_WORKER_ID,
    maintain_scheduler_lease,
    record_scheduler_heartbeat,
    run_all_ingestion_jobs,
    shutdown_scheduler,
    start_scheduler,
)
from app.services.sync_lock import acquire_distributed_lock, release_distributed_lock

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("threatview.scheduler_worker")

_stop_requested = False


def _handle_signal(signum, _frame):
    global _stop_requested
    logger.info(f"Received signal {signum}; shutting down singleton scheduler worker...")
    _stop_requested = True


def _summarize_one_shot(results: List[Dict[str, Any]]) -> int:
    """
    Evaluates one-shot ingestion results, logs sanitized telemetry, and returns:
      - 0 when feeds succeed, are skipped due to active lock, or are in controlled HTTP 429 cooldown
      - 1 when an upstream/pipeline error or unconfigured source failure occurs
    """
    if not results:
        logger.error("ONE_SHOT_SYNC: No feed reports produced.")
        return 1

    if any(r.get("status") == "in_progress" for r in results):
        logger.warning(
            "ONE_SHOT_SYNC [CONTROLLED SKIP]: Synchronization already in progress under distributed lock."
        )
        return 0

    has_error = False
    has_unconfigured = False
    cooldown_sources: List[str] = []
    ok_sources: List[str] = []

    for rep in results:
        src = str(rep.get("source") or "Unknown")
        st = str(rep.get("status") or "error")
        health = str(rep.get("health_status") or "Unknown")
        qual = str(rep.get("quality_status") or "Unknown")
        err_clean = redact_secrets(str(rep.get("error") or "")) if rep.get("error") else None

        logger.info(
            "ONE_SHOT_SYNC source=%s status=%s health=%s quality=%s "
            "fetched=%s inserted=%s updated=%s duplicate=%s rejected=%s unsupported=%s api_status=%s%s",
            src,
            st,
            health,
            qual,
            rep.get("fetched", 0),
            rep.get("inserted", 0),
            rep.get("updated", 0),
            rep.get("duplicate", 0),
            rep.get("rejected", 0),
            rep.get("unsupported", 0),
            rep.get("api_status"),
            f" note={err_clean}" if err_clean else "",
        )

        if st == "rate_limited":
            cooldown_sources.append(src)
        elif st in ("success", "degraded"):
            ok_sources.append(src)
        elif st == "not_configured":
            has_unconfigured = True
        else:
            has_error = True

    if cooldown_sources:
        logger.info(
            "ONE_SHOT_SYNC [CONTROLLED COOLDOWN]: Preserved HTTP 429 rate-limit cooldown for %s.",
            ", ".join(cooldown_sources),
        )

    if has_error:
        logger.error("ONE_SHOT_SYNC FAILED: One or more threat feeds reported an error.")
        return 1

    if has_unconfigured:
        logger.error("ONE_SHOT_SYNC FAILED: Required threat feed credentials are not configured.")
        return 1

    logger.info(
        "ONE_SHOT_SYNC COMPLETED cleanly (ok=%s, cooldown=%s).",
        len(ok_sources),
        len(cooldown_sources),
    )
    return 0


def run_once(triggered_by: str = "github-actions") -> int:
    """Executes exactly one synchronized ingestion cycle under distributed locks and exits cleanly."""
    Base.metadata.create_all(bind=engine)

    acquired = acquire_distributed_lock(
        SCHEDULER_LEADER_LOCK_KEY,
        ttl_seconds=1800,
        owner_id=SCHEDULER_WORKER_ID,
    )
    if not acquired:
        logger.warning(
            "ONE_SHOT_SYNC [CONTROLLED SKIP]: Another scheduler/sync leader holds '%s'.",
            SCHEDULER_LEADER_LOCK_KEY,
        )
        return 0

    try:
        record_scheduler_heartbeat("running_once")
        results = run_all_ingestion_jobs(triggered_by=triggered_by)
        exit_code = _summarize_one_shot(results)
        record_scheduler_heartbeat("idle_once")
        return exit_code
    finally:
        release_distributed_lock(SCHEDULER_LEADER_LOCK_KEY, owner_id=SCHEDULER_WORKER_ID)


def run_daemon() -> int:
    """Runs continuous singleton APScheduler daemon."""
    Base.metadata.create_all(bind=engine)
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    started = start_scheduler(require_leader_lock=True)
    if not started:
        logger.error("Another ThreatView scheduler instance is already active. Exiting.")
        return 1

    logger.info(
        f"Singleton scheduler worker active (interval={settings.INGESTION_INTERVAL_MINUTES}m). "
        "API servers run decoupled."
    )
    try:
        while not _stop_requested:
            time.sleep(30)
            maintain_scheduler_lease()
    finally:
        shutdown_scheduler()

    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ThreatView singleton threat feed scheduler worker."
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Execute one complete feed synchronization cycle and exit cleanly.",
    )
    parser.add_argument(
        "--triggered-by",
        default=None,
        help="Attribution label persisted in FeedSyncLog.triggered_by.",
    )
    args = parser.parse_args(argv)

    if args.once:
        trigger = args.triggered_by or "github-actions"
        return run_once(triggered_by=trigger)
    return run_daemon()


if __name__ == "__main__":
    raise SystemExit(main())
