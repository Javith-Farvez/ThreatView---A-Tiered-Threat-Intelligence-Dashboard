import logging
from typing import List, Dict, Any
from apscheduler.schedulers.background import BackgroundScheduler
from app.core.config import settings
from app.database.session import SessionLocal
from app.ingestors import (
    DemoFeedIngestor,
    PhishTankIngestor,
    AlienVaultOTXIngestor,
)

logger = logging.getLogger("threatview.scheduler")

scheduler = BackgroundScheduler()


def run_all_ingestion_jobs() -> List[Dict[str, Any]]:
    """
    Background job function executing threat feed ingestion across all active sources.
    Each feed executes in isolation so one failing feed does not affect others.
    Never logs secrets or passwords.
    """
    logger.info("CRON_JOB: Starting automated background threat ingestion pipeline...")
    ingestors = [
        DemoFeedIngestor(),
        PhishTankIngestor(),
        AlienVaultOTXIngestor(),
    ]

    results = []
    with SessionLocal() as db:
        for ingestor in ingestors:
            try:
                report = ingestor.ingest(db)
                results.append(report)
            except Exception as e:
                logger.error(f"CRON_JOB Error running ingestor '{ingestor.source_name}': {e}")
                results.append({
                    "source": ingestor.source_name,
                    "status": "error",
                    "error": str(e)
                })

    logger.info(f"CRON_JOB: Ingestion pipeline execution completed. Summary: {results}")
    return results


def start_scheduler():
    """
    Initializes and starts the APScheduler background scheduler.
    """
    if not scheduler.running:
        scheduler.add_job(
            run_all_ingestion_jobs,
            'interval',
            minutes=settings.INGESTION_INTERVAL_MINUTES,
            id='threat_ingestion_job',
            replace_existing=True
        )
        scheduler.start()
        logger.info(f"APScheduler background job started (Interval: {settings.INGESTION_INTERVAL_MINUTES} minutes)")


def shutdown_scheduler():
    """
    Gracefully shuts down the background scheduler.
    """
    if scheduler.running:
        scheduler.shutdown(wait=False)
        logger.info("APScheduler background job shut down.")
