from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.database.session import get_db
from app.services.scheduler import is_scheduler_alive
from app.models.domain import ThreatSource

router = APIRouter()


@router.get("/health")
def get_health(db: Session = Depends(get_db)):
    """
    Health check endpoint for ThreatView platform.
    Returns:
    {
      "api": "healthy",
      "database": "healthy",
      "scheduler": "healthy",
      "feeds": "healthy"
    }
    """
    api_status = "healthy"

    # Database health check
    try:
        db.execute(text("SELECT 1"))
        db_status = "healthy"
    except Exception:
        db_status = "degraded"

    # Scheduler health check (embedded or singleton worker heartbeat)
    try:
        scheduler_status = "healthy" if is_scheduler_alive(db) else "degraded"
    except Exception:
        scheduler_status = "degraded"

    # Feed sources health check
    try:
        failed_feeds_count = db.query(ThreatSource).filter(
            ThreatSource.enabled == True,
            ThreatSource.last_error.isnot(None),
            ThreatSource.last_error != ""
        ).count()
        feeds_status = "degraded" if failed_feeds_count > 0 else "healthy"
    except Exception:
        feeds_status = "degraded"

    return {
        "api": api_status,
        "database": db_status,
        "scheduler": scheduler_status,
        "feeds": feeds_status
    }
