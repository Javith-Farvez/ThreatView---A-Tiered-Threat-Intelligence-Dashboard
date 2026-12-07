from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_admin
from app.core.rate_limit import check_sync_rate_limit
from app.database.session import get_db
from app.models.domain import User, ThreatSource, FeedSyncLog
from app.schemas.feed import (
    FeedHealthListResponse,
    FeedHealthSummaryOut,
    FeedSyncLogOut,
    FeedSyncLogsPageOut,
)
from app.services.audit import create_audit_log
from app.services.feed_health import (
    get_feed_health_overview,
    get_ingestor_for_source_name,
    ensure_default_sources_registered,
)
from app.services.sync_lock import acquire_sync_all, release_sync_all

router = APIRouter(prefix="/feeds", tags=["feeds"])


@router.get("/health", response_model=FeedHealthListResponse)
def get_feeds_health(
    logs_limit: int = Query(5, ge=0, le=25, description="Recent sync logs per source"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Returns health telemetry for all integrated threat intelligence feed sources,
    including connection status, last success, next scheduled sync, indicators collected,
    failed requests, API response status, and ingestion duration.
    """
    return get_feed_health_overview(db, logs_per_source=logs_limit)


@router.get("/health/summary", response_model=FeedHealthSummaryOut)
def get_feeds_health_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns summary counts and schedule metadata across all threat intelligence feeds."""
    overview = get_feed_health_overview(db, logs_per_source=1)
    return overview.summary


@router.get("/{source_id}/logs", response_model=FeedSyncLogsPageOut)
def get_feed_sync_logs(
    source_id: int,
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns paginated synchronization history logs for a specific threat source."""
    source = db.query(ThreatSource).filter(ThreatSource.id == source_id).first()
    if not source:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ThreatSource with ID {source_id} not found",
        )

    base_query = db.query(FeedSyncLog).filter(FeedSyncLog.source_id == source_id)
    total = base_query.count()
    logs = (
        base_query.order_by(FeedSyncLog.started_at.desc(), FeedSyncLog.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return FeedSyncLogsPageOut(
        items=[FeedSyncLogOut.model_validate(l) for l in logs],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.post("/{source_id}/sync")
def manual_sync_feed(
    source_id: int,
    request: Request,
    _: None = Depends(check_sync_rate_limit),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Admin Endpoint: Manually triggers immediate synchronization for a specific feed source.
    Never returns fake success; reflects actual fetch/normalization outcome.
    """
    source = db.query(ThreatSource).filter(ThreatSource.id == source_id).first()
    if not source:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ThreatSource with ID {source_id} not found",
        )

    ingestor = get_ingestor_for_source_name(source.name)
    if not ingestor:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Feed source '{source.name}' does not have an active real-data connector.",
        )

    report = ingestor.ingest(db, triggered_by=f"admin:{current_user.email}")
    if report.get("status") == "in_progress":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=report.get("error") or f"Synchronization already in progress for '{source.name}'.",
        )

    client_ip: Optional[str] = request.client.host if request.client else None
    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="MANUAL_FEED_SYNC",
        details=f"Manual sync triggered for '{source.name}' (status={report.get('status')})",
        ip_address=client_ip,
    )

    overview = get_feed_health_overview(db, logs_per_source=5)
    updated_source = next((s for s in overview.sources if s.id == source_id), None)

    return {
        "message": f"Synchronization finished for '{source.name}' with status '{report.get('status')}'",
        "sync_report": report,
        "source": updated_source,
    }


@router.post("/sync-all")
def manual_sync_all_feeds(
    request: Request,
    _: None = Depends(check_sync_rate_limit),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Admin Endpoint: Manually triggers immediate synchronization for all enabled real feed sources.
    Prevents concurrent duplicate synchronization runs.
    """
    if not acquire_sync_all():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A feed synchronization job is already running. Please wait for completion.",
        )

    try:
        ensure_default_sources_registered(db)
        sources = db.query(ThreatSource).filter(ThreatSource.enabled == True).order_by(ThreatSource.id.asc()).all()

        reports = []
        for source in sources:
            ingestor = get_ingestor_for_source_name(source.name)
            if not ingestor:
                reports.append({
                    "source": source.name,
                    "status": "error",
                    "error": "No real-data connector available for this source.",
                })
                continue
            report = ingestor.ingest(db, triggered_by=f"admin:{current_user.email}")
            reports.append(report)

        client_ip: Optional[str] = request.client.host if request.client else None
        create_audit_log(
            db=db,
            user_id=current_user.id,
            action="MANUAL_FEED_SYNC_ALL",
            details=f"Manual sync-all triggered across {len(sources)} enabled feed(s)",
            ip_address=client_ip,
        )

        overview = get_feed_health_overview(db, logs_per_source=5)
        return {
            "message": f"Synchronization completed across {len(sources)} enabled source(s)",
            "reports": reports,
            "overview": overview,
        }
    finally:
        release_sync_all()

