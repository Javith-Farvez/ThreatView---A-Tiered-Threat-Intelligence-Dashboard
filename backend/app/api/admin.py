from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session
from sqlalchemy import func, or_
from app.database.session import get_db
from app.models.domain import User, Threat, ThreatSource, ThreatSourceMapping, UserPlan
from app.schemas.auth import UserOut
from app.schemas.admin import (
    AdminDashboardOut,
    AdminSourceDetailOut,
    SourceStatusUpdate,
    UserPlanUpdate,
    UserStatusUpdate,
)
from app.api.deps import require_admin
from app.core.rate_limit import check_sync_rate_limit
from app.services.audit import create_audit_log
from app.services.feed_health import (
    compute_source_health,
    ensure_default_sources_registered,
    get_ingestor_for_source_name,
)
from app.models.domain import FeedSyncLog

router = APIRouter(prefix="/admin", tags=["admin"])


# ==================================================
# 1. ADMIN DASHBOARD STATS
# ==================================================
@router.get("/dashboard", response_model=AdminDashboardOut)
@router.get("/stats", response_model=AdminDashboardOut)
def get_admin_dashboard_stats(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Returns high-level administrative telemetry:
    - Total users
    - Free users
    - Pro users
    - Total threats
    - Threats today
    - Active feeds
    - Failed feeds
    - Last successful ingestion
    """
    total_users = db.query(func.count(User.id)).scalar() or 0
    free_users = db.query(func.count(User.id)).filter(User.plan == UserPlan.FREE.value).scalar() or 0
    pro_users = db.query(func.count(User.id)).filter(User.plan == UserPlan.PRO.value).scalar() or 0

    total_threats = db.query(func.count(Threat.id)).scalar() or 0
    
    now_utc = datetime.now(timezone.utc)
    start_of_today = datetime(now_utc.year, now_utc.month, now_utc.day, tzinfo=timezone.utc)
    threats_today = db.query(func.count(Threat.id)).filter(Threat.created_at >= start_of_today).scalar() or 0

    active_feeds = db.query(func.count(ThreatSource.id)).filter(ThreatSource.enabled == True).scalar() or 0
    failed_feeds = db.query(func.count(ThreatSource.id)).filter(
        ThreatSource.enabled == True,
        ThreatSource.last_error.isnot(None),
        ThreatSource.last_error != ""
    ).scalar() or 0

    last_successful_ingestion = db.query(func.max(ThreatSource.last_success_at)).scalar()

    return AdminDashboardOut(
        total_users=total_users,
        free_users=free_users,
        pro_users=pro_users,
        total_threats=total_threats,
        threats_today=threats_today,
        active_feeds=active_feeds,
        failed_feeds=failed_feeds,
        last_successful_ingestion=last_successful_ingestion,
    )


# ==================================================
# 2. USER MANAGEMENT
# ==================================================
@router.get("/users", response_model=List[UserOut])
def list_admin_users(
    search: Optional[str] = Query(None, description="Search users by name or email"),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Admin Endpoint: Returns list of registered ThreatView users.
    Allows searching by name or email.
    Plaintext passwords are never exposed.
    """
    query = db.query(User)
    if search and search.strip():
        term = f"%{search.strip()}%"
        query = query.filter(or_(User.name.ilike(term), User.email.ilike(term)))
    
    users = query.order_by(User.id.asc()).all()
    return [UserOut.model_validate(u) for u in users]


@router.get("/users/{user_id}", response_model=UserOut)
def get_admin_user_detail(
    user_id: int,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Admin Endpoint: Returns details of a specific user.
    Plaintext passwords are never exposed.
    """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found"
        )
    return UserOut.model_validate(user)


@router.put("/users/{user_id}/plan", response_model=UserOut)
def update_user_plan(
    user_id: int,
    payload: UserPlanUpdate,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Admin Endpoint: Upgrade or downgrade a user's subscription plan (FREE / PRO).
    """
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found"
        )
    
    old_plan = target_user.plan
    target_user.plan = payload.plan.value if hasattr(payload.plan, 'value') else str(payload.plan)
    db.commit()
    db.refresh(target_user)

    create_audit_log(
        db=db,
        action="USER_PLAN_UPDATED",
        user_id=current_user.id,
        details=f"Admin changed plan for user #{target_user.id} ({target_user.email}) from {old_plan} to {target_user.plan}",
        ip_address=request.client.host if request.client else None,
        status="SUCCESS",
    )
    return UserOut.model_validate(target_user)


@router.put("/users/{user_id}/status", response_model=UserOut)
def update_user_status(
    user_id: int,
    payload: UserStatusUpdate,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Admin Endpoint: Activate or deactivate a user account.
    """
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found"
        )
    
    target_user.is_active = payload.is_active
    db.commit()
    db.refresh(target_user)

    create_audit_log(
        db=db,
        action="USER_STATUS_UPDATED",
        user_id=current_user.id,
        details=f"Admin set account status for user #{target_user.id} ({target_user.email}) to {'ACTIVE' if target_user.is_active else 'INACTIVE'}",
        ip_address=request.client.host if request.client else None,
        status="SUCCESS",
    )
    return UserOut.model_validate(target_user)


# ==================================================
# 3. THREAT SOURCE MANAGEMENT
# ==================================================
@router.get("/sources", response_model=List[AdminSourceDetailOut])
def get_admin_threat_sources(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Admin Endpoint: Retrieves detailed threat feed source telemetry:
    source name, enabled status, computed status (Connected, Failed, Not Configured, Rate Limited, Degraded),
    last sync, last success, last error, records count.
    """
    ensure_default_sources_registered(db)
    sources = db.query(ThreatSource).order_by(ThreatSource.id.asc()).all()

    # Pre-fetch record counts per source
    source_record_counts = dict(
        db.query(ThreatSourceMapping.source_id, func.count(ThreatSourceMapping.id))
        .group_by(ThreatSourceMapping.source_id)
        .all()
    )

    results = []
    for s in sources:
        ingestor = get_ingestor_for_source_name(s.name)
        configured = ingestor.is_configured() if ingestor else False
        latest_log = (
            db.query(FeedSyncLog)
            .filter(FeedSyncLog.source_id == s.id)
            .order_by(FeedSyncLog.started_at.desc(), FeedSyncLog.id.desc())
            .first()
        )
        computed_status, _ = compute_source_health(s, configured, latest_log)

        rec_count = source_record_counts.get(s.id, 0)

        results.append(AdminSourceDetailOut(
            id=s.id,
            name=s.name,
            source_type=s.source_type,
            api_url=s.api_url,
            enabled=s.enabled,
            status=computed_status,
            last_sync=s.last_sync_at,
            last_success=s.last_success_at,
            last_error=s.last_error,
            records=rec_count,
            created_at=s.created_at
        ))

    return results


@router.put("/sources/{source_id}/status", response_model=AdminSourceDetailOut)
def update_threat_source_status(
    source_id: int,
    payload: SourceStatusUpdate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Admin Endpoint: Enable or Disable a threat intelligence source.
    """
    source = db.query(ThreatSource).filter(ThreatSource.id == source_id).first()
    if not source:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ThreatSource with ID {source_id} not found"
        )

    source.enabled = payload.enabled
    db.commit()
    db.refresh(source)

    rec_count = db.query(func.count(ThreatSourceMapping.id)).filter(ThreatSourceMapping.source_id == source.id).scalar() or 0
    ingestor = get_ingestor_for_source_name(source.name)
    configured = ingestor.is_configured() if ingestor else False
    latest_log = (
        db.query(FeedSyncLog)
        .filter(FeedSyncLog.source_id == source.id)
        .order_by(FeedSyncLog.started_at.desc(), FeedSyncLog.id.desc())
        .first()
    )
    computed_status, _ = compute_source_health(source, configured, latest_log)

    return AdminSourceDetailOut(
        id=source.id,
        name=source.name,
        source_type=source.source_type,
        api_url=source.api_url,
        enabled=source.enabled,
        status=computed_status,
        last_sync=source.last_sync_at,
        last_success=source.last_success_at,
        last_error=source.last_error,
        records=rec_count,
        created_at=source.created_at
    )


@router.post("/sources/{source_id}/sync")
def manual_trigger_source_sync(
    source_id: int,
    request: Request,
    _: None = Depends(check_sync_rate_limit),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Admin Endpoint: Allows an administrator to manually trigger an immediate feed synchronization
    for a specific ThreatSource ID using real threat intelligence feeds only.
    Requires ADMIN role authorization.
    """
    source = db.query(ThreatSource).filter(ThreatSource.id == source_id).first()
    if not source:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ThreatSource with ID {source_id} not found"
        )

    ingestor = get_ingestor_for_source_name(source.name)
    if not ingestor:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Source '{source.name}' has no real threat feed connector configured."
        )

    report = ingestor.ingest(db, triggered_by=f"admin:{current_user.email}")
    if report.get("status") == "in_progress":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=report.get("error") or f"Synchronization already in progress for '{source.name}'.",
        )

    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="MANUAL_FEED_SYNC",
        details=f"Manual sync triggered for '{source.name}' (status={report.get('status')})",
        ip_address=request.client.host if request and request.client else None,
        status="SUCCESS" if report.get("status") in ["success", "degraded"] else "FAILURE",
    )
    return {
        "message": f"Manual synchronization finished for source '{source.name}' (status={report.get('status')})",
        "sync_report": report
    }
