from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from app.api.deps import require_admin
from app.database.session import get_db
from app.models.domain import AuditLog, User
from app.schemas.audit import AuditLogItemOut, AuditLogPageOut

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=AuditLogPageOut)
def list_audit_logs(
    action: Optional[str] = Query(None, description="Filter by action name"),
    status: Optional[str] = Query(None, description="Filter by status (SUCCESS, FAILURE, ERROR)"),
    user_id: Optional[int] = Query(None, description="Filter by user ID"),
    search: Optional[str] = Query(None, max_length=255, description="Search details, action, or user email"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Admin Endpoint: Returns full security audit trail records.
    Only administrators can access.
    Passes through strictly sanitized logs (no passwords, tokens, or API keys).
    """
    base_query = db.query(AuditLog).options(joinedload(AuditLog.user))

    if action and action.strip().upper() != "ALL":
        base_query = base_query.filter(AuditLog.action == action.strip().upper())

    if status and status.strip().upper() != "ALL":
        base_query = base_query.filter(AuditLog.status == status.strip().upper())

    if user_id is not None:
        base_query = base_query.filter(AuditLog.user_id == user_id)

    if search and search.strip():
        term = f"%{search.strip()}%"
        base_query = base_query.outerjoin(AuditLog.user).filter(
            or_(
                AuditLog.action.ilike(term),
                AuditLog.details.ilike(term),
                AuditLog.ip_address.ilike(term),
                User.email.ilike(term),
                User.name.ilike(term),
            )
        )

    total = base_query.count()
    success_c = db.query(AuditLog).filter(AuditLog.status == "SUCCESS").count()
    failure_c = db.query(AuditLog).filter(AuditLog.status.in_(["FAILURE", "ERROR"])).count()

    raw_actions = db.query(AuditLog.action).distinct().all()
    unique_actions = sorted([r[0] for r in raw_actions if r[0]])

    logs = (
        base_query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    items = [
        AuditLogItemOut(
            id=l.id,
            user_id=l.user_id,
            user_name=l.user.name if l.user else None,
            user_email=l.user.email if l.user else None,
            user_role=l.user.role if l.user else None,
            action=l.action,
            details=l.details,
            ip_address=l.ip_address,
            status=l.status or "SUCCESS",
            created_at=l.created_at,
        )
        for l in logs
    ]

    return AuditLogPageOut(
        items=items,
        total=total,
        success_count=success_c,
        failure_count=failure_c,
        unique_actions=unique_actions,
        skip=skip,
        limit=limit,
    )

