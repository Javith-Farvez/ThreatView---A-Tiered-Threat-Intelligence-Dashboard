from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session, joinedload
from app.database.session import get_db
from app.models.domain import User, Alert, Threat
from app.schemas.alert import AlertOut, AlertsListOut
from app.api.auth import get_current_user

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=AlertsListOut)
def get_user_alerts(
    unread_only: bool = Query(False, description="Filter only unread alerts"),
    severity: Optional[str] = Query(None, description="Filter by alert severity (CRITICAL, HIGH, MEDIUM, LOW)"),
    skip: int = Query(0, ge=0, description="Offset pagination"),
    limit: int = Query(50, ge=1, le=100, description="Page limit"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Retrieves security alerts for the authenticated user with optional severity and unread filters.
    """
    query = (
        db.query(Alert)
        .options(joinedload(Alert.threat))
        .filter(Alert.user_id == current_user.id)
    )

    if unread_only:
        query = query.filter(Alert.is_read == False)
    if severity:
        query = query.filter(Alert.severity == severity.upper())

    total = query.count()
    unread_count = (
        db.query(Alert)
        .filter(Alert.user_id == current_user.id, Alert.is_read == False)
        .count()
    )

    items = query.order_by(Alert.created_at.desc()).offset(skip).limit(limit).all()

    return AlertsListOut(
        items=[AlertOut.model_validate(item) for item in items],
        total=total,
        unread_count=unread_count,
        skip=skip,
        limit=limit
    )
 


@router.put("/{alert_id}/read", response_model=AlertOut)
def mark_alert_as_read(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Marks a specific security alert as read for the current user.
    """
    alert = (
        db.query(Alert)
        .options(joinedload(Alert.threat))
        .filter(Alert.id == alert_id, Alert.user_id == current_user.id)
        .first()
    )
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert #{alert_id} not found."
        )

    alert.is_read = True
    db.commit()
    db.refresh(alert)
    return AlertOut.model_validate(alert)


@router.post("/read-all")
def mark_all_alerts_as_read(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Marks all unread security alerts as read for the current user.
    """
    db.query(Alert).filter(
         Alert.user_id == current_user.id,
        Alert.is_read == False
    ).update({"is_read": True}, synchronize_session=False)
    db.commit()

    return {"message": "All alerts marked as read."}
