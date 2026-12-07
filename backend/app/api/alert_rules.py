from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.domain import Alert, AlertRule, User
from app.schemas.alert_rule import (
    AlertRuleCreate,
    AlertRuleHistoryItemOut,
    AlertRuleHistoryPageOut,
    AlertRuleListOut,
    AlertRuleOut,
    AlertRuleUpdate,
)
from app.services.audit import create_audit_log

router = APIRouter(prefix="/alert-rules", tags=["alert-rules"])

VALID_SEVERITIES = {"ANY", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_THREAT_TYPES = {
    "ANY",
    "MALWARE",
    "RANSOMWARE",
    "PHISHING",
    "BOTNET",
    "TROJAN",
    "SPYWARE",
    "EXPLOIT",
    "SUSPICIOUS",
}


def _normalize_optional_enum(val: Optional[str], allowed: set[str], field_name: str) -> Optional[str]:
    if val is None or not val.strip():
        return None
    upper = val.strip().upper()
    if upper not in allowed:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid {field_name} '{val}'. Allowed: {sorted(allowed)}",
        )
    return None if upper == "ANY" else upper


@router.get("", response_model=AlertRuleListOut)
def list_alert_rules(
    enabled: Optional[bool] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Lists custom alert rules owned by the authenticated user."""
    query = db.query(AlertRule).filter(AlertRule.user_id == current_user.id)
    if enabled is not None:
        query = query.filter(AlertRule.enabled == enabled)

    total = query.count()
    items = (
        query.order_by(AlertRule.created_at.desc(), AlertRule.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    return AlertRuleListOut(
        items=[AlertRuleOut.model_validate(r) for r in items],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.get("/history", response_model=AlertRuleHistoryPageOut)
def get_alert_rule_history(
    rule_id: Optional[int] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns triggered alert history for the user's custom alert rules."""
    query = (
        db.query(Alert)
        .options(joinedload(Alert.threat), joinedload(Alert.rule))
        .filter(Alert.user_id == current_user.id, Alert.rule_id.isnot(None))
    )
    if rule_id is not None:
        query = query.filter(Alert.rule_id == rule_id)

    total = query.count()
    alerts = (
        query.order_by(Alert.created_at.desc(), Alert.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    items = [
        AlertRuleHistoryItemOut(
            id=a.id,
            rule_id=a.rule_id,
            rule_name=a.rule.name if a.rule else None,
            threat_id=a.threat_id,
            indicator=a.threat.indicator if a.threat else None,
            alert_type=a.alert_type,
            title=a.title,
            message=a.message,
            severity=a.severity,
            is_read=a.is_read,
            created_at=a.created_at,
        )
        for a in alerts
    ]
    return AlertRuleHistoryPageOut(items=items, total=total, skip=skip, limit=limit)


@router.post("", response_model=AlertRuleOut, status_code=status.HTTP_201_CREATED)
def create_alert_rule(
    payload: AlertRuleCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Creates a new user-specific custom alert rule."""
    sev = _normalize_optional_enum(payload.severity, VALID_SEVERITIES, "severity")
    ttype = _normalize_optional_enum(payload.threat_type, VALID_THREAT_TYPES, "threat_type")

    rule = AlertRule(
        user_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description.strip() if payload.description else None,
        condition_type=payload.condition_type,
        severity=sev,
        threat_type=ttype,
        min_sources=payload.min_sources,
        notification_preference=payload.notification_preference,
        enabled=payload.enabled,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="ALERT_RULE_CREATED",
        details=f"Created alert rule '{rule.name}' ({rule.condition_type})",
        ip_address=request.client.host if request.client else None,
    )

    return AlertRuleOut.model_validate(rule)


@router.put("/{rule_id}", response_model=AlertRuleOut)
def update_alert_rule(
    rule_id: int,
    payload: AlertRuleUpdate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Updates an existing custom alert rule owned by the authenticated user."""
    rule = (
        db.query(AlertRule)
        .filter(AlertRule.id == rule_id, AlertRule.user_id == current_user.id)
        .first()
    )
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert rule #{rule_id} not found.",
        )

    if payload.name is not None:
        rule.name = payload.name.strip()
    if payload.description is not None:
        rule.description = payload.description.strip() or None
    if payload.condition_type is not None:
        rule.condition_type = payload.condition_type
    if payload.severity is not None:
        rule.severity = _normalize_optional_enum(payload.severity, VALID_SEVERITIES, "severity")
    if payload.threat_type is not None:
        rule.threat_type = _normalize_optional_enum(payload.threat_type, VALID_THREAT_TYPES, "threat_type")
    if payload.min_sources is not None:
        rule.min_sources = payload.min_sources
    if payload.notification_preference is not None:
        rule.notification_preference = payload.notification_preference
    if payload.enabled is not None:
        rule.enabled = payload.enabled

    db.commit()
    db.refresh(rule)

    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="ALERT_RULE_UPDATED",
        details=f"Updated alert rule #{rule.id} '{rule.name}' (enabled={rule.enabled})",
        ip_address=request.client.host if request.client else None,
    )

    return AlertRuleOut.model_validate(rule)


@router.patch("/{rule_id}/toggle", response_model=AlertRuleOut)
def toggle_alert_rule(
    rule_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Toggles enabled/disabled state of a user's custom alert rule."""
    rule = (
        db.query(AlertRule)
        .filter(AlertRule.id == rule_id, AlertRule.user_id == current_user.id)
        .first()
    )
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert rule #{rule_id} not found.",
        )

    rule.enabled = not rule.enabled
    db.commit()
    db.refresh(rule)

    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="ALERT_RULE_TOGGLED",
        details=f"{'Enabled' if rule.enabled else 'Disabled'} alert rule #{rule.id} '{rule.name}'",
        ip_address=request.client.host if request.client else None,
    )

    return AlertRuleOut.model_validate(rule)


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_alert_rule(
    rule_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Deletes a custom alert rule owned by the authenticated user."""
    rule = (
        db.query(AlertRule)
        .filter(AlertRule.id == rule_id, AlertRule.user_id == current_user.id)
        .first()
    )
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert rule #{rule_id} not found.",
        )

    rule_name = rule.name
    db.delete(rule)
    db.commit()

    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="ALERT_RULE_DELETED",
        details=f"Deleted alert rule #{rule_id} '{rule_name}'",
        ip_address=request.client.host if request.client else None,
    )
    return None

