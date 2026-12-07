from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.domain import (
    Investigation,
    InvestigationActivity,
    InvestigationIndicator,
    InvestigationNote,
    InvestigationStatus,
    Threat,
    ThreatEvent,
    User,
    UserRole,
)
from app.schemas.investigation import (
    AnalystSummaryOut,
    InvestigationActivityOut,
    InvestigationCreate,
    InvestigationDetailOut,
    InvestigationListOut,
    InvestigationNoteCreate,
    InvestigationNoteOut,
    InvestigationSummaryOut,
    InvestigationUpdate,
    LinkIndicatorsPayload,
    LinkedThreatOut,
)
from app.services.audit import create_audit_log

router = APIRouter(prefix="/investigations", tags=["investigations"])


def _ensure_authorized(inv: Investigation, current_user: User) -> None:
    """
    Only ADMINs, the creator, or the assigned analyst may access or update an investigation.
    """
    if current_user.role == UserRole.ADMIN.value:
        return
    if inv.created_by_id == current_user.id or inv.assigned_to_id == current_user.id:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="You are not authorized to access or modify this investigation.",
    )


def _to_summary(inv: Investigation) -> InvestigationSummaryOut:
    return InvestigationSummaryOut(
        id=inv.id,
        case_number=inv.case_number,
        title=inv.title,
        description=inv.description,
        status=inv.status,
        severity=inv.severity,
        created_by_id=inv.created_by_id,
        created_by_name=inv.created_by.name if inv.created_by else None,
        assigned_to_id=inv.assigned_to_id,
        assigned_analyst_name=inv.assigned_to.name if inv.assigned_to else None,
        linked_indicators_count=len(inv.indicator_links or []),
        notes_count=len(inv.notes or []),
        created_at=inv.created_at,
        updated_at=inv.updated_at,
    )


def _to_detail(inv: Investigation) -> InvestigationDetailOut:
    summary = _to_summary(inv)
    linked = [
        LinkedThreatOut(
            id=link.threat.id,
            indicator=link.threat.indicator,
            indicator_type=link.threat.indicator_type,
            threat_type=link.threat.threat_type,
            severity=link.threat.severity,
            risk_score=link.threat.risk_score,
            linked_at=link.created_at,
        )
        for link in (inv.indicator_links or [])
        if link.threat is not None
    ]
    notes = [
        InvestigationNoteOut(
            id=n.id,
            investigation_id=n.investigation_id,
            author_id=n.author_id,
            author_name=n.author.name if n.author else None,
            content=n.content,
            created_at=n.created_at,
        )
        for n in (inv.notes or [])
    ]
    activities = [
        InvestigationActivityOut(
            id=a.id,
            investigation_id=a.investigation_id,
            actor_id=a.actor_id,
            actor_name=a.actor.name if a.actor else None,
            action=a.action,
            details=a.details,
            created_at=a.created_at,
        )
        for a in (inv.activities or [])
    ]
    return InvestigationDetailOut(
        **summary.model_dump(),
        linked_indicators=linked,
        notes=notes,
        activities=activities,
    )


def _load_investigation(db: Session, investigation_id: int) -> Investigation:
    inv = (
        db.query(Investigation)
        .options(
            joinedload(Investigation.created_by),
            joinedload(Investigation.assigned_to),
            joinedload(Investigation.indicator_links).joinedload(InvestigationIndicator.threat),
            joinedload(Investigation.notes).joinedload(InvestigationNote.author),
            joinedload(Investigation.activities).joinedload(InvestigationActivity.actor),
        )
        .filter(Investigation.id == investigation_id)
        .first()
    )
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation #{investigation_id} not found.",
        )
    return inv


@router.get("/analysts", response_model=List[AnalystSummaryOut])
def list_assignable_analysts(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns active users who can be assigned to investigations."""
    users = db.query(User).filter(User.is_active == True).order_by(User.name.asc()).all()
    return [AnalystSummaryOut.model_validate(u) for u in users]


@router.get("", response_model=InvestigationListOut)
def list_investigations(
    status_filter: Optional[str] = Query(None, alias="status"),
    search: Optional[str] = Query(None, max_length=255),
    assigned_to_me: bool = Query(False),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Lists investigations the authenticated user is authorized to view.
    Admins see all; non-admins see investigations they created or are assigned to.
    """
    base_query = db.query(Investigation).options(
        joinedload(Investigation.created_by),
        joinedload(Investigation.assigned_to),
        joinedload(Investigation.indicator_links),
        joinedload(Investigation.notes),
    )

    if current_user.role != UserRole.ADMIN.value:
        base_query = base_query.filter(
            or_(
                Investigation.created_by_id == current_user.id,
                Investigation.assigned_to_id == current_user.id,
            )
        )

    if assigned_to_me:
        base_query = base_query.filter(Investigation.assigned_to_id == current_user.id)

    all_authorized = base_query.all()
    open_c = sum(1 for i in all_authorized if i.status == InvestigationStatus.OPEN.value)
    prog_c = sum(1 for i in all_authorized if i.status == InvestigationStatus.IN_PROGRESS.value)
    rev_c = sum(1 for i in all_authorized if i.status == InvestigationStatus.UNDER_REVIEW.value)
    res_c = sum(1 for i in all_authorized if i.status == InvestigationStatus.RESOLVED.value)
    cls_c = sum(1 for i in all_authorized if i.status == InvestigationStatus.CLOSED.value)

    filtered = all_authorized
    if status_filter and status_filter.strip().upper() != "ALL":
        sf = status_filter.strip().lower()
        filtered = [i for i in filtered if i.status.lower() == sf]

    if search and search.strip():
        term = search.strip().lower()
        filtered = [
            i
            for i in filtered
            if term in i.title.lower()
            or term in i.case_number.lower()
            or (i.description and term in i.description.lower())
        ]

    filtered.sort(key=lambda i: (i.updated_at, i.id), reverse=True)
    total = len(filtered)
    page = filtered[skip : skip + limit]

    return InvestigationListOut(
        items=[_to_summary(i) for i in page],
        total=total,
        open_count=open_c,
        in_progress_count=prog_c,
        under_review_count=rev_c,
        resolved_count=res_c,
        closed_count=cls_c,
        skip=skip,
        limit=limit,
    )


@router.post("", response_model=InvestigationDetailOut, status_code=status.HTTP_201_CREATED)
def create_investigation(
    payload: InvestigationCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Creates a new incident investigation with optional assigned analyst and linked indicators."""
    assignee: Optional[User] = None
    if payload.assigned_to_id is not None:
        assignee = (
            db.query(User)
            .filter(User.id == payload.assigned_to_id, User.is_active == True)
            .first()
        )
        if not assignee:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Assigned user #{payload.assigned_to_id} not found or inactive.",
            )

    now_utc = datetime.now(timezone.utc)
    temp_case = f"INV-{now_utc.strftime('%Y%m%d')}-{int(now_utc.timestamp() * 1000) % 100000}"

    inv = Investigation(
        case_number=temp_case,
        title=payload.title.strip(),
        description=payload.description.strip() if payload.description else None,
        status=InvestigationStatus.OPEN.value,
        severity=payload.severity,
        created_by_id=current_user.id,
        assigned_to_id=assignee.id if assignee else None,
    )
    db.add(inv)
    db.flush()

    inv.case_number = f"INV-{now_utc.year}-{inv.id:04d}"

    db.add(
        InvestigationActivity(
            investigation_id=inv.id,
            actor_id=current_user.id,
            action="CREATED",
            details=f"Investigation {inv.case_number} created by {current_user.name}.",
        )
    )

    if assignee:
        db.add(
            InvestigationActivity(
                investigation_id=inv.id,
                actor_id=current_user.id,
                action="ASSIGNED",
                details=f"Assigned to {assignee.name}.",
            )
        )

    if payload.threat_ids:
        unique_ids = list(dict.fromkeys(payload.threat_ids))
        threats = db.query(Threat).filter(Threat.id.in_(unique_ids)).all()
        found_ids = {t.id for t in threats}
        missing = [tid for tid in unique_ids if tid not in found_ids]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Threat indicator ID(s) not found: {missing}",
            )
        for t in threats:
            db.add(
                InvestigationIndicator(
                    investigation_id=inv.id,
                    threat_id=t.id,
                    added_by_id=current_user.id,
                )
            )
            db.add(
                InvestigationActivity(
                    investigation_id=inv.id,
                    actor_id=current_user.id,
                    action="INDICATOR_LINKED",
                    details=f"Linked indicator '{t.indicator}' ({t.indicator_type}).",
                )
            )
            db.add(
                ThreatEvent(
                    threat_id=t.id,
                    event_type="INVESTIGATION_EVENT",
                    title=f"Linked to {inv.case_number}",
                    description=f"Indicator linked to investigation '{inv.title}' by {current_user.name}.",
                    occurred_at=now_utc,
                )
            )

    db.commit()

    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="INVESTIGATION_CREATED",
        details=f"Created {inv.case_number} '{inv.title}'",
        ip_address=request.client.host if request.client else None,
    )

    loaded = _load_investigation(db, inv.id)
    return _to_detail(loaded)


@router.get("/{investigation_id}", response_model=InvestigationDetailOut)
def get_investigation_detail(
    investigation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns full investigation details, linked indicators, notes, and activity history."""
    inv = _load_investigation(db, investigation_id)
    _ensure_authorized(inv, current_user)
    return _to_detail(inv)


@router.put("/{investigation_id}", response_model=InvestigationDetailOut)
def update_investigation(
    investigation_id: int,
    payload: InvestigationUpdate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Updates investigation title, description, status, severity, or assigned analyst."""
    inv = _load_investigation(db, investigation_id)
    _ensure_authorized(inv, current_user)

    changes: List[str] = []

    if payload.title is not None and payload.title.strip() != inv.title:
        inv.title = payload.title.strip()
        changes.append("title updated")

    if payload.description is not None:
        inv.description = payload.description.strip() or None
        changes.append("description updated")

    if payload.severity is not None and payload.severity != inv.severity:
        old_sev = inv.severity
        inv.severity = payload.severity
        db.add(
            InvestigationActivity(
                investigation_id=inv.id,
                actor_id=current_user.id,
                action="SEVERITY_CHANGED",
                details=f"Severity changed from {old_sev} to {payload.severity}.",
            )
        )
        changes.append(f"severity={payload.severity}")

    if payload.status is not None and payload.status != inv.status:
        old_status = inv.status
        inv.status = payload.status
        db.add(
            InvestigationActivity(
                investigation_id=inv.id,
                actor_id=current_user.id,
                action="STATUS_CHANGED",
                details=f"Status changed from '{old_status}' to '{payload.status}'.",
            )
        )
        changes.append(f"status={payload.status}")

    if payload.unassign:
        inv.assigned_to_id = None
        db.add(
            InvestigationActivity(
                investigation_id=inv.id,
                actor_id=current_user.id,
                action="UNASSIGNED",
                details="Investigation unassigned.",
            )
        )
        changes.append("unassigned")
    elif payload.assigned_to_id is not None and payload.assigned_to_id != inv.assigned_to_id:
        assignee = (
            db.query(User)
            .filter(User.id == payload.assigned_to_id, User.is_active == True)
            .first()
        )
        if not assignee:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Assigned user #{payload.assigned_to_id} not found or inactive.",
            )
        inv.assigned_to_id = assignee.id
        db.add(
            InvestigationActivity(
                investigation_id=inv.id,
                actor_id=current_user.id,
                action="ASSIGNED",
                details=f"Assigned to {assignee.name}.",
            )
        )
        changes.append(f"assigned_to={assignee.email}")

    inv.updated_at = datetime.now(timezone.utc)
    db.commit()

    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="INVESTIGATION_UPDATED",
        details=f"Updated {inv.case_number}: {', '.join(changes) if changes else 'no-op'}",
        ip_address=request.client.host if request.client else None,
    )

    loaded = _load_investigation(db, inv.id)
    return _to_detail(loaded)


@router.post("/{investigation_id}/indicators", response_model=InvestigationDetailOut)
def link_indicators_to_investigation(
    investigation_id: int,
    payload: LinkIndicatorsPayload,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Links one or more threat indicators to an investigation."""
    inv = _load_investigation(db, investigation_id)
    _ensure_authorized(inv, current_user)

    unique_ids = list(dict.fromkeys(payload.threat_ids))
    threats = db.query(Threat).filter(Threat.id.in_(unique_ids)).all()
    found_map = {t.id: t for t in threats}
    missing = [tid for tid in unique_ids if tid not in found_map]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Threat indicator ID(s) not found: {missing}",
        )

    existing_threat_ids = {link.threat_id for link in (inv.indicator_links or [])}
    now_utc = datetime.now(timezone.utc)
    added_count = 0

    for tid in unique_ids:
        if tid in existing_threat_ids:
            continue
        t = found_map[tid]
        db.add(
            InvestigationIndicator(
                investigation_id=inv.id,
                threat_id=t.id,
                added_by_id=current_user.id,
            )
        )
        db.add(
            InvestigationActivity(
                investigation_id=inv.id,
                actor_id=current_user.id,
                action="INDICATOR_LINKED",
                details=f"Linked indicator '{t.indicator}' ({t.indicator_type}).",
            )
        )
        db.add(
            ThreatEvent(
                threat_id=t.id,
                event_type="INVESTIGATION_EVENT",
                title=f"Linked to {inv.case_number}",
                description=f"Indicator linked to investigation '{inv.title}' by {current_user.name}.",
                occurred_at=now_utc,
            )
        )
        added_count += 1

    inv.updated_at = now_utc
    db.commit()

    if added_count > 0:
        create_audit_log(
            db=db,
            user_id=current_user.id,
            action="INVESTIGATION_INDICATOR_LINKED",
            details=f"Linked {added_count} indicator(s) to {inv.case_number}",
            ip_address=request.client.host if request.client else None,
        )

    loaded = _load_investigation(db, inv.id)
    return _to_detail(loaded)


@router.delete("/{investigation_id}/indicators/{threat_id}", response_model=InvestigationDetailOut)
def unlink_indicator_from_investigation(
    investigation_id: int,
    threat_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Unlinks a threat indicator from an investigation."""
    inv = _load_investigation(db, investigation_id)
    _ensure_authorized(inv, current_user)

    link = (
        db.query(InvestigationIndicator)
        .filter(
            InvestigationIndicator.investigation_id == inv.id,
            InvestigationIndicator.threat_id == threat_id,
        )
        .first()
    )
    if not link:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Indicator #{threat_id} is not linked to investigation #{investigation_id}.",
        )

    ind_label = link.threat.indicator if link.threat else f"#{threat_id}"
    db.delete(link)
    db.add(
        InvestigationActivity(
            investigation_id=inv.id,
            actor_id=current_user.id,
            action="INDICATOR_UNLINKED",
            details=f"Unlinked indicator '{ind_label}'.",
        )
    )
    inv.updated_at = datetime.now(timezone.utc)
    db.commit()

    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="INVESTIGATION_INDICATOR_UNLINKED",
        details=f"Unlinked indicator '{ind_label}' from {inv.case_number}",
        ip_address=request.client.host if request.client else None,
    )

    loaded = _load_investigation(db, inv.id)
    return _to_detail(loaded)


@router.post("/{investigation_id}/notes", response_model=InvestigationNoteOut, status_code=status.HTTP_201_CREATED)
def add_investigation_note(
    investigation_id: int,
    payload: InvestigationNoteCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Adds an analyst note to an investigation and records activity history."""
    inv = _load_investigation(db, investigation_id)
    _ensure_authorized(inv, current_user)

    note = InvestigationNote(
        investigation_id=inv.id,
        author_id=current_user.id,
        content=payload.content.strip(),
    )
    db.add(note)
    db.add(
        InvestigationActivity(
            investigation_id=inv.id,
            actor_id=current_user.id,
            action="NOTE_ADDED",
            details=f"{current_user.name} added an investigation note.",
        )
    )
    inv.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(note)

    create_audit_log(
        db=db,
        user_id=current_user.id,
        action="INVESTIGATION_NOTE_ADDED",
        details=f"Added note to {inv.case_number}",
        ip_address=request.client.host if request.client else None,
    )

    return InvestigationNoteOut(
        id=note.id,
        investigation_id=note.investigation_id,
        author_id=note.author_id,
        author_name=current_user.name,
        content=note.content,
        created_at=note.created_at,
    )

