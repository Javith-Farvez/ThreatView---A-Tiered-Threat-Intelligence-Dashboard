from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.domain import IndicatorType, Threat, User, WatchlistItem
from app.normalization.validators import clean_defanged_indicator, detect_indicator_type
from app.schemas.watchlist import (
    WatchlistCreate,
    WatchlistItemOut,
    WatchlistPageOut,
    WatchlistUpdate,
)

router = APIRouter(prefix="/watchlist", tags=["watchlist"])


def _to_watchlist_out(item: WatchlistItem, threat: Optional[Threat]) -> WatchlistItemOut:
    if threat:
        threat_status = "Active Threat" if threat.is_active else "Inactive Threat"
        return WatchlistItemOut(
            id=item.id,
            user_id=item.user_id,
            indicator=item.indicator,
            indicator_type=item.indicator_type,
            note=item.note,
            threat_id=threat.id,
            threat_status=threat_status,
            severity=threat.severity,
            risk_score=threat.risk_score,
            threat_type=threat.threat_type,
            last_seen=threat.last_seen,
            created_at=item.created_at,
            updated_at=item.updated_at,
        )

    return WatchlistItemOut(
        id=item.id,
        user_id=item.user_id,
        indicator=item.indicator,
        indicator_type=item.indicator_type,
        note=item.note,
        threat_id=None,
        threat_status="Monitoring",
        severity=None,
        risk_score=None,
        threat_type=None,
        last_seen=None,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


@router.get("", response_model=WatchlistPageOut)
def list_watchlist(
    search: Optional[str] = Query(None, max_length=255),
    indicator_type: Optional[str] = Query(None, max_length=50),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns the authenticated user's watchlist items with live threat status."""
    base_query = db.query(WatchlistItem).filter(WatchlistItem.user_id == current_user.id)

    if search and search.strip():
        term = f"%{search.strip()}%"
        base_query = base_query.filter(
            (WatchlistItem.indicator.ilike(term)) | (WatchlistItem.note.ilike(term))
        )

    if indicator_type and indicator_type.strip().upper() != "ALL":
        base_query = base_query.filter(WatchlistItem.indicator_type == indicator_type.strip().upper())

    total = base_query.count()
    items = (
        base_query.order_by(WatchlistItem.created_at.desc(), WatchlistItem.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    # Batch-resolve matching threats to avoid N+1 queries
    indicators_lower = [i.indicator.lower() for i in items]
    threats_by_indicator = {}
    if indicators_lower:
        matched_threats = (
            db.query(Threat)
            .filter(func.lower(Threat.indicator).in_(indicators_lower))
            .all()
        )
        for t in matched_threats:
            threats_by_indicator[t.indicator.lower()] = t

    out_items = []
    active_count = 0
    monitoring_count = 0
    for item in items:
        threat = threats_by_indicator.get(item.indicator.lower())
        if threat and item.threat_id != threat.id:
            item.threat_id = threat.id
            item.last_known_severity = threat.severity
            item.last_known_status = "ACTIVE_THREAT" if threat.is_active else "INACTIVE"
        dto = _to_watchlist_out(item, threat)
        if dto.threat_status == "Active Threat":
            active_count += 1
        elif dto.threat_status == "Monitoring":
            monitoring_count += 1
        out_items.append(dto)

    db.commit()

    return WatchlistPageOut(
        items=out_items,
        total=total,
        active_threats_count=active_count,
        monitoring_count=monitoring_count,
        skip=skip,
        limit=limit,
    )


@router.post("", response_model=WatchlistItemOut, status_code=status.HTTP_201_CREATED)
def add_to_watchlist(
    payload: WatchlistCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Validates and adds an indicator (IP, DOMAIN, URL, HASH, EMAIL) to the user's watchlist."""
    cleaned = clean_defanged_indicator(payload.indicator.strip())
    is_valid, detected_type = detect_indicator_type(cleaned)

    if not is_valid or not detected_type:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid indicator format. Provide a valid public IP, domain, URL, file hash (MD5/SHA1/SHA256), or email address.",
        )

    if detected_type in (IndicatorType.DOMAIN, IndicatorType.EMAIL, IndicatorType.HASH):
        cleaned = cleaned.lower()

    existing = (
        db.query(WatchlistItem)
        .filter(
            WatchlistItem.user_id == current_user.id,
            func.lower(WatchlistItem.indicator) == cleaned.lower(),
        )
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Indicator '{cleaned}' is already on your watchlist.",
        )

    matched_threat = (
        db.query(Threat)
        .filter(func.lower(Threat.indicator) == cleaned.lower())
        .first()
    )

    new_item = WatchlistItem(
        user_id=current_user.id,
        indicator=cleaned,
        indicator_type=detected_type.value if hasattr(detected_type, "value") else str(detected_type),
        note=payload.note.strip() if payload.note else None,
        threat_id=matched_threat.id if matched_threat else None,
        last_known_severity=matched_threat.severity if matched_threat else None,
        last_known_status=(
            ("ACTIVE_THREAT" if matched_threat.is_active else "INACTIVE")
            if matched_threat
            else "MONITORING"
        ),
    )
    db.add(new_item)
    db.commit()
    db.refresh(new_item)

    return _to_watchlist_out(new_item, matched_threat)


@router.put("/{item_id}", response_model=WatchlistItemOut)
def update_watchlist_item(
    item_id: int,
    payload: WatchlistUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Updates the custom note on a user's watchlist item."""
    item = (
        db.query(WatchlistItem)
        .filter(WatchlistItem.id == item_id, WatchlistItem.user_id == current_user.id)
        .first()
    )
    if not item:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Watchlist item #{item_id} not found.",
        )

    item.note = payload.note.strip() if payload.note else None
    db.commit()
    db.refresh(item)

    threat = (
        db.query(Threat).filter(func.lower(Threat.indicator) == item.indicator.lower()).first()
    )
    return _to_watchlist_out(item, threat)


@router.delete("/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_from_watchlist(
    item_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Removes an indicator from the authenticated user's watchlist."""
    item = (
        db.query(WatchlistItem)
        .filter(WatchlistItem.id == item_id, WatchlistItem.user_id == current_user.id)
        .first()
    )
    if not item:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Watchlist item #{item_id} not found.",
        )

    db.delete(item)
    db.commit()
    return None

