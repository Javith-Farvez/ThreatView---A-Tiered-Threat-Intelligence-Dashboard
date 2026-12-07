import math
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session, joinedload
from sqlalchemy import or_
from app.database.session import get_db
from app.models.domain import Threat, ThreatSource, ThreatSourceMapping, IndicatorType, ThreatType, SeverityLevel, User
from app.api.deps import security_scheme
from app.core.security import decode_access_token
from app.services.audit import create_audit_log
from app.schemas.threat import (
    ThreatOut,
    ThreatSourceOut,
    ThreatPaginatedResponse,
    IngestionReportOut,
    ThreatSearchResponseOut,
)
from app.normalization.validators import clean_defanged_indicator, detect_indicator_type
from app.ingestors import (
    PhishTankIngestor,
    AlienVaultOTXIngestor
)
from app.api.deps import get_current_user, get_optional_current_user, require_admin
from app.core.rate_limit import check_search_rate_limit, check_sync_rate_limit
from app.services.sync_lock import acquire_sync_all, release_sync_all

router = APIRouter(prefix="/threats", tags=["threats"])


@router.get("/search", response_model=ThreatSearchResponseOut)
def search_threat_indicator(
    indicator: str = Query("", description="Indicator value to investigate (IP, Domain, URL, Hash, Email)"),
    request: Request = None,
    _: None = Depends(check_search_rate_limit),
    optional_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """
    Searches threat intelligence database for exact or defanged indicator matches.
    Normalizes search input before querying indexed threat records.
    Records threat search in audit logs safely without sensitive data.
    """
    current_user_id = optional_user.id if optional_user else None
    raw_query = (indicator or "").strip()
    if not raw_query:
        return ThreatSearchResponseOut(
            found=False,
            query="",
            cleaned_query="",
            is_valid_format=False,
            threat=None,
            sources=[],
            message="No match found in monitored feeds."
        )

    if len(raw_query) > 2048:
        return ThreatSearchResponseOut(
            found=False,
            query=raw_query[:100] + "... [truncated]",
            cleaned_query="",
            detected_type="unknown",
            is_valid_format=False,
            threat=None,
            sources=[],
            message="Query string exceeds maximum permissible length of 2048 characters."
        )

    # 1. Clean defanged indicator input & detect indicator type
    cleaned = clean_defanged_indicator(raw_query)
    is_valid, detected = detect_indicator_type(cleaned)
    type_str = detected.value if (detected and hasattr(detected, "value")) else (str(detected) if detected else "unknown")

    # 2. Query database for exact or normalized indicator match
    threat = (
        db.query(Threat)
        .options(joinedload(Threat.mappings).joinedload(ThreatSourceMapping.source))
        .filter(
            or_(
                Threat.indicator == cleaned,
                Threat.indicator == raw_query,
                Threat.indicator.ilike(cleaned),
                Threat.indicator.ilike(raw_query)
            )
        )
        .first()
    )

    # Fallback partial match if exact match not found
    if not threat and len(cleaned) >= 4:
        threat = (
            db.query(Threat)
            .options(joinedload(Threat.mappings).joinedload(ThreatSourceMapping.source))
            .filter(Threat.indicator.ilike(f"%{cleaned}%"))
            .first()
        )

    if threat:
        # Extract unique feed source names
        source_names = []
        if threat.mappings:
            for m in threat.mappings:
                if m.source and m.source.name and m.source.name not in source_names:
                    source_names.append(m.source.name)

        if raw_query:
            create_audit_log(
                db=db,
                action="THREAT_SEARCH",
                user_id=current_user_id,
                details=f"Searched indicator '{cleaned}' (Found: match #{threat.id})",
                ip_address=request.client.host if request and request.client else None,
                status="SUCCESS",
            )

        return ThreatSearchResponseOut(
            found=True,
            query=raw_query,
            cleaned_query=cleaned,
            detected_type=threat.indicator_type,
            is_valid_format=True,
            threat=ThreatOut.model_validate(threat),
            sources=source_names,
            message="Threat detected across active intelligence feeds."
        )

    # If not found in database:
    if raw_query:
        create_audit_log(
            db=db,
            action="THREAT_SEARCH",
            user_id=current_user_id,
            details=f"Searched indicator '{cleaned}' (Result: No Match)",
            ip_address=request.client.host if request and request.client else None,
            status="SUCCESS",
        )

    return ThreatSearchResponseOut(
        found=False,
        query=raw_query,
        cleaned_query=cleaned,
        detected_type=type_str,
        is_valid_format=is_valid,
        threat=None,
        sources=[],
        message="No match found in monitored feeds."
    )



from datetime import datetime, timedelta, timezone
from app.api.deps import get_current_user
from app.models.domain import User, UserPlan, UserRole
from app.schemas.graph import IoCRelationshipGraphOut
from app.services.relationship_graph import build_ioc_relationship_graph

@router.get("", response_model=ThreatPaginatedResponse)
def get_threats(
    skip: int = Query(0, ge=0, description="Offset for pagination"),
    limit: int = Query(20, ge=1, le=100, description="Page size limit"),
    indicator_type: Optional[IndicatorType] = Query(None, description="Filter by Indicator Type"),
    threat_type: Optional[ThreatType] = Query(None, description="Filter by Threat Category"),
    severity: Optional[SeverityLevel] = Query(None, description="Filter by Severity Rating"),
    search: Optional[str] = Query(None, description="Search indicator or description"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Retrieves normalized threat intelligence indicators with pagination and filtering options.
    Free users are restricted to the 24-hour current threat window.
    """
    query = db.query(Threat).options(joinedload(Threat.mappings))

    # Free plan restriction: 24-hour threat window
    if current_user.plan == UserPlan.FREE.value and current_user.role != UserRole.ADMIN.value:
        cutoff_24h = datetime.now(timezone.utc) - timedelta(hours=24)
        query = query.filter(Threat.created_at >= cutoff_24h)

    if indicator_type:
        query = query.filter(Threat.indicator_type == indicator_type.value)
    if threat_type:
        query = query.filter(Threat.threat_type == threat_type.value)
    if severity:
        query = query.filter(Threat.severity == severity.value)
    if search:
        search_term = f"%{search.strip()}%"
        query = query.filter(
            or_(
                Threat.indicator.ilike(search_term),
                Threat.description.ilike(search_term),
                Threat.country.ilike(search_term),
                Threat.industry.ilike(search_term)
            )
        )

    total = query.count()
    items = query.order_by(Threat.last_seen.desc()).offset(skip).limit(limit).all()
    pages = math.ceil(total / limit) if limit > 0 else 0

    return ThreatPaginatedResponse(
        items=[ThreatOut.model_validate(item) for item in items],
        total=total,
        skip=skip,
        limit=limit,
        pages=pages
    )


@router.get("/sources", response_model=List[ThreatSourceOut])
def get_threat_sources(db: Session = Depends(get_db)):
    """
    Retrieves registered threat intelligence feed sources and sync telemetry.
    """
    sources = db.query(ThreatSource).order_by(ThreatSource.id.asc()).all()
    return [ThreatSourceOut.model_validate(s) for s in sources]


@router.post("/ingest", response_model=IngestionReportOut)
def run_threat_ingestion(
    request: Request,
    _: None = Depends(check_sync_rate_limit),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """
    Admin Endpoint: Triggers modular real threat feed ingestion (AlienVault OTX, PhishTank).
    Performs normalization, indicator validation, and deduplication.
    """
    if not acquire_sync_all():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A feed synchronization job is already running.",
        )

    try:
        ingestors = [
            AlienVaultOTXIngestor(),
            PhishTankIngestor(),
        ]

        results = []
        for ingestor in ingestors:
            report = ingestor.ingest(db, triggered_by=f"admin:{current_user.email}")
            results.append(report)

        create_audit_log(
            db=db,
            user_id=current_user.id,
            action="MANUAL_FEED_SYNC_ALL",
            details=f"Manual ingestion executed via /threats/ingest across {len(ingestors)} real source(s)",
            ip_address=request.client.host if request and request.client else None,
            status="SUCCESS",
        )

        return IngestionReportOut(
            status="completed",
            results=results
        )
    finally:
        release_sync_all()


from app.schemas.threat import (
    ThreatOut,
    ThreatSourceOut,
    ThreatPaginatedResponse,
    IngestionReportOut,
    ThreatSearchResponseOut,
    ThreatDetailResponseOut,
    TimelineEventOut,
    RelatedIntelligenceOut,
)
from app.normalization.risk_score import compute_threatview_risk_score
from app.services.threat_timeline import build_threat_timeline


@router.get("/{threat_id}", response_model=ThreatDetailResponseOut)
def get_threat_by_id(
    threat_id: int,
    db: Session = Depends(get_db)
):
    """
    Retrieves complete threat intelligence payload including ThreatView Risk Score,
    visual timeline events, rule-based recommendation, and related intelligence.
    """
    threat = (
        db.query(Threat)
        .options(joinedload(Threat.mappings).joinedload(ThreatSourceMapping.source))
        .filter(Threat.id == threat_id)
        .first()
    )
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Threat indicator with ID {threat_id} not found"
        )

    # 1. Gather mapped feed sources (actual database attribution only)
    sources = []
    if threat.mappings:
        for m in threat.mappings:
            if m.source and m.source.name and m.source.name not in sources:
                sources.append(m.source.name)

    # 2. Calculate transparent ThreatView Risk Score model
    risk_result = compute_threatview_risk_score(
        threat_type=threat.threat_type,
        confidence_score=threat.confidence_score,
        last_seen=threat.last_seen,
        sources_count=len(sources)
    )

    # 3. Build chronological timeline strictly from actual database records
    timeline_events = build_threat_timeline(db, threat)

    # 4. Query Database for Related Intelligence (No invented relationships)
    same_type_query = (
        db.query(Threat)
        .filter(Threat.threat_type == threat.threat_type, Threat.id != threat.id)
        .order_by(Threat.last_seen.desc())
        .limit(5)
        .all()
    )

    same_country_query = []
    if threat.country_code:
        same_country_query = (
            db.query(Threat)
            .filter(Threat.country_code == threat.country_code, Threat.id != threat.id)
            .order_by(Threat.last_seen.desc())
            .limit(5)
            .all()
        )

    related = RelatedIntelligenceOut(
        same_threat_type=[ThreatOut.model_validate(t) for t in same_type_query],
        same_country=[ThreatOut.model_validate(t) for t in same_country_query]
    )

    return ThreatDetailResponseOut(
        threat=ThreatOut.model_validate(threat),
        sources=sources,
        threatview_risk_score=risk_result.model_dump(),
        recommendation=risk_result.recommendation,
        timeline=timeline_events,
        related_intelligence=related
    )


@router.get("/{threat_id}/graph", response_model=IoCRelationshipGraphOut)
def get_threat_relationship_graph(
    threat_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Builds an interactive IoC relationship graph centered around the specified indicator.
    Strict Evidence Rule: Only relationships supported by database records (URL containment,
    documented campaign pulse, shared feed external ID, or co-occurring SOC investigation) are returned.
    """
    threat = (
        db.query(Threat)
        .options(joinedload(Threat.mappings).joinedload(ThreatSourceMapping.source))
        .filter(Threat.id == threat_id)
        .first()
    )
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat indicator not found."
        )

    return build_ioc_relationship_graph(db, threat)


