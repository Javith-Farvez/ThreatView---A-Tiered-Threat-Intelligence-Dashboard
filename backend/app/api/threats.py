import math
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session, joinedload
from sqlalchemy import or_
from app.database.session import get_db
from app.models.domain import Threat, ThreatSource, ThreatSourceMapping, IndicatorType, ThreatType, SeverityLevel
from app.schemas.threat import (
    ThreatOut,
    ThreatSourceOut,
    ThreatPaginatedResponse,
    IngestionReportOut,
    ThreatSearchResponseOut,
)
from app.normalization.validators import clean_defanged_indicator, detect_indicator_type
from app.ingestors import (
    DemoFeedIngestor,
    PhishTankIngestor,
    AlienVaultOTXIngestor
)

router = APIRouter(prefix="/threats", tags=["threats"])


@router.get("/search", response_model=ThreatSearchResponseOut)
def search_threat_indicator(
    indicator: str = Query("", description="Indicator value to investigate (IP, Domain, URL, Hash, Email)"),
    db: Session = Depends(get_db)
):
    """
    Searches threat intelligence database for exact or defanged indicator matches.
    Normalizes search input before querying indexed threat records.
    """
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
        
        if not source_names:
            source_names = ["ThreatView Demo Feed"]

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
def run_threat_ingestion(db: Session = Depends(get_db)):
    """
    Triggers modular threat feed ingestion (Demo Feed, PhishTank, AlienVault OTX).
    Performs normalization and indicator deduplication.
    """
    ingestors = [
        DemoFeedIngestor(),
        PhishTankIngestor(),
        AlienVaultOTXIngestor(),
    ]

    results = []
    for ingestor in ingestors:
        report = ingestor.ingest(db)
        results.append(report)

    return IngestionReportOut(
        status="completed",
        results=results
    )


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

    # 1. Gather mapped feed sources
    sources = []
    if threat.mappings:
        for m in threat.mappings:
            if m.source and m.source.name and m.source.name not in sources:
                sources.append(m.source.name)

    if not sources:
        sources = ["ThreatView Demo Feed"]

    # 2. Calculate transparent ThreatView Risk Score model
    risk_result = compute_threatview_risk_score(
        threat_type=threat.threat_type,
        confidence_score=threat.confidence_score,
        last_seen=threat.last_seen,
        sources_count=len(sources)
    )

    # 3. Build visual timeline events
    first_seen_dt = threat.first_seen or threat.created_at
    last_seen_dt = threat.last_seen or threat.updated_at

    timeline_events = [
        TimelineEventOut(
            event_type="FIRST_SEEN",
            title="First Observed",
            timestamp=first_seen_dt,
            description=f"Indicator '{threat.indicator}' first detected in global feeds."
        ),
        TimelineEventOut(
            event_type="SOURCE_DETECTION",
            title="Feed Source Correlation",
            timestamp=first_seen_dt,
            description=f"Correlated across {len(sources)} active feed source(s): {', '.join(sources)}."
        ),
        TimelineEventOut(
            event_type="LAST_SEEN",
            title="Latest Ingestion Sync",
            timestamp=last_seen_dt,
            description="Indicator state refreshed via automated background ETL pipeline."
        ),
        TimelineEventOut(
            event_type="LATEST_ACTIVITY",
            title="Latest Threat Activity",
            timestamp=last_seen_dt,
            description=f"Active severity rating classified as {risk_result.severity} with risk score {risk_result.score}/100."
        ),
    ]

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

