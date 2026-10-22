from datetime import datetime, timedelta, timezone
from typing import Optional, List
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import func, String, cast
from app.database.session import get_db
from app.models.domain import (
    Threat,
    ThreatSource,
    ThreatSourceMapping,
    SeverityLevel,
    ThreatType,
)
from app.schemas.dashboard import (
    DashboardSummaryOut,
    DashboardTrendsOut,
    TrendItemOut,
    DashboardCountriesOut,
    CountryThreatCount,
    DashboardThreatTypesOut,
    ThreatTypeDistribution,
    DashboardSourceHealthOut,
    SourceHealthItem,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummaryOut)
def get_dashboard_summary(
    severity: Optional[SeverityLevel] = Query(None, description="Optional severity filter"),
    threat_type: Optional[ThreatType] = Query(None, description="Optional threat type filter"),
    country_code: Optional[str] = Query(None, description="Optional country code filter"),
    db: Session = Depends(get_db)
):
    """
    Returns executive summary metrics:
    - total_threats
    - critical_threats
    - high_threats
    - new_threats_today
    - active_sources
    - last_sync
    Uses database SQL aggregations for maximum query efficiency.
    """
    now_utc = datetime.now(timezone.utc)
    start_of_today = datetime(now_utc.year, now_utc.month, now_utc.day, tzinfo=timezone.utc)

    # Base query for filtered threat counts
    query = db.query(func.count(Threat.id))
    if severity:
        query = query.filter(Threat.severity == severity.value)
    if threat_type:
        query = query.filter(Threat.threat_type == threat_type.value)
    if country_code:
        query = query.filter(Threat.country_code == country_code.upper())

    total_threats = query.scalar() or 0

    # Critical & High counts
    critical_query = db.query(func.count(Threat.id)).filter(Threat.severity == SeverityLevel.CRITICAL.value)
    high_query = db.query(func.count(Threat.id)).filter(Threat.severity == SeverityLevel.HIGH.value)
    
    if country_code:
        critical_query = critical_query.filter(Threat.country_code == country_code.upper())
        high_query = high_query.filter(Threat.country_code == country_code.upper())

    critical_threats = critical_query.scalar() or 0
    high_threats = high_query.scalar() or 0

    # New threats added or updated today
    new_today_query = db.query(func.count(Threat.id)).filter(Threat.created_at >= start_of_today)
    if country_code:
        new_today_query = new_today_query.filter(Threat.country_code == country_code.upper())
    new_threats_today = new_today_query.scalar() or 0

    # Active sources & last sync timestamp
    active_sources = db.query(func.count(ThreatSource.id)).filter(ThreatSource.enabled == True).scalar() or 0
    last_sync = db.query(func.max(ThreatSource.last_sync_at)).scalar()

    return DashboardSummaryOut(
        total_threats=total_threats,
        critical_threats=critical_threats,
        high_threats=high_threats,
        new_threats_today=new_threats_today,
        active_sources=active_sources,
        last_sync=last_sync
    )


from app.api.deps import get_current_user
from app.models.domain import User, UserPlan, UserRole
from fastapi import HTTPException, status

@router.get("/trends", response_model=DashboardTrendsOut)
def get_dashboard_trends(
    period: int = Query(30, description="Target historical period: 7, 30, or 90 days"),
    severity: Optional[SeverityLevel] = Query(None, description="Filter by severity"),
    threat_type: Optional[ThreatType] = Query(None, description="Filter by threat category"),
    country_code: Optional[str] = Query(None, description="Filter by country code"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Returns daily threat counts grouped by date and threat type over specified historical period.
    Supports 7, 30, and 90 day windows.
    Historical trend data (period > 1 day) requires PRO plan subscription.
    """
    # Enforce PRO tier check for historical period trends (> 1 day)
    if period > 1 and current_user.plan != UserPlan.PRO.value and current_user.role != UserRole.ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Historical trend analytics (7/30/90 days) are exclusive to the PRO plan."
        )

    valid_periods = [7, 30, 90]
    period_days = period if period in valid_periods else 30
    
    cutoff_date = datetime.now(timezone.utc) - timedelta(days=period_days)
    
    # Extract YYYY-MM-DD date string using SQL func.substr or func.date
    date_col = func.substr(cast(Threat.created_at, String), 1, 10)
    
    query = (
        db.query(
            date_col.label("date_label"),
            Threat.threat_type,
            func.count(Threat.id).label("count")
        )
        .filter(Threat.created_at >= cutoff_date)
    )

    if severity:
        query = query.filter(Threat.severity == severity.value)
    if threat_type:
        query = query.filter(Threat.threat_type == threat_type.value)
    if country_code:
        query = query.filter(Threat.country_code == country_code.upper())

    results = (
        query
        .group_by(date_col, Threat.threat_type)
        .order_by(date_col.asc())
        .all()
    )

    trend_items = []
    for date_val, t_type, cnt in results:
        date_str = str(date_val)[:10] if date_val else datetime.now(timezone.utc).strftime("%Y-%m-%d")
        trend_items.append(TrendItemOut(
            date=date_str,
            threat_type=str(t_type),
            count=cnt
        ))

    return DashboardTrendsOut(
        period_days=period_days,
        trends=trend_items
    )


@router.get("/countries", response_model=DashboardCountriesOut)
def get_dashboard_countries(
    limit: int = Query(10, ge=1, le=50, description="Top N countries limit"),
    days: Optional[int] = Query(None, description="Filter by past N days"),
    severity: Optional[SeverityLevel] = Query(None, description="Filter by severity"),
    db: Session = Depends(get_db)
):
    """
    Returns country threat distribution ordered by threat count descending.
    """
    query = db.query(
        Threat.country,
        Threat.country_code,
        func.count(Threat.id).label("count")
    ).filter(Threat.country.isnot(None), Threat.country != "")

    if days:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        query = query.filter(Threat.created_at >= cutoff)
    if severity:
        query = query.filter(Threat.severity == severity.value)

    results = (
        query
        .group_by(Threat.country, Threat.country_code)
        .order_by(func.count(Threat.id).desc())
        .limit(limit)
        .all()
    )

    total_with_country = (
        db.query(func.count(Threat.id))
        .filter(Threat.country.isnot(None), Threat.country != "")
        .scalar() or 1
    )

    country_list = []
    for c_name, c_code, cnt in results:
        pct = round((cnt / total_with_country) * 100, 2)
        country_list.append(CountryThreatCount(
            country=c_name or "Unknown",
            country_code=c_code or "XX",
            count=cnt,
            percentage=pct
        ))

    return DashboardCountriesOut(
        total_tracked=total_with_country,
        countries=country_list
    )


@router.get("/threat-types", response_model=DashboardThreatTypesOut)
def get_dashboard_threat_types(
    days: Optional[int] = Query(None, description="Filter by past N days"),
    severity: Optional[SeverityLevel] = Query(None, description="Filter by severity"),
    country_code: Optional[str] = Query(None, description="Filter by country code"),
    db: Session = Depends(get_db)
):
    """
    Returns threat category distribution breakdown (Ransomware, Phishing, Malware, Botnet, Trojan, etc.).
    """
    query = db.query(
        Threat.threat_type,
        func.count(Threat.id).label("count")
    )

    if days:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        query = query.filter(Threat.created_at >= cutoff)
    if severity:
        query = query.filter(Threat.severity == severity.value)
    if country_code:
        query = query.filter(Threat.country_code == country_code.upper())

    results = (
        query
        .group_by(Threat.threat_type)
        .order_by(func.count(Threat.id).desc())
        .all()
    )

    total_count = sum(cnt for _, cnt in results) or 1

    distribution = []
    for cat, cnt in results:
        pct = round((cnt / total_count) * 100, 2)
        distribution.append(ThreatTypeDistribution(
            category=str(cat),
            count=cnt,
            percentage=pct
        ))

    return DashboardThreatTypesOut(
        total=total_count,
        distribution=distribution
    )


@router.get("/source-health", response_model=DashboardSourceHealthOut)
def get_dashboard_source_health(db: Session = Depends(get_db)):
    """
    Returns source health status, last sync timestamp, records count, and error state for all feeds.
    """
    sources = db.query(ThreatSource).order_by(ThreatSource.id.asc()).all()
    
    items = []
    for src in sources:
        record_count = (
            db.query(func.count(ThreatSourceMapping.id))
            .filter(ThreatSourceMapping.source_id == src.id)
            .scalar() or 0
        )

        if not src.enabled:
            status_str = "disabled"
        elif src.last_error:
            status_str = "error"
        else:
            status_str = "healthy"

        items.append(SourceHealthItem(
            source_id=src.id,
            source=src.name,
            status=status_str,
            last_sync=src.last_sync_at,
            records=record_count,
            errors=src.last_error
        ))

    return DashboardSourceHealthOut(sources=items)
