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
    WatchlistItem,
    Investigation,
    Alert,
    AuditLog,
    FeedSyncLog,
    UserRole,
)
from sqlalchemy import or_
from app.api.deps import get_optional_current_user
from app.services.feed_health import (
    compute_source_health,
    ensure_default_sources_registered,
    get_feed_health_overview,
    get_ingestor_for_source_name,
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
    DataFreshnessInfo,
    LastFeedSyncInfo,
    FeedHealthOverview,
    RecentActivityItem,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummaryOut)
def get_dashboard_summary(
    severity: Optional[SeverityLevel] = Query(None, description="Optional severity filter"),
    threat_type: Optional[ThreatType] = Query(None, description="Optional threat type filter"),
    country_code: Optional[str] = Query(None, description="Optional country code filter"),
    current_user = Depends(get_optional_current_user),
    db: Session = Depends(get_db)
):
    """
    Returns executive summary metrics with Feature 8 Enhancements:
    - total_threats, critical_threats, high_threats, new_threats_today
    - active_sources, last_sync
    - data_freshness indicator (LIVE, RECENT, NORMAL, STALE)
    - last_feed_sync telemetry
    - active_watchlist_count (user-scoped or global)
    - open_investigations_count (Open / In Progress / Under Review)
    - unread_alerts_count (user-scoped or global)
    - feed_health_summary breakdown (Healthy, Degraded, Failed, Not Configured)
    - recent_security_activities stream
    All statistics query the database directly.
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

    # Severity breakdown counts (Critical, High, Medium, Low) strictly from DB
    critical_query = db.query(func.count(Threat.id)).filter(Threat.severity == SeverityLevel.CRITICAL.value)
    high_query = db.query(func.count(Threat.id)).filter(Threat.severity == SeverityLevel.HIGH.value)
    medium_query = db.query(func.count(Threat.id)).filter(Threat.severity == SeverityLevel.MEDIUM.value)
    low_query = db.query(func.count(Threat.id)).filter(Threat.severity == SeverityLevel.LOW.value)
    
    if country_code:
        cc = country_code.upper()
        critical_query = critical_query.filter(Threat.country_code == cc)
        high_query = high_query.filter(Threat.country_code == cc)
        medium_query = medium_query.filter(Threat.country_code == cc)
        low_query = low_query.filter(Threat.country_code == cc)

    critical_threats = critical_query.scalar() or 0
    high_threats = high_query.scalar() or 0
    medium_threats = medium_query.scalar() or 0
    low_threats = low_query.scalar() or 0

    # New threats added or updated today
    new_today_query = db.query(func.count(Threat.id)).filter(Threat.created_at >= start_of_today)
    if country_code:
        new_today_query = new_today_query.filter(Threat.country_code == country_code.upper())
    new_threats_today = new_today_query.scalar() or 0

    # Active sources & last successful sync timestamp
    active_sources = db.query(func.count(ThreatSource.id)).filter(ThreatSource.enabled == True).scalar() or 0
    last_sync = db.query(func.max(ThreatSource.last_success_at)).scalar() or db.query(func.max(ThreatSource.last_sync_at)).scalar()

    # 1. Data Freshness
    latest_threat_time = db.query(func.max(Threat.created_at)).scalar()
    freshness_status = "STALE"
    age_seconds = None
    if latest_threat_time:
        if latest_threat_time.tzinfo is None:
            latest_threat_time = latest_threat_time.replace(tzinfo=timezone.utc)
        age_seconds = max(0, int((now_utc - latest_threat_time).total_seconds()))
        if age_seconds < 600:
            freshness_status = "LIVE"
        elif age_seconds < 3600:
            freshness_status = "RECENT"
        elif age_seconds < 86400:
            freshness_status = "NORMAL"
        else:
            freshness_status = "STALE"

    data_freshness = DataFreshnessInfo(
        last_indicator_at=latest_threat_time,
        freshness_status=freshness_status,
        age_seconds=age_seconds
    )

    # 2. Last Feed Synchronization Information
    latest_sync_log = (
        db.query(FeedSyncLog)
        .order_by(FeedSyncLog.completed_at.desc(), FeedSyncLog.id.desc())
        .first()
    )
    last_feed_sync = LastFeedSyncInfo()
    if latest_sync_log and latest_sync_log.source:
        last_feed_sync = LastFeedSyncInfo(
            source_name=latest_sync_log.source.name,
            sync_at=latest_sync_log.completed_at or latest_sync_log.started_at,
            duration_ms=latest_sync_log.duration_ms,
            indicators_collected=latest_sync_log.indicators_collected,
            status=latest_sync_log.status
        )
    elif last_sync:
        src = db.query(ThreatSource).filter(ThreatSource.last_sync_at == last_sync).first()
        last_feed_sync = LastFeedSyncInfo(
            source_name=src.name if src else "Threat Feed",
            sync_at=last_sync,
            duration_ms=src.last_duration_ms if src else None,
            indicators_collected=src.last_indicators_collected if src else None,
            status="Connected" if (src and src.last_success_at and not src.last_error) else "Degraded"
        )

    # 3. Active Watchlist Count (strictly user-scoped; 0 when unauthenticated)
    if current_user:
        active_watchlist_count = (
            db.query(func.count(WatchlistItem.id))
            .filter(WatchlistItem.user_id == current_user.id)
            .scalar() or 0
        )
    else:
        active_watchlist_count = 0

    # 4. Open Investigations Count (strictly scoped; Admins see all, Analysts see own/assigned)
    if not current_user:
        open_investigations_count = 0
    else:
        inv_query = db.query(func.count(Investigation.id)).filter(
            Investigation.status.in_(["Open", "In Progress", "Under Review"])
        )
        if current_user.role != UserRole.ADMIN.value:
            inv_query = inv_query.filter(
                or_(
                    Investigation.created_by_id == current_user.id,
                    Investigation.assigned_to_id == current_user.id,
                )
            )
        open_investigations_count = inv_query.scalar() or 0

    # 5. Unread Alerts Count (strictly user-scoped; 0 when unauthenticated)
    if current_user:
        unread_alerts_count = (
            db.query(func.count(Alert.id))
            .filter(Alert.user_id == current_user.id, Alert.is_read == False)
            .scalar() or 0
        )
    else:
        unread_alerts_count = 0

    # 6. Feed Health Summary
    feed_health_overview = FeedHealthOverview()
    try:
        health_list = get_feed_health_overview(db, logs_per_source=1)
        feed_health_overview = FeedHealthOverview(
            connected=health_list.summary.connected_count,
            degraded=health_list.summary.degraded_count,
            rate_limited=health_list.summary.rate_limited_count,
            failed=health_list.summary.failed_count,
            not_configured=health_list.summary.not_configured_count,
            total_sources=health_list.summary.total_sources
        )
    except Exception:
        pass

    # 7. Recent Security Activities (strictly scoped: Admins see global stream, Users see own events, unauthenticated sees [])
    recent_security_activities: List[RecentActivityItem] = []
    if current_user:
        audit_q = db.query(AuditLog)
        if current_user.role != UserRole.ADMIN.value:
            audit_q = audit_q.filter(AuditLog.user_id == current_user.id)
        audit_rows = audit_q.order_by(AuditLog.created_at.desc()).limit(6).all()
        for r in audit_rows:
            recent_security_activities.append(
                RecentActivityItem(
                    id=r.id,
                    action=r.action,
                    user_name=r.user.name if r.user else "System",
                    details=r.details,
                    status=r.status or "SUCCESS",
                    timestamp=r.created_at
                )
            )

    return DashboardSummaryOut(
        total_threats=total_threats,
        critical_threats=critical_threats,
        high_threats=high_threats,
        medium_threats=medium_threats,
        low_threats=low_threats,
        new_threats_today=new_threats_today,
        active_sources=active_sources,
        last_sync=last_sync,
        data_freshness=data_freshness,
        last_feed_sync=last_feed_sync,
        active_watchlist_count=active_watchlist_count,
        open_investigations_count=open_investigations_count,
        unread_alerts_count=unread_alerts_count,
        feed_health_summary=feed_health_overview,
        recent_security_activities=recent_security_activities,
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
    Returns actual country threat distribution ordered by threat count descending.
    Computes genuine critical counts and top threat type from DB records.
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
        .scalar() or 0
    )

    country_list = []
    if total_with_country > 0:
        for c_name, c_code, cnt in results:
            pct = round((cnt / total_with_country) * 100, 2)
            crit_cnt = (
                db.query(func.count(Threat.id))
                .filter(
                    Threat.country == c_name,
                    Threat.severity == SeverityLevel.CRITICAL.value,
                )
                .scalar() or 0
            )
            top_type_row = (
                db.query(Threat.threat_type, func.count(Threat.id).label("tc"))
                .filter(Threat.country == c_name)
                .group_by(Threat.threat_type)
                .order_by(func.count(Threat.id).desc())
                .first()
            )
            from app.ingestors.alienvault import COUNTRY_NAME_TO_ISO
            resolved_code = c_code or COUNTRY_NAME_TO_ISO.get((c_name or "").strip().lower()) or "XX"
            country_list.append(CountryThreatCount(
                country=c_name or "Unknown",
                country_code=resolved_code,
                count=cnt,
                critical_count=crit_cnt,
                top_threat_type=str(top_type_row[0]) if top_type_row else None,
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
    Returns actual threat category distribution breakdown from DB records.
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

    total_count = sum(cnt for _, cnt in results)

    distribution = []
    if total_count > 0:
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
    Returns source health status, last sync timestamp, last success timestamp, records count, and error state.
    Statuses: Connected, Failed, Not Configured, Rate Limited, Degraded.
    """
    ensure_default_sources_registered(db)
    sources = db.query(ThreatSource).order_by(ThreatSource.id.asc()).all()
    
    items = []
    for src in sources:
        record_count = (
            db.query(func.count(ThreatSourceMapping.id))
            .filter(ThreatSourceMapping.source_id == src.id)
            .scalar() or 0
        )

        ingestor = get_ingestor_for_source_name(src.name)
        configured = ingestor.is_configured() if ingestor else False
        latest_log = (
            db.query(FeedSyncLog)
            .filter(FeedSyncLog.source_id == src.id)
            .order_by(FeedSyncLog.started_at.desc(), FeedSyncLog.id.desc())
            .first()
        )
        health_status, _ = compute_source_health(src, configured, latest_log)

        items.append(SourceHealthItem(
            source_id=src.id,
            source=src.name,
            status=health_status,
            last_sync=src.last_sync_at,
            last_success=src.last_success_at,
            records=record_count,
            errors=src.last_error
        ))

    return DashboardSourceHealthOut(sources=items)
