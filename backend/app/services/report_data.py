from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.models.domain import Threat, ThreatSource, ThreatSourceMapping, SeverityLevel, ThreatType


def get_weekly_report_data(db: Session) -> Dict[str, Any]:
    """
    Computes dynamic statistics and constructs executive summary
    for the 7-day reporting period.
    """
    now = datetime.now(timezone.utc)
    start_period = now - timedelta(days=7)
    prev_start_period = now - timedelta(days=14)

    # 1. Total threats and counts in current period vs previous period
    total_threats = db.query(Threat).count()
    
    period_threats = db.query(Threat).filter(Threat.created_at >= start_period).count()
    prev_period_threats = db.query(Threat).filter(
        Threat.created_at >= prev_start_period,
        Threat.created_at < start_period
    ).count()

    # 2. Severity distribution
    severity_counts = {
        "CRITICAL": db.query(Threat).filter(Threat.severity == SeverityLevel.CRITICAL.value).count(),
        "HIGH": db.query(Threat).filter(Threat.severity == SeverityLevel.HIGH.value).count(),
        "MEDIUM": db.query(Threat).filter(Threat.severity == SeverityLevel.MEDIUM.value).count(),
        "LOW": db.query(Threat).filter(Threat.severity == SeverityLevel.LOW.value).count(),
    }
    critical_count = severity_counts["CRITICAL"]
    high_count = severity_counts["HIGH"]

    # 3. Ransomware & Phishing activity change %
    curr_ransomware = db.query(Threat).filter(
        Threat.created_at >= start_period,
        Threat.threat_type.ilike("%RANSOMWARE%")
    ).count()
    prev_ransomware = db.query(Threat).filter(
        Threat.created_at >= prev_start_period,
        Threat.created_at < start_period,
        Threat.threat_type.ilike("%RANSOMWARE%")
    ).count()
    
    if prev_ransomware > 0:
        ransomware_pct_change = round(((curr_ransomware - prev_ransomware) / prev_ransomware) * 100.0, 1)
    else:
        ransomware_pct_change = 0.0 if curr_ransomware == 0 else 100.0

    curr_phishing = db.query(Threat).filter(
        Threat.created_at >= start_period,
        Threat.threat_type.ilike("%PHISH%")
    ).count()
    prev_phishing = db.query(Threat).filter(
        Threat.created_at >= prev_start_period,
        Threat.created_at < start_period,
        Threat.threat_type.ilike("%PHISH%")
    ).count()

    if prev_phishing > 0:
        phishing_pct_change = round(((curr_phishing - prev_phishing) / prev_phishing) * 100.0, 1)
    else:
        phishing_pct_change = 0.0 if curr_phishing == 0 else 100.0

    # 4. Top Country
    country_rows = (
        db.query(Threat.country, func.count(Threat.id).label("cnt"))
        .filter(Threat.country.isnot(None), Threat.country != "")
        .group_by(Threat.country)
        .order_by(func.count(Threat.id).desc())
        .limit(5)
        .all()
    )
    top_country = country_rows[0][0] if country_rows else "Global Networks"
    country_distribution = [{"country": r[0], "count": r[1]} for r in country_rows]

    # 5. Top Threat Types
    type_rows = (
        db.query(Threat.threat_type, func.count(Threat.id).label("cnt"))
        .group_by(Threat.threat_type)
        .order_by(func.count(Threat.id).desc())
        .limit(5)
        .all()
    )
    top_threat_types = [{"threat_type": r[0], "count": r[1]} for r in type_rows]

    # 6. Daily Trends for 7 days
    daily_trends = []
    for i in range(6, -1, -1):
        day_start = (now - timedelta(days=i)).replace(hour=0, minute=0, second=0, microsecond=0)
        day_end = day_start + timedelta(days=1)
        cnt = db.query(Threat).filter(Threat.created_at >= day_start, Threat.created_at < day_end).count()
        daily_trends.append({
            "date": day_start.strftime("%Y-%m-%d"),
            "count": cnt
        })

    # 7. Top Critical IoCs
    critical_iocs_objs = (
        db.query(Threat)
        .filter(Threat.severity.in_([SeverityLevel.CRITICAL.value, SeverityLevel.HIGH.value]))
        .order_by(Threat.risk_score.desc(), Threat.created_at.desc())
        .limit(10)
        .all()
    )
    critical_iocs = [
        {
            "id": t.id,
            "indicator": t.indicator,
            "indicator_type": t.indicator_type,
            "threat_type": t.threat_type,
            "severity": t.severity,
            "risk_score": t.risk_score,
            "country": t.country or "Global",
            "first_seen": t.first_seen.strftime("%Y-%m-%d") if t.first_seen else "N/A"
        }
        for t in critical_iocs_objs
    ]

    # 8. Source Health Summary
    sources = db.query(ThreatSource).all()
    source_health = [
        {
            "name": s.name,
            "enabled": s.enabled,
            "last_sync": s.last_sync_at.strftime("%Y-%m-%d %H:%M") if s.last_sync_at else "Pending"
        }
        for s in sources
    ]

    # 9. Dynamic Executive Summary Text
    executive_summary = (
        f"ThreatView identified {total_threats} threat indicators during the reporting period "
        f"({start_period.strftime('%b %d, %Y')} to {now.strftime('%b %d, %Y')}). "
        f"Ransomware activity changed by {ransomware_pct_change:+.1f}%, while Phishing activity changed by {phishing_pct_change:+.1f}%. "
        f"The highest concentration of threat activity was observed in {top_country}. "
        f"Security operations teams are advised to prioritize immediate blocklist enforcement for "
        f"{critical_count} critical severity indicators and review target sector mitigations."
    )

    # 10. Recommendations list
    recommendations = [
        "Enforce automated egress filtering for all critical severity IP and domain IoCs.",
        "Update email security gateway rule sets with newly identified phishing indicator hashes.",
        "Conduct targeted phishing simulation campaigns for high-risk industry segments.",
        "Verify backup integrity and immutable snapshots against evolving ransomware indicators.",
        "Ensure continuous multi-feed correlation across active intelligence sources."
    ]

    return {
        "report_title": "Weekly Threat Landscape",
        "generated_at": now.strftime("%Y-%m-%d %H:%M UTC"),
        "reporting_period": f"{start_period.strftime('%Y-%m-%d')} to {now.strftime('%Y-%m-%d')}",
        "total_threats": total_threats,
        "period_threats": period_threats,
        "critical_threats": critical_count,
        "high_threats": high_count,
        "severity_distribution": severity_counts,
        "ransomware_pct_change": ransomware_pct_change,
        "phishing_pct_change": phishing_pct_change,
        "top_country": top_country,
        "executive_summary": executive_summary,
        "country_distribution": country_distribution,
        "top_threat_types": top_threat_types,
        "daily_trends": daily_trends,
        "critical_iocs": critical_iocs,
        "source_health": source_health,
        "recommendations": recommendations
    }
