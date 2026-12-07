import csv
import io
from typing import Optional
from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models.domain import User, Threat, ThreatSource, ThreatSourceMapping
from app.api.deps import require_pro
from app.core.rate_limit import check_export_rate_limit
from app.services.audit import create_audit_log

router = APIRouter(prefix="/exports", tags=["exports"])


@router.get("/threats.csv")
def export_threats_csv(
    threat_type: Optional[str] = Query(None, description="Filter by threat type"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    country: Optional[str] = Query(None, description="Filter by country"),
    limit: int = Query(1000, ge=1, le=10000, description="Maximum number of rows to export"),
    _: None = Depends(check_export_rate_limit),
    current_user: User = Depends(require_pro),
    db: Session = Depends(get_db)
):
    """
    Exports threat IoC data as a CSV file.
    Required Columns:
    indicator, indicator_type, threat_type, severity, risk_score, confidence_score, country, source, first_seen, last_seen
    """
    query = db.query(Threat)

    if threat_type:
        query = query.filter(Threat.threat_type.ilike(f"%{threat_type}%"))
    if severity:
        query = query.filter(Threat.severity == severity.upper())
    if country:
        query = query.filter(Threat.country.ilike(f"%{country}%"))

    threats = query.order_by(Threat.id.desc()).limit(limit).all()

    # Pre-fetch mapped source names for performance
    threat_ids = [t.id for t in threats]
    mappings = (
        db.query(ThreatSourceMapping.threat_id, ThreatSource.name)
        .join(ThreatSource, ThreatSourceMapping.source_id == ThreatSource.id)
        .filter(ThreatSourceMapping.threat_id.in_(threat_ids))
        .all()
    ) if threat_ids else []

    source_map = {}
    for tid, src_name in mappings:
        if tid not in source_map:
            source_map[tid] = []
        if src_name and src_name not in source_map[tid]:
            source_map[tid].append(src_name)

    output = io.StringIO()
    writer = csv.writer(output)

    # Write CSV Header
    writer.writerow([
        "indicator",
        "indicator_type",
        "threat_type",
        "severity",
        "risk_score",
        "confidence_score",
        "country",
        "source",
        "first_seen",
        "last_seen"
    ])

    for t in threats:
        sources_str = ", ".join(source_map.get(t.id, [])) if source_map.get(t.id) else "ThreatView Ingestion"
        writer.writerow([
            t.indicator,
            t.indicator_type,
            t.threat_type,
            t.severity,
            t.risk_score,
            t.confidence_score,
            t.country or "Global",
            sources_str,
            t.first_seen.strftime("%Y-%m-%d %H:%M:%S") if t.first_seen else "",
            t.last_seen.strftime("%Y-%m-%d %H:%M:%S") if t.last_seen else ""
        ])

    csv_data = output.getvalue()
    output.close()

    create_audit_log(
        db,
        action="EXPORT_THREATS_CSV",
        user_id=current_user.id,
        details=f"User exported {len(threats)} threat indicators as CSV"
    )

    filename = "threatview_threats_export.csv"
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename={filename}",
            "Content-Type": "text/csv; charset=utf-8"
        }
    )
