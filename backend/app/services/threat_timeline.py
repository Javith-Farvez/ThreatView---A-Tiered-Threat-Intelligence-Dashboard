from datetime import datetime, timezone
from typing import List
from sqlalchemy.orm import Session

from app.models.domain import Alert, Threat, ThreatEvent
from app.schemas.threat import TimelineEventOut


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def build_threat_timeline(db: Session, threat: Threat) -> List[TimelineEventOut]:
    """
    Constructs a strictly chronological Threat Investigation Timeline
    from actual database records only (Threat, ThreatSourceMapping, ThreatEvent, Alert).
    """
    events: List[TimelineEventOut] = []

    # 1. Source detections ordered chronologically from ThreatSourceMapping
    ordered_mappings = sorted(
        list(threat.mappings or []),
        key=lambda m: _to_utc(m.created_at),
    )
    initial_source_name = (
        ordered_mappings[0].source.name
        if ordered_mappings and ordered_mappings[0].source
        else None
    )

    # 2. First detected timestamp
    first_seen_dt = threat.first_seen or threat.created_at
    if first_seen_dt:
        discovered_via = f" via {initial_source_name}" if initial_source_name else ""
        events.append(
            TimelineEventOut(
                event_type="FIRST_DETECTED",
                title="First Detected",
                timestamp=first_seen_dt,
                description=f"Indicator '{threat.indicator}' first detected{discovered_via}.",
                source_name=initial_source_name,
                new_severity=threat.severity,
                category="detection",
            )
        )

    # 3. Initial source & subsequent source detections from actual mappings
    for idx, mapping in enumerate(ordered_mappings):
        src_name = mapping.source.name if mapping.source else f"Source #{mapping.source_id}"
        ext_info = f" (Ref: {mapping.external_id})" if mapping.external_id else ""
        if idx == 0:
            events.append(
                TimelineEventOut(
                    event_type="INITIAL_SOURCE",
                    title=f"Discovered in {src_name}",
                    timestamp=mapping.created_at,
                    description=f"Primary source record ingested from '{src_name}'{ext_info}.",
                    source_name=src_name,
                    category="source",
                )
            )
        else:
            events.append(
                TimelineEventOut(
                    event_type="SUBSEQUENT_SOURCE",
                    title=f"Subsequent Detection: {src_name}",
                    timestamp=mapping.created_at,
                    description=f"Indicator independently corroborated by '{src_name}'{ext_info}.",
                    source_name=src_name,
                    category="source",
                )
            )

    # 4. Recorded ThreatEvent rows (severity changes, investigation events, etc.)
    db_events = (
        db.query(ThreatEvent)
        .filter(ThreatEvent.threat_id == threat.id)
        .order_by(ThreatEvent.occurred_at.asc(), ThreatEvent.id.asc())
        .all()
    )
    for evt in db_events:
        # FIRST_DETECTED and SOURCE_DETECTED are already represented from Threat/Mappings above
        if evt.event_type in ("FIRST_DETECTED", "SOURCE_DETECTED"):
            continue
        category = "severity" if evt.event_type == "SEVERITY_CHANGED" else "investigation"
        events.append(
            TimelineEventOut(
                event_type=evt.event_type,
                title=evt.title,
                timestamp=evt.occurred_at,
                description=evt.description,
                source_name=evt.source_name,
                old_severity=evt.old_severity,
                new_severity=evt.new_severity,
                category=category,
            )
        )

    # 5. Related Alert events from database
    related_alerts = (
        db.query(Alert)
        .filter(Alert.threat_id == threat.id)
        .order_by(Alert.created_at.asc(), Alert.id.asc())
        .all()
    )
    for alert in related_alerts:
        events.append(
            TimelineEventOut(
                event_type="ALERT_TRIGGERED",
                title=f"Alert Triggered: {alert.title}",
                timestamp=alert.created_at,
                description=alert.message,
                new_severity=alert.severity,
                category="investigation",
            )
        )

    # 6. Last observed timestamp
    last_seen_dt = threat.last_seen or threat.updated_at
    if last_seen_dt:
        events.append(
            TimelineEventOut(
                event_type="LAST_OBSERVED",
                title="Last Observed",
                timestamp=last_seen_dt,
                description=f"Most recent observation recorded with severity {threat.severity} (Risk Score {threat.risk_score}/100).",
                new_severity=threat.severity,
                category="observation",
            )
        )

    # Sort strictly in chronological order (oldest -> newest)
    events.sort(key=lambda e: _to_utc(e.timestamp))
    return events

