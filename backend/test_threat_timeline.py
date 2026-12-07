"""
THREATVIEW - THREAT INVESTIGATION TIMELINE TEST SUITE
Verifies chronological timeline generation from actual database records:
first_seen, initial source, subsequent sources, severity changes,
investigation/alert events, and last_seen.
"""
import os
import sys
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from app.main import app
from app.database.session import SessionLocal
from app.models.domain import (
    Alert,
    Threat,
    ThreatEvent,
    ThreatSource,
    ThreatSourceMapping,
    User,
    UserPlan,
    UserRole,
    IndustryType,
)
from app.core.security import hash_password

client = TestClient(app)
passed = 0
failed = 0


def record_pass(name: str):
    global passed
    passed += 1
    print(f"  [PASS] {name}")


def record_fail(name: str, reason: str):
    global failed
    failed += 1
    print(f"  [FAIL] {name} - {reason}")


def run_tests():
    print("=================================================================")
    print("THREATVIEW - THREAT INVESTIGATION TIMELINE VERIFICATION")
    print("=================================================================")

    ts = int(time.time())
    base_time = datetime(2026, 11, 10, 10, 0, 0, tzinfo=timezone.utc)

    with SessionLocal() as db:
        user = User(
            name="Timeline Tester",
            email=f"tl_user_{ts}@threatview.io",
            password_hash=hash_password("TimelinePass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry=IndustryType.FINANCE.value,
            is_active=True,
        )
        db.add(user)

        src1 = db.query(ThreatSource).filter(ThreatSource.name == "PhishTank").first()
        if not src1:
            src1 = ThreatSource(name="PhishTank", source_type="COMMUNITY_FEED", enabled=True)
            db.add(src1)

        src2 = db.query(ThreatSource).filter(ThreatSource.name == "AlienVault OTX").first()
        if not src2:
            src2 = ThreatSource(name="AlienVault OTX", source_type="API", enabled=True)
            db.add(src2)

        db.flush()

        threat = Threat(
            indicator=f"192.0.2.{ts % 200 + 10}",
            indicator_type="IP",
            threat_type="RANSOMWARE",
            severity="CRITICAL",
            risk_score=95,
            confidence_score=92,
            first_seen=base_time,
            last_seen=base_time + timedelta(hours=6),
            created_at=base_time,
            updated_at=base_time + timedelta(hours=6),
        )
        db.add(threat)
        db.flush()

        m1 = ThreatSourceMapping(
            threat_id=threat.id,
            source_id=src1.id,
            external_id="EXT-101",
            created_at=base_time + timedelta(minutes=5),
        )
        m2 = ThreatSourceMapping(
            threat_id=threat.id,
            source_id=src2.id,
            external_id="OTX-999",
            created_at=base_time + timedelta(hours=2),
        )
        sev_evt = ThreatEvent(
            threat_id=threat.id,
            event_type="SEVERITY_CHANGED",
            title="Severity Escalated",
            description="Severity escalated from HIGH to CRITICAL after multi-source corroboration.",
            source_name=src2.name,
            old_severity="HIGH",
            new_severity="CRITICAL",
            occurred_at=base_time + timedelta(hours=3),
        )
        inv_evt = ThreatEvent(
            threat_id=threat.id,
            event_type="INVESTIGATION_EVENT",
            title="Linked to Incident #42",
            description="Analyst linked indicator to active ransomware triage.",
            occurred_at=base_time + timedelta(hours=4),
        )
        alert = Alert(
            user_id=user.id,
            threat_id=threat.id,
            alert_type="CRITICAL_THREAT",
            title="Critical Ransomware Indicator Detected",
            message="Triggered SOC alert for critical ransomware IP.",
            severity="CRITICAL",
            created_at=base_time + timedelta(hours=5),
        )
        db.add_all([m1, m2, sev_evt, inv_evt, alert])
        db.commit()
        threat_id = threat.id

    r = client.get(f"/api/threats/{threat_id}")
    if r.status_code != 200:
        record_fail("GET /api/threats/{id}", f"status={r.status_code} {r.text}")
        sys.exit(1)

    timeline = r.json()["timeline"]
    event_types = [e["event_type"] for e in timeline]

    # Check required event types
    for expected in [
        "FIRST_DETECTED",
        "INITIAL_SOURCE",
        "SUBSEQUENT_SOURCE",
        "SEVERITY_CHANGED",
        "INVESTIGATION_EVENT",
        "ALERT_TRIGGERED",
        "LAST_OBSERVED",
    ]:
        if expected in event_types:
            record_pass(f"Timeline includes {expected} from DB")
        else:
            record_fail(f"Timeline includes {expected}", f"got {event_types}")

    # Check chronological order
    parsed_times = [datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")) for e in timeline]
    if all(parsed_times[i] <= parsed_times[i + 1] for i in range(len(parsed_times) - 1)):
        record_pass("Timeline events are strictly sorted in chronological order")
    else:
        record_fail("Chronological ordering", f"timestamps out of order: {parsed_times}")

    # Check severity transition metadata
    sev_items = [e for e in timeline if e["event_type"] == "SEVERITY_CHANGED"]
    if sev_items and sev_items[0].get("old_severity") == "HIGH" and sev_items[0].get("new_severity") == "CRITICAL":
        record_pass("Severity change preserves old_severity and new_severity")
    else:
        record_fail("Severity change metadata", f"got {sev_items}")

    # Check 404 for missing threat
    r404 = client.get("/api/threats/9999999")
    if r404.status_code == 404:
        record_pass("Missing threat ID returns 404")
    else:
        record_fail("Missing threat ID 404", f"got {r404.status_code}")

    print("=================================================================")
    print(f"THREAT TIMELINE TEST RESULTS: {passed} PASSED, {failed} FAILED")
    print("=================================================================")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()

