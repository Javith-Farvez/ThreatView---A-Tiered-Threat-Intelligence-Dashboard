"""
THREATVIEW - INCIDENT INVESTIGATION MANAGEMENT TEST SUITE
Tests creation, indicator linking/unlinking, analyst assignment, notes,
status transitions (Open, In Progress, Under Review, Resolved, Closed),
RBAC authorization (creator/assignee/admin only, non-authorized 403),
activity history tracking, and audit logging.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from app.main import app
from app.database.session import SessionLocal
from app.models.domain import (
    AuditLog,
    IndustryType,
    Investigation,
    InvestigationActivity,
    InvestigationIndicator,
    InvestigationNote,
    Threat,
    ThreatEvent,
    User,
    UserPlan,
    UserRole,
)
from app.core.security import create_access_token, hash_password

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
    print("THREATVIEW - INCIDENT INVESTIGATION MANAGEMENT VERIFICATION")
    print("=================================================================")

    ts = int(time.time())
    with SessionLocal() as db:
        admin = User(
            name="SOC Admin",
            email=f"inv_admin_{ts}@threatview.io",
            password_hash=hash_password("AdminPass123!"),
            role=UserRole.ADMIN.value,
            plan=UserPlan.PRO.value,
            industry=IndustryType.TECHNOLOGY.value,
            is_active=True,
        )
        lead = User(
            name="Lead Analyst",
            email=f"inv_lead_{ts}@threatview.io",
            password_hash=hash_password("LeadPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.PRO.value,
            industry=IndustryType.FINANCE.value,
            is_active=True,
        )
        analyst = User(
            name="Triage Analyst",
            email=f"inv_analyst_{ts}@threatview.io",
            password_hash=hash_password("AnalystPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry=IndustryType.FINANCE.value,
            is_active=True,
        )
        stranger = User(
            name="Unauthorized User",
            email=f"inv_stranger_{ts}@threatview.io",
            password_hash=hash_password("StrangerPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry=IndustryType.EDUCATION.value,
            is_active=True,
        )
        db.add_all([admin, lead, analyst, stranger])

        t1 = Threat(
            indicator=f"198.51.100.{(ts % 200) + 1}",
            indicator_type="IP",
            threat_type="BOTNET",
            severity="HIGH",
            risk_score=85,
            confidence_score=90,
            is_active=True,
        )
        t2 = Threat(
            indicator=f"malicious-{ts}.example",
            indicator_type="DOMAIN",
            threat_type="PHISHING",
            severity="CRITICAL",
            risk_score=95,
            confidence_score=95,
            is_active=True,
        )
        db.add_all([t1, t2])
        db.commit()

        admin_h = {"Authorization": f"Bearer {create_access_token(admin.id)}"}
        lead_h = {"Authorization": f"Bearer {create_access_token(lead.id)}"}
        analyst_h = {"Authorization": f"Bearer {create_access_token(analyst.id)}"}
        stranger_h = {"Authorization": f"Bearer {create_access_token(stranger.id)}"}

        t1_id = t1.id
        t2_id = t2.id
        analyst_id = analyst.id

    # 1. Unauthenticated blocked
    if client.get("/api/investigations").status_code == 401:
        record_pass("Unauthenticated GET /api/investigations rejected (401)")
    else:
        record_fail("Unauthenticated GET /api/investigations", "expected 401")

    # 2. Create investigation with linked indicator and assigned analyst
    create_payload = {
        "title": "Operation RedTide - C2 Intrusion",
        "description": "Suspected nation-state beaconing and credential harvesting campaign.",
        "severity": "CRITICAL",
        "assigned_to_id": analyst_id,
        "threat_ids": [t1_id],
    }
    res_create = client.post("/api/investigations", json=create_payload, headers=lead_h)
    if res_create.status_code == 201:
        inv_data = res_create.json()
        inv_id = inv_data["id"]
        if (
            inv_data["case_number"].startswith("INV-")
            and inv_data["status"] == "Open"
            and inv_data["linked_indicators_count"] == 1
            and inv_data["assigned_to_id"] == analyst_id
        ):
            record_pass("Created investigation with case #, assigned analyst, and linked IoC")
        else:
            record_fail("Created investigation payload", f"unexpected data: {inv_data}")
    else:
        record_fail("Create investigation", f"status={res_create.status_code} {res_create.text}")
        sys.exit(1)

    # 3. Unauthorized access protection (Stranger blocked with 403)
    if client.get(f"/api/investigations/{inv_id}", headers=stranger_h).status_code == 403:
        record_pass("Unauthorized user blocked from GET /api/investigations/{id} (403)")
    else:
        record_fail("Unauthorized GET", "expected 403")

    if client.put(f"/api/investigations/{inv_id}", json={"status": "Closed"}, headers=stranger_h).status_code == 403:
        record_pass("Unauthorized user blocked from updating investigation (403)")
    else:
        record_fail("Unauthorized PUT", "expected 403")

    # 4. Assigned analyst can access and update status through all lifecycle stages
    for st in ["In Progress", "Under Review", "Resolved", "Closed"]:
        res_st = client.put(f"/api/investigations/{inv_id}", json={"status": st}, headers=analyst_h)
        if res_st.status_code != 200 or res_st.json()["status"] != st:
            record_fail(f"Status transition to {st}", f"got {res_st.status_code}")
            break
    else:
        record_pass("Assigned analyst transitioned investigation through In Progress, Under Review, Resolved, Closed")

    # 5. Link additional indicator and unlink
    res_link = client.post(
        f"/api/investigations/{inv_id}/indicators",
        json={"threat_ids": [t2_id]},
        headers=analyst_h,
    )
    if res_link.status_code == 200 and res_link.json()["linked_indicators_count"] == 2:
        record_pass("Linked additional threat indicator to investigation")
    else:
        record_fail("Link indicator", f"status={res_link.status_code} {res_link.text}")

    res_unlink = client.delete(
        f"/api/investigations/{inv_id}/indicators/{t2_id}",
        headers=analyst_h,
    )
    if res_unlink.status_code == 200 and res_unlink.json()["linked_indicators_count"] == 1:
        record_pass("Unlinked threat indicator from investigation")
    else:
        record_fail("Unlink indicator", f"status={res_unlink.status_code}")

    # 6. Add investigation note
    res_note = client.post(
        f"/api/investigations/{inv_id}/notes",
        json={"content": "Host quarantined via EDR. Firewall rules updated to block C2 IP."},
        headers=analyst_h,
    )
    if res_note.status_code == 201 and "EDR" in res_note.json()["content"]:
        record_pass("Added analyst investigation note")
    else:
        record_fail("Add investigation note", f"status={res_note.status_code}")

    # 7. Detail endpoint includes linked IoCs, notes, and activity history
    res_detail = client.get(f"/api/investigations/{inv_id}", headers=lead_h)
    if res_detail.status_code == 200:
        d = res_detail.json()
        actions = [a["action"] for a in d["activities"]]
        if (
            len(d["linked_indicators"]) == 1
            and len(d["notes"]) == 1
            and "CREATED" in actions
            and "ASSIGNED" in actions
            and "STATUS_CHANGED" in actions
            and "NOTE_ADDED" in actions
        ):
            record_pass("Detail endpoint returns linked indicators, notes, and activity history")
        else:
            record_fail("Detail payload verification", f"activities={actions}, notes={len(d['notes'])}")
    else:
        record_fail("Get detail", f"status={res_detail.status_code}")

    # 8. Threat Investigation Timeline reflects INVESTIGATION_EVENT
    res_threat = client.get(f"/api/threats/{t1_id}")
    if res_threat.status_code == 200:
        timeline_events = [e["event_type"] for e in res_threat.json()["timeline"]]
        if "INVESTIGATION_EVENT" in timeline_events:
            record_pass("Threat timeline reflects investigation linking event")
        else:
            record_fail("Threat timeline event", f"got {timeline_events}")
    else:
        record_fail("Threat detail timeline check", f"status={res_threat.status_code}")

    # 9. Audit log created
    with SessionLocal() as db:
        created_audit = (
            db.query(AuditLog)
            .filter(AuditLog.action == "INVESTIGATION_CREATED")
            .first()
        )
        if created_audit:
            record_pass("Investigation creation persisted in AuditLog")
        else:
            record_fail("Audit log for investigation", "none found")

    print("=================================================================")
    print(f"INVESTIGATION MANAGEMENT TEST RESULTS: {passed} PASSED, {failed} FAILED")
    print("=================================================================")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()

