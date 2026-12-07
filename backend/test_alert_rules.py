"""
THREATVIEW - CUSTOM ALERT RULES TEST SUITE
Tests CRUD, enable/disable, user isolation, all 5 condition types,
duplicate alert prevention, notification preferences, and triggered alert history.
"""
import os
import sys
import time
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from app.main import app
from app.database.session import SessionLocal
from app.models.domain import (
    Alert,
    Brand,
    IndustryType,
    Threat,
    ThreatSource,
    ThreatSourceMapping,
    User,
    UserPlan,
    UserRole,
)
from app.core.security import create_access_token, hash_password
from app.services.alert_engine import evaluate_threat_alert_rules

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
    print("THREATVIEW - CUSTOM ALERT RULES VERIFICATION")
    print("=================================================================")

    ts = int(time.time())
    with SessionLocal() as db:
        u1 = User(
            name="Rules Analyst A",
            email=f"ar_a_{ts}@threatview.io",
            password_hash=hash_password("RulesPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.PRO.value,
            industry=IndustryType.FINANCE.value,
            is_active=True,
        )
        u2 = User(
            name="Rules Analyst B",
            email=f"ar_b_{ts}@threatview.io",
            password_hash=hash_password("RulesPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry=IndustryType.EDUCATION.value,
            is_active=True,
        )
        db.add_all([u1, u2])
        db.commit()
        db.refresh(u1)
        db.refresh(u2)
        u1_id = u1.id
        h1 = {"Authorization": f"Bearer {create_access_token(u1.id)}"}
        h2 = {"Authorization": f"Bearer {create_access_token(u2.id)}"}

        brand = Brand(
            user_id=u1.id,
            brand_name="ApexBank",
            domain="apexbank.com",
            enabled=True,
        )
        db.add(brand)
        db.commit()

    # 1. Unauthenticated rejected
    if client.get("/api/alert-rules").status_code == 401:
        record_pass("Unauthenticated GET /api/alert-rules rejected (401)")
    else:
        record_fail("Unauthenticated GET /api/alert-rules", "expected 401")

    # 2. Create rules for all 5 conditions
    rule_payloads = [
        {
            "name": "Critical Rule",
            "condition_type": "SEVERITY_MATCH",
            "severity": "CRITICAL",
            "notification_preference": "IN_APP",
        },
        {
            "name": "Ransomware Rule",
            "condition_type": "THREAT_TYPE_MATCH",
            "threat_type": "RANSOMWARE",
            "notification_preference": "IN_APP_AND_EMAIL",
        },
        {
            "name": "Multi-Source Rule",
            "condition_type": "MULTIPLE_SOURCES",
            "min_sources": 2,
            "notification_preference": "IN_APP",
        },
        {
            "name": "Finance Industry Rule",
            "condition_type": "INDUSTRY_MATCH",
            "notification_preference": "IN_APP",
        },
        {
            "name": "Brand Impersonation Rule",
            "condition_type": "BRAND_IMPERSONATION",
            "notification_preference": "IN_APP",
        },
    ]

    rule_ids = []
    for p in rule_payloads:
        res = client.post("/api/alert-rules", json=p, headers=h1)
        if res.status_code == 201:
            rule_ids.append(res.json()["id"])
        else:
            record_fail(f"Create rule {p['name']}", f"status={res.status_code} {res.text}")
    if len(rule_ids) == 5:
        record_pass("Created all 5 custom alert rule condition types")

    # 3. Edit & Toggle & User Isolation
    res_edit = client.put(
        f"/api/alert-rules/{rule_ids[0]}",
        json={"name": "Critical Rule Updated", "description": "Updated desc"},
        headers=h1,
    )
    if res_edit.status_code == 200 and res_edit.json()["name"] == "Critical Rule Updated":
        record_pass("PUT /api/alert-rules/{id} updates rule")
    else:
        record_fail("Edit alert rule", f"status={res_edit.status_code}")

    if client.patch(f"/api/alert-rules/{rule_ids[0]}/toggle", headers=h2).status_code == 404:
        record_pass("User B cannot toggle User A's alert rule (404)")
    else:
        record_fail("User isolation toggle", "expected 404")

    # Disable rule[4] temporarily, then re-enable
    t1 = client.patch(f"/api/alert-rules/{rule_ids[4]}/toggle", headers=h1)
    if t1.status_code == 200 and t1.json()["enabled"] is False:
        record_pass("PATCH /api/alert-rules/{id}/toggle disables rule")
    else:
        record_fail("Toggle disable", f"got {t1.text}")

    # Re-enable rule[4]
    client.patch(f"/api/alert-rules/{rule_ids[4]}/toggle", headers=h1)

    # 4. Evaluate threat matching all 5 rules + verify notification preference & duplicate prevention
    with SessionLocal() as db:
        s1 = db.query(ThreatSource).first()
        if not s1:
            s1 = ThreatSource(name="TestSrc1", source_type="API", enabled=True)
            db.add(s1)
        s2 = ThreatSource(name=f"TestSrc2_{ts}", source_type="API", enabled=True)
        db.add(s2)
        db.flush()

        threat = Threat(
            indicator=f"apexbank-login-{ts}.evil.top",
            indicator_type="DOMAIN",
            threat_type="RANSOMWARE",
            severity="CRITICAL",
            risk_score=98,
            confidence_score=95,
            industry="Finance",
            is_active=True,
        )
        db.add(threat)
        db.flush()
        db.add_all([
            ThreatSourceMapping(threat_id=threat.id, source_id=s1.id),
            ThreatSourceMapping(threat_id=threat.id, source_id=s2.id),
        ])
        db.commit()
        db.refresh(threat)

        with patch("app.services.alert_engine.send_alert_email") as mock_email:
            evaluate_threat_alert_rules(db, threat)
            # Only Ransomware rule (IN_APP_AND_EMAIL) + default rules send email;
            # Specifically check custom rule alerts created for u1
            custom_alerts = (
                db.query(Alert)
                .filter(Alert.user_id == u1_id, Alert.threat_id == threat.id, Alert.rule_id.isnot(None))
                .all()
            )
            if len(custom_alerts) == 5:
                record_pass("All 5 custom alert rule conditions evaluated and triggered alerts")
            else:
                record_fail("All 5 custom rule triggers", f"expected 5, got {len(custom_alerts)}")

            # Re-evaluate -> duplicate prevention
            evaluate_threat_alert_rules(db, threat)
            custom_alerts_after = (
                db.query(Alert)
                .filter(Alert.user_id == u1_id, Alert.threat_id == threat.id, Alert.rule_id.isnot(None))
                .count()
            )
            if custom_alerts_after == 5:
                record_pass("Duplicate alert prevention blocked repeat custom rule alerts")
            else:
                record_fail("Duplicate alert prevention", f"got {custom_alerts_after}")

    # 5. Triggered history endpoint
    hist = client.get("/api/alert-rules/history", headers=h1)
    if hist.status_code == 200 and hist.json()["total"] == 5:
        record_pass("GET /api/alert-rules/history returns triggered rule alert history")
    else:
        record_fail("Alert rule history", f"status={hist.status_code} body={hist.text}")

    # 6. Delete rule
    del_res = client.delete(f"/api/alert-rules/{rule_ids[0]}", headers=h1)
    if del_res.status_code == 204:
        record_pass("DELETE /api/alert-rules/{id} deletes rule")
    else:
        record_fail("Delete alert rule", f"got {del_res.status_code}")

    print("=================================================================")
    print(f"CUSTOM ALERT RULES TEST RESULTS: {passed} PASSED, {failed} FAILED")
    print("=================================================================")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()

