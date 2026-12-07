"""
THREATVIEW - WATCHLIST MANAGEMENT TEST SUITE
Tests user-specific watchlists, indicator validation (IP/DOMAIN/URL/HASH/EMAIL),
custom notes, live threat status resolution, user isolation, and watchlist alert triggering.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from app.main import app
from app.database.session import SessionLocal
from app.models.domain import Alert, IndustryType, Threat, User, UserPlan, UserRole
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
    print("THREATVIEW - WATCHLIST MANAGEMENT VERIFICATION")
    print("=================================================================")

    ts = int(time.time())
    with SessionLocal() as db:
        u1 = User(
            name="Watchlist User A",
            email=f"wl_a_{ts}@threatview.io",
            password_hash=hash_password("WatchPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry=IndustryType.FINANCE.value,
            is_active=True,
        )
        u2 = User(
            name="Watchlist User B",
            email=f"wl_b_{ts}@threatview.io",
            password_hash=hash_password("WatchPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry=IndustryType.HEALTHCARE.value,
            is_active=True,
        )
        db.add_all([u1, u2])
        db.commit()
        db.refresh(u1)
        db.refresh(u2)
        u1_id = u1.id
        h1 = {"Authorization": f"Bearer {create_access_token(u1.id)}"}
        h2 = {"Authorization": f"Bearer {create_access_token(u2.id)}"}

    # 1. Unauthenticated rejected
    r = client.get("/api/watchlist")
    if r.status_code == 401:
        record_pass("Unauthenticated GET /api/watchlist rejected (401)")
    else:
        record_fail("Unauthenticated GET /api/watchlist", f"got {r.status_code}")

    # 2. Add all 5 indicator types
    samples = [
        (f"198.51.100.{(ts % 200) + 10}", "IP", "Suspect C2 IP"),
        (f"watch-domain-{ts}.example", "DOMAIN", "Suspect phishing domain"),
        (f"https://bad-{ts}.example/payload.exe", "URL", "Malware URL"),
        ("a" * 64, "HASH", "SHA256 sample"),
        (f"attacker-{ts}@evil.example", "EMAIL", "BEC sender"),
    ]
    created_ids = []
    all_types_ok = True
    for ind, expected_type, note in samples:
        res = client.post("/api/watchlist", json={"indicator": ind, "note": note}, headers=h1)
        if res.status_code == 201 and res.json()["indicator_type"] == expected_type:
            created_ids.append(res.json()["id"])
        else:
            all_types_ok = False
            record_fail(f"Add {expected_type} to watchlist", f"status={res.status_code} {res.text}")
    if all_types_ok:
        record_pass("Added IP, DOMAIN, URL, HASH, and EMAIL indicators to watchlist")

    # 3. Invalid indicator rejected
    res = client.post("/api/watchlist", json={"indicator": "not_a_valid_ioc_@@@", "note": "bad"}, headers=h1)
    if res.status_code == 422:
        record_pass("Invalid indicator format rejected (422)")
    else:
        record_fail("Invalid indicator rejected", f"got {res.status_code}")

    # 4. Duplicate indicator rejected
    res = client.post("/api/watchlist", json={"indicator": samples[0][0], "note": "dup"}, headers=h1)
    if res.status_code == 400:
        record_pass("Duplicate indicator rejected for same user (400)")
    else:
        record_fail("Duplicate indicator rejected", f"got {res.status_code}")

    # 5. User isolation
    res_u2 = client.get("/api/watchlist", headers=h2)
    if res_u2.status_code == 200 and res_u2.json()["total"] == 0:
        record_pass("Watchlist is strictly user-specific (User B sees 0 items)")
    else:
        record_fail("User isolation GET", f"got {res_u2.json()}")

    res_u2_del = client.delete(f"/api/watchlist/{created_ids[0]}", headers=h2)
    if res_u2_del.status_code == 404:
        record_pass("User B cannot delete User A's watchlist item (404)")
    else:
        record_fail("User isolation DELETE", f"got {res_u2_del.status_code}")

    # 6. Update note
    res_upd = client.put(f"/api/watchlist/{created_ids[0]}", json={"note": "Updated analyst note"}, headers=h1)
    if res_upd.status_code == 200 and res_upd.json()["note"] == "Updated analyst note":
        record_pass("PUT /api/watchlist/{id} updates custom note")
    else:
        record_fail("Update watchlist note", f"status={res_upd.status_code} {res_upd.text}")

    # 7. Watchlist alert when watched indicator is newly detected and updated
    watched_domain = samples[1][0]
    with SessionLocal() as db:
        t = Threat(
            indicator=watched_domain,
            indicator_type="DOMAIN",
            threat_type="PHISHING",
            severity="HIGH",
            risk_score=75,
            confidence_score=85,
            is_active=True,
        )
        db.add(t)
        db.commit()
        db.refresh(t)

        evaluate_threat_alert_rules(db, t)
        match_alerts = (
            db.query(Alert)
            .filter(Alert.user_id == u1_id, Alert.threat_id == t.id, Alert.alert_type == "WATCHLIST_MATCH")
            .count()
        )
        # Re-evaluate same state -> no duplicate
        evaluate_threat_alert_rules(db, t)
        match_alerts_after = (
            db.query(Alert)
            .filter(Alert.user_id == u1_id, Alert.threat_id == t.id, Alert.alert_type == "WATCHLIST_MATCH")
            .count()
        )
        if match_alerts == 1 and match_alerts_after == 1:
            record_pass("Watched indicator triggers WATCHLIST_MATCH alert without duplicates")
        else:
            record_fail("WATCHLIST_MATCH alert", f"before={match_alerts}, after={match_alerts_after}")

        # Update severity -> triggers WATCHLIST_UPDATE
        t.severity = "CRITICAL"
        t.risk_score = 95
        db.commit()
        evaluate_threat_alert_rules(db, t)
        upd_alerts = (
            db.query(Alert)
            .filter(Alert.user_id == u1_id, Alert.threat_id == t.id, Alert.alert_type == "WATCHLIST_UPDATE")
            .count()
        )
        if upd_alerts == 1:
            record_pass("Updated watched indicator triggers WATCHLIST_UPDATE alert")
        else:
            record_fail("WATCHLIST_UPDATE alert", f"count={upd_alerts}")

    # 8. Live threat status reflected in GET /api/watchlist
    res_list = client.get(f"/api/watchlist?search={watched_domain}", headers=h1)
    if (
        res_list.status_code == 200
        and len(res_list.json()["items"]) == 1
        and res_list.json()["items"][0]["threat_status"] == "Active Threat"
    ):
        record_pass("Watchlist reflects live 'Active Threat' status for matched indicator")
    else:
        record_fail("Live threat status", f"got {res_list.text}")

    # 9. Remove indicator
    res_del = client.delete(f"/api/watchlist/{created_ids[0]}", headers=h1)
    if res_del.status_code == 204:
        record_pass("DELETE /api/watchlist/{id} removes indicator")
    else:
        record_fail("DELETE watchlist item", f"got {res_del.status_code}")

    print("=================================================================")
    print(f"WATCHLIST TEST RESULTS: {passed} PASSED, {failed} FAILED")
    print("=================================================================")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()

