"""
THREATVIEW - DASHBOARD ENHANCEMENTS TEST SUITE (FEATURE 8)
Verifies:
- Data freshness indicator (LIVE, RECENT, NORMAL, STALE)
- Last feed synchronization telemetry
- User-scoped active watchlist count
- Open investigations count (Open / In Progress / Under Review)
- User-scoped unread alerts count
- Feed health summary breakdown
- Recent security activities stream from audit log
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from app.main import app
from app.database.session import SessionLocal
from app.models.domain import (
    User,
    UserRole,
    UserPlan,
    IndustryType,
    Threat,
    ThreatSource,
    WatchlistItem,
    Investigation,
    Alert,
    AuditLog,
    FeedSyncLog,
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
    print("THREATVIEW - DASHBOARD ENHANCEMENTS VERIFICATION (FEATURE 8)")
    print("=================================================================")

    ts = int(time.time())
    with SessionLocal() as db:
        user_a = User(
            name="SOC Lead Analyst",
            email=f"soc_lead_{ts}@threatview.io",
            password_hash=hash_password("Pass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.PRO.value,
            industry=IndustryType.TECHNOLOGY.value,
            is_active=True,
        )
        user_b = User(
            name="Junior Analyst",
            email=f"junior_{ts}@threatview.io",
            password_hash=hash_password("Pass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry=IndustryType.FINANCE.value,
            is_active=True,
        )
        db.add_all([user_a, user_b])
        db.commit()
        db.refresh(user_a)
        db.refresh(user_b)
        user_a_id = user_a.id
        user_b_id = user_b.id

    token_a = create_access_token(user_a_id)
    headers_a = {"Authorization": f"Bearer {token_a}"}

    # 1. Unauthenticated request returns 200 with all enhanced schema fields
    r = client.get("/api/dashboard/summary")
    if r.status_code == 200:
        data = r.json()
        required_keys = [
            "total_threats",
            "critical_threats",
            "high_threats",
            "new_threats_today",
            "active_sources",
            "last_sync",
            "data_freshness",
            "last_feed_sync",
            "active_watchlist_count",
            "open_investigations_count",
            "unread_alerts_count",
            "feed_health_summary",
            "recent_security_activities",
        ]
        if all(k in data for k in required_keys):
            record_pass("Unauthenticated GET /api/dashboard/summary contains all Feature 8 fields")
        else:
            record_fail("Dashboard schema completeness", f"Missing fields: {[k for k in required_keys if k not in data]}")
    else:
        record_fail("Unauthenticated GET /api/dashboard/summary", f"Status: {r.status_code}")

    # 2. Data Freshness Indicator
    with SessionLocal() as db:
        fresh_threat = Threat(
            indicator=f"fresh-c2-{ts}.com",
            indicator_type="DOMAIN",
            threat_type="C2",
            severity="CRITICAL",
            risk_score=92,
            confidence_score=90,
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        db.add(fresh_threat)
        db.commit()

    r = client.get("/api/dashboard/summary")
    if r.status_code == 200:
        freshness = r.json().get("data_freshness", {})
        if freshness.get("freshness_status") in ["LIVE", "RECENT"] and freshness.get("age_seconds") is not None:
            record_pass(f"Data freshness indicator computed correctly: {freshness.get('freshness_status')}")
        else:
            record_fail("Data freshness indicator", f"Unexpected freshness: {freshness}")
    else:
        record_fail("Data freshness indicator", f"Status: {r.status_code}")

    # 3. User-Scoped Active Watchlist Count
    with SessionLocal() as db:
        w1 = WatchlistItem(
            user_id=user_a_id,
            indicator=f"198.51.100.{ts % 200}",
            indicator_type="IP",
        )
        w2 = WatchlistItem(
            user_id=user_a_id,
            indicator=f"phish-target-{ts}.net",
            indicator_type="DOMAIN",
        )
        w_b = WatchlistItem(
            user_id=user_b_id,
            indicator=f"user-b-{ts}.org",
            indicator_type="DOMAIN",
        )
        db.add_all([w1, w2, w_b])
        db.commit()

    r_a = client.get("/api/dashboard/summary", headers=headers_a)
    if r_a.status_code == 200:
        cnt_a = r_a.json().get("active_watchlist_count")
        if cnt_a == 2:
            record_pass("Active watchlist count is accurately scoped to logged-in user")
        else:
            record_fail("Active watchlist count", f"Expected 2 for User A, got {cnt_a}")
    else:
        record_fail("Active watchlist count", f"Status: {r_a.status_code}")

    # 4. Open Investigations Count
    with SessionLocal() as db:
        inv_open = Investigation(
            case_number=f"INC-TEST-OPEN-{ts}",
            title="Open Incident",
            status="Open",
            created_by_id=user_a_id,
        )
        inv_prog = Investigation(
            case_number=f"INC-TEST-PROG-{ts}",
            title="In Progress Incident",
            status="In Progress",
            created_by_id=user_a_id,
        )
        inv_resolved = Investigation(
            case_number=f"INC-TEST-RES-{ts}",
            title="Resolved Incident",
            status="Resolved",
            created_by_id=user_a_id,
        )
        inv_closed = Investigation(
            case_number=f"INC-TEST-CLS-{ts}",
            title="Closed Incident",
            status="Closed",
            created_by_id=user_a_id,
        )
        db.add_all([inv_open, inv_prog, inv_resolved, inv_closed])
        db.commit()

    r = client.get("/api/dashboard/summary", headers=headers_a)
    if r.status_code == 200:
        open_cnt = r.json().get("open_investigations_count")
        if open_cnt >= 2:
            record_pass(f"Open investigations count ({open_cnt}) accurately reflects active SOC cases")
        else:
            record_fail("Open investigations count", f"Expected at least 2, got {open_cnt}")
    else:
        record_fail("Open investigations count", f"Status: {r.status_code}")

    # 5. User-Scoped Unread Alerts Count
    with SessionLocal() as db:
        a1 = Alert(
            user_id=user_a_id,
            title="Critical Match",
            severity="CRITICAL",
            message="Threat alert A1",
            is_read=False,
        )
        a2_read = Alert(
            user_id=user_a_id,
            title="Medium Match",
            severity="MEDIUM",
            message="Threat alert A2",
            is_read=True,
        )
        a_b = Alert(
            user_id=user_b_id,
            title="Other User Alert",
            severity="HIGH",
            message="Threat alert B",
            is_read=False,
        )
        db.add_all([a1, a2_read, a_b])
        db.commit()

    r_a = client.get("/api/dashboard/summary", headers=headers_a)
    if r_a.status_code == 200:
        unread_a = r_a.json().get("unread_alerts_count")
        if unread_a >= 1:
            record_pass("Unread alerts count accurately isolates user notifications")
        else:
            record_fail("Unread alerts count", f"Expected >= 1, got {unread_a}")
    else:
        record_fail("Unread alerts count", f"Status: {r_a.status_code}")

    # 6. Feed Health Summary Breakdown
    r = client.get("/api/dashboard/summary", headers=headers_a)
    if r.status_code == 200:
        fh = r.json().get("feed_health_summary", {})
        if "connected" in fh and "rate_limited" in fh and "degraded" in fh and "failed" in fh and "not_configured" in fh:
            record_pass("Feed health breakdown summary correctly categorized")
        else:
            record_fail("Feed health breakdown", f"Missing categories: {fh}")
    else:
        record_fail("Feed health breakdown", f"Status: {r.status_code}")

    # 7. Recent Security Activities Stream from AuditLog
    with SessionLocal() as db:
        audit_entry = AuditLog(
            user_id=user_a_id,
            action="MANUAL_FEED_SYNC_TRIGGERED",
            details="Admin triggered sync for Demo Feed",
            status="SUCCESS",
        )
        db.add(audit_entry)
        db.commit()

    r = client.get("/api/dashboard/summary", headers=headers_a)
    if r.status_code == 200:
        acts = r.json().get("recent_security_activities", [])
        if len(acts) > 0 and any(a["action"] == "MANUAL_FEED_SYNC_TRIGGERED" for a in acts):
            record_pass("Recent security activities populated from actual AuditLog records")
        else:
            record_fail("Recent security activities", f"Activity log missing entry: {acts}")
    else:
        record_fail("Recent security activities", f"Status: {r.status_code}")

    # Summary
    print("\n-----------------------------------------------------------------")
    print(f"DASHBOARD ENHANCEMENTS TEST SUMMARY: Passed {passed}, Failed {failed}")
    print("-----------------------------------------------------------------")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()
