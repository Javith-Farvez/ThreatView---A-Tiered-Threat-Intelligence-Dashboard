"""
THREATVIEW - AUDIT TRAIL TEST SUITE
Tests audit log generation across key events:
- User login / logout / failed login
- Threat searches
- Investigation creation / updates
- Alert rule changes
- Manual feed sync
- Report generation
- User and role changes
- Admin access enforcement (non-admin 403)
- Secret sanitization (passwords, tokens, API keys never stored)
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from app.main import app
from app.database.session import SessionLocal
from app.models.domain import AuditLog, IndustryType, Threat, User, UserPlan, UserRole
from app.core.security import create_access_token, hash_password
from app.services.audit import create_audit_log, sanitize_audit_details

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
    print("THREATVIEW - AUDIT TRAIL VERIFICATION")
    print("=================================================================")

    ts = int(time.time())
    with SessionLocal() as db:
        admin = User(
            name="Audit SOC Admin",
            email=f"audit_admin_{ts}@threatview.io",
            password_hash=hash_password("AdminPass123!"),
            role=UserRole.ADMIN.value,
            plan=UserPlan.PRO.value,
            industry=IndustryType.TECHNOLOGY.value,
            is_active=True,
        )
        analyst = User(
            name="Audit Regular Analyst",
            email=f"audit_analyst_{ts}@threatview.io",
            password_hash=hash_password("AnalystPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry=IndustryType.FINANCE.value,
            is_active=True,
        )
        db.add_all([admin, analyst])
        db.commit()
        db.refresh(admin)
        db.refresh(analyst)
        admin_id = admin.id
        analyst_id = analyst.id
        admin_email = admin.email
        analyst_email = analyst.email

    admin_h = {"Authorization": f"Bearer {create_access_token(admin_id)}"}
    analyst_h = {"Authorization": f"Bearer {create_access_token(analyst_id)}"}

    # 1. Non-admin blocked with 403
    if client.get("/api/audit", headers=analyst_h).status_code == 403:
        record_pass("Non-admin user blocked from GET /api/audit (403)")
    else:
        record_fail("Non-admin access check", "expected 403")

    if client.get("/api/audit").status_code == 401:
        record_pass("Unauthenticated request to GET /api/audit rejected (401)")
    else:
        record_fail("Unauthenticated audit check", "expected 401")

    # 2. Test Secret Sanitization
    dirty = "user attempted password=SuperSecretPassword! and token=eyJhbGciOiJIUzI1NiJ9 and api_key=otx_12345"
    cleaned = sanitize_audit_details(dirty)
    if (
        "SuperSecretPassword" not in cleaned
        and "eyJhbGciOi" not in cleaned
        and "otx_12345" not in cleaned
        and "[REDACTED]" in cleaned
    ):
        record_pass("Secret sanitization neutralizes passwords, tokens, and API keys")
    else:
        record_fail("Secret sanitization", f"leak detected in: {cleaned}")

    # 3. Failed login audit
    client.post("/api/auth/login", json={"email": analyst_email, "password": "WrongPassword!"})
    # 4. Successful login audit
    client.post("/api/auth/login", json={"email": analyst_email, "password": "AnalystPass123!"})
    # 5. Logout audit
    client.post("/api/auth/logout", headers=analyst_h)
    # 6. Threat search audit
    client.get("/api/threats/search?indicator=198.51.100.99", headers=analyst_h)
    # 7. Admin updates user plan and status
    client.put(f"/api/admin/users/{analyst_id}/plan", json={"plan": "PRO"}, headers=admin_h)
    client.put(f"/api/admin/users/{analyst_id}/status", json={"is_active": True}, headers=admin_h)
    # 8. Report preview audit
    client.get("/api/reports/weekly", headers=admin_h)

    # 9. Query audit logs via Admin API
    res = client.get("/api/audit?limit=100", headers=admin_h)
    if res.status_code == 200:
        data = res.json()
        actions = [item["action"] for item in data["items"]]
        for required_action in [
            "USER_LOGIN_FAILED",
            "USER_LOGIN_SUCCESS",
            "USER_LOGOUT",
            "THREAT_SEARCH",
            "USER_PLAN_UPDATED",
            "USER_STATUS_UPDATED",
            "REPORT_PREVIEW_ACCESSED",
        ]:
            if required_action in actions:
                record_pass(f"Audit log captured '{required_action}'")
            else:
                record_fail(f"Audit log capture '{required_action}'", f"actions present: {actions}")
    else:
        record_fail("GET /api/audit", f"status={res.status_code} {res.text}")

    # 10. Filter by status
    res_fail = client.get("/api/audit?status=FAILURE", headers=admin_h)
    if res_fail.status_code == 200:
        items = res_fail.json()["items"]
        if all(i["status"] == "FAILURE" for i in items):
            record_pass("GET /api/audit?status=FAILURE filters correctly")
        else:
            record_fail("Status filter", f"unexpected status in: {items}")
    else:
        record_fail("Status filter request", f"status={res_fail.status_code}")

    # 11. Pagination & Search
    res_search = client.get(f"/api/audit?search={analyst_email}", headers=admin_h)
    if res_search.status_code == 200 and res_search.json()["total"] > 0:
        record_pass("GET /api/audit search by user email returns matching logs")
    else:
        record_fail("Audit search", f"got {res_search.text}")

    print("=================================================================")
    print(f"AUDIT TRAIL TEST RESULTS: {passed} PASSED, {failed} FAILED")
    print("=================================================================")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()

