import sys
from fastapi.testclient import TestClient
from app.main import app
from app.database.session import get_db
from app.models.domain import User, Threat, ThreatSource, UserRole, UserPlan, IndicatorType, ThreatType, SeverityLevel
from app.core.security import hash_password, create_access_token

client = TestClient(app)

def run_phase12_tests():
    print("=========================================")
    print("THREATVIEW PHASE 12 - ADMIN & SYSTEM HEALTH TESTS")
    print("=========================================\n")

    db = next(get_db())

    # 1. System Health Endpoint: GET /api/health
    print("--- 1. Testing System Health API ---")
    res_health = client.get("/api/health")
    print(f"GET /api/health Status: {res_health.status_code}")
    assert res_health.status_code == 200, f"Expected 200 OK, got {res_health.status_code}"
    health_payload = res_health.json()
    print(f"Health Response Payload: {health_payload}")
    
    assert "api" in health_payload, "Missing 'api' in health response"
    assert "database" in health_payload, "Missing 'database' in health response"
    assert "scheduler" in health_payload, "Missing 'scheduler' in health response"
    assert "feeds" in health_payload, "Missing 'feeds' in health response"
    assert health_payload["api"] == "healthy"
    assert health_payload["database"] == "healthy"
    print("[OK] System Health API returns API, Database, Scheduler, and Feeds status.")

    # 2. Setup Test Accounts (Free, Pro, Admin)
    print("\n--- 2. Setting Up Test Accounts ---")
    # A. Free User
    free_email = "free_test_p12@threatview.io"
    free_user = db.query(User).filter(User.email == free_email).first()
    if not free_user:
        free_user = User(
            name="Free P12 Analyst",
            email=free_email,
            password_hash=hash_password("FreePass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry="Healthcare",
            is_active=True
        )
        db.add(free_user)
        db.commit()
        db.refresh(free_user)
    else:
        free_user.plan = UserPlan.FREE.value
        free_user.role = UserRole.USER.value
        free_user.is_active = True
        db.commit()

    free_token = create_access_token(subject=free_user.id)
    free_headers = {"Authorization": f"Bearer {free_token}"}

    # B. Pro User
    pro_email = "pro_test_p12@threatview.io"
    pro_user = db.query(User).filter(User.email == pro_email).first()
    if not pro_user:
        pro_user = User(
            name="Pro P12 Analyst",
            email=pro_email,
            password_hash=hash_password("ProPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.PRO.value,
            industry="Finance",
            is_active=True
        )
        db.add(pro_user)
        db.commit()
        db.refresh(pro_user)
    else:
        pro_user.plan = UserPlan.PRO.value
        pro_user.role = UserRole.USER.value
        pro_user.is_active = True
        db.commit()

    pro_token = create_access_token(subject=pro_user.id)
    pro_headers = {"Authorization": f"Bearer {pro_token}"}

    # C. Admin User
    admin_email = "admin_test_p12@threatview.io"
    admin_user = db.query(User).filter(User.email == admin_email).first()
    if not admin_user:
        admin_user = User(
            name="Super Admin P12",
            email=admin_email,
            password_hash=hash_password("AdminPass123!"),
            role=UserRole.ADMIN.value,
            plan=UserPlan.PRO.value,
            industry="Technology",
            is_active=True
        )
        db.add(admin_user)
        db.commit()
        db.refresh(admin_user)
    else:
        admin_user.role = UserRole.ADMIN.value
        admin_user.is_active = True
        db.commit()

    admin_token = create_access_token(subject=admin_user.id)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    print(f"[OK] Free User (ID={free_user.id}), Pro User (ID={pro_user.id}), Admin User (ID={admin_user.id}) ready.")

    # 3. Test Unauthorized Access (Anonymous, Free User, Pro User)
    print("\n--- 3. Testing Unauthorized Access to Admin Endpoints ---")
    admin_test_endpoints = [
        ("GET", "/api/admin/dashboard"),
        ("GET", "/api/admin/users"),
        ("GET", "/api/admin/sources"),
        ("PUT", f"/api/admin/users/{free_user.id}/status"),
        ("PUT", f"/api/admin/users/{free_user.id}/plan"),
    ]

    # Test No Token (Anonymous) -> Expect 401
    for method, path in admin_test_endpoints:
        if method == "GET":
            res = client.get(path)
        else:
            res = client.put(path, json={"is_active": True} if "status" in path else {"plan": "PRO"})
        assert res.status_code == 401, f"Expected 401 Unauthorized for anonymous {method} {path}, got {res.status_code}"
    print("[OK] Anonymous requests to admin endpoints properly rejected with 401 Unauthorized.")

    # Test Free User Token -> Expect 403
    for method, path in admin_test_endpoints:
        if method == "GET":
            res = client.get(path, headers=free_headers)
        else:
            res = client.put(path, json={"is_active": True} if "status" in path else {"plan": "PRO"}, headers=free_headers)
        assert res.status_code == 403, f"Expected 403 Forbidden for Free user {method} {path}, got {res.status_code}"
    print("[OK] Free user requests to admin endpoints properly rejected with 403 Forbidden.")

    # Test Pro User Token -> Expect 403
    for method, path in admin_test_endpoints:
        if method == "GET":
            res = client.get(path, headers=pro_headers)
        else:
            res = client.put(path, json={"is_active": True} if "status" in path else {"plan": "PRO"}, headers=pro_headers)
        assert res.status_code == 403, f"Expected 403 Forbidden for Pro user {method} {path}, got {res.status_code}"
    print("[OK] Pro user requests to admin endpoints properly rejected with 403 Forbidden.")

    # 4. Test Allowed Endpoints for Free & Pro Users
    print("\n--- 4. Testing Allowed Endpoints for Free & Pro Users ---")
    res_free_allowed = client.get("/api/threats", headers=free_headers)
    assert res_free_allowed.status_code == 200, f"Expected 200 for Free user /api/threats, got {res_free_allowed.status_code}"

    res_pro_allowed = client.get("/api/reports/weekly/pdf", headers=pro_headers)
    assert res_pro_allowed.status_code == 200, f"Expected 200 for Pro user /api/reports/weekly/pdf, got {res_pro_allowed.status_code}"
    print("[OK] Allowed APIs correctly accessible based on tier.")

    # 5. Test Admin Dashboard Telemetry
    print("\n--- 5. Testing Admin Dashboard Endpoint ---")
    res_dash = client.get("/api/admin/dashboard", headers=admin_headers)
    print(f"GET /api/admin/dashboard Status: {res_dash.status_code}")
    assert res_dash.status_code == 200, f"Admin dashboard failed: {res_dash.text}"
    dash_data = res_dash.json()
    print(f"Admin Dashboard Metrics: {dash_data}")

    required_stats = [
        "total_users",
        "free_users",
        "pro_users",
        "total_threats",
        "threats_today",
        "active_feeds",
        "failed_feeds",
        "last_successful_ingestion"
    ]
    for key in required_stats:
        assert key in dash_data, f"Missing '{key}' in admin dashboard metrics"
    
    assert dash_data["total_users"] >= 3
    assert dash_data["free_users"] >= 1
    assert dash_data["pro_users"] >= 1
    print("[OK] Admin Dashboard returns all 8 required metrics.")

    # 6. Test Admin User Management
    print("\n--- 6. Testing Admin User Management Endpoints ---")
    # List all users
    res_users = client.get("/api/admin/users", headers=admin_headers)
    assert res_users.status_code == 200
    user_list = res_users.json()
    assert len(user_list) >= 3
    
    # Check no plaintext passwords exposed
    for u in user_list:
        assert "password" not in u, "Plaintext password exposed in UserOut!"
        assert "password_hash" not in u, "Password hash exposed in UserOut!"
        assert "industry" in u, "User industry field missing"
        assert "created_at" in u, "User registration date (created_at) missing"
    print("[OK] User list retrieved. Plaintext passwords are not exposed. Industry and registration date present.")

    # Search users by email or name
    res_search = client.get(f"/api/admin/users?search={free_email}", headers=admin_headers)
    assert res_search.status_code == 200
    search_results = res_search.json()
    assert len(search_results) == 1
    assert search_results[0]["email"] == free_email
    print(f"[OK] User search by email verified: found {search_results[0]['email']}.")

    # View individual user
    res_single = client.get(f"/api/admin/users/{free_user.id}", headers=admin_headers)
    assert res_single.status_code == 200
    single_user = res_single.json()
    assert single_user["id"] == free_user.id
    print(f"[OK] Single user view verified for ID={free_user.id}.")

    # Activate / Deactivate user
    res_deactivate = client.put(f"/api/admin/users/{free_user.id}/status", json={"is_active": False}, headers=admin_headers)
    assert res_deactivate.status_code == 200
    assert res_deactivate.json()["is_active"] is False
    print(f"[OK] Deactivated user ID={free_user.id}.")

    res_activate = client.put(f"/api/admin/users/{free_user.id}/status", json={"is_active": True}, headers=admin_headers)
    assert res_activate.status_code == 200
    assert res_activate.json()["is_active"] is True
    print(f"[OK] Reactivated user ID={free_user.id}.")

    # Change user plan (Upgrade & Downgrade)
    res_plan_upgrade = client.put(f"/api/admin/users/{free_user.id}/plan", json={"plan": "PRO"}, headers=admin_headers)
    assert res_plan_upgrade.status_code == 200
    assert res_plan_upgrade.json()["plan"] == "PRO"
    print(f"[OK] Upgraded user ID={free_user.id} to PRO.")

    res_plan_downgrade = client.put(f"/api/admin/users/{free_user.id}/plan", json={"plan": "FREE"}, headers=admin_headers)
    assert res_plan_downgrade.status_code == 200
    assert res_plan_downgrade.json()["plan"] == "FREE"
    print(f"[OK] Downgraded user ID={free_user.id} back to FREE.")

    # 7. Test Admin Threat Sources Management
    print("\n--- 7. Testing Admin Threat Sources Endpoints ---")
    res_sources = client.get("/api/admin/sources", headers=admin_headers)
    assert res_sources.status_code == 200
    sources_list = res_sources.json()
    assert len(sources_list) >= 1
    sample_source = sources_list[0]
    print(f"Sample Threat Source: {sample_source}")

    required_source_fields = [
        "id", "name", "source_type", "enabled", "status", "last_sync", "last_success", "last_error", "records"
    ]
    for field in required_source_fields:
        assert field in sample_source, f"Source missing field '{field}'"
    print("[OK] Threat sources list returns source, enabled, status, last sync, last success, last error, records.")

    # Enable / Disable Source Action
    target_source_id = sample_source["id"]
    res_disable_src = client.put(f"/api/admin/sources/{target_source_id}/status", json={"enabled": False}, headers=admin_headers)
    assert res_disable_src.status_code == 200
    assert res_disable_src.json()["enabled"] is False
    assert res_disable_src.json()["status"] == "disabled"
    print(f"[OK] Source ID={target_source_id} successfully disabled.")

    res_enable_src = client.put(f"/api/admin/sources/{target_source_id}/status", json={"enabled": True}, headers=admin_headers)
    assert res_enable_src.status_code == 200
    assert res_enable_src.json()["enabled"] is True
    print(f"[OK] Source ID={target_source_id} successfully re-enabled.")

    # Trigger Sync Now
    res_sync = client.post(f"/api/admin/sources/{target_source_id}/sync", headers=admin_headers)
    assert res_sync.status_code == 200
    sync_payload = res_sync.json()
    assert "sync_report" in sync_payload
    print(f"[OK] Triggered manual sync for Source ID={target_source_id}.")

    print("\nALL PHASE 12 ADMIN & SYSTEM HEALTH TESTS PASSED SUCCESSFULLY!")
    sys.exit(0)

if __name__ == "__main__":
    try:
        run_phase12_tests()
    except Exception as e:
        print(f"\n[X] TEST FAILURE: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
