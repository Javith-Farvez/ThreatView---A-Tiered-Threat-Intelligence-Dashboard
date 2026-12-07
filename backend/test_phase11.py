import sys
from fastapi.testclient import TestClient
from app.main import app
from app.database.session import get_db
from app.models.domain import User, UserRole, UserPlan
from app.core.security import hash_password, create_access_token

client = TestClient(app)

def run_phase11_tests():
    print("=========================================")
    print("THREATVIEW PHASE 11 - FREE/PRO TIER TESTS")
    print("=========================================\n")

    db = next(get_db())

    # 1. Create or retrieve test users for FREE, PRO, and ADMIN
    # A. FREE User
    free_email = "free_user@threatview.io"
    free_user = db.query(User).filter(User.email == free_email).first()
    if not free_user:
        free_user = User(
            name="Free Tier User",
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
        db.commit()

    free_token = create_access_token(subject=free_user.id)
    free_headers = {"Authorization": f"Bearer {free_token}"}

    # B. PRO User
    pro_email = "pro_user@threatview.io"
    pro_user = db.query(User).filter(User.email == pro_email).first()
    if not pro_user:
        pro_user = User(
            name="Pro Tier Analyst",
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
        db.commit()

    pro_token = create_access_token(subject=pro_user.id)
    pro_headers = {"Authorization": f"Bearer {pro_token}"}

    # C. ADMIN User
    admin_email = "admin_user@threatview.io"
    admin_user = db.query(User).filter(User.email == admin_email).first()
    if not admin_user:
        admin_user = User(
            name="Super Admin",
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

    admin_token = create_access_token(subject=admin_user.id)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    print(f"[OK] Test Users Active:")
    print(f"     FREE User:  ID={free_user.id} ({free_user.email}) Plan={free_user.plan}")
    print(f"     PRO User:   ID={pro_user.id} ({pro_user.email}) Plan={pro_user.plan}")
    print(f"     ADMIN User: ID={admin_user.id} ({admin_user.email}) Role={admin_user.role}")

    # 2. Test FREE User Restrictions (Must return 403 Forbidden)
    print("\n--- 1. Testing FREE User Endpoint Restrictions ---")
    
    # PDF Report -> Expect 403
    res_pdf = client.get("/api/reports/weekly/pdf", headers=free_headers)
    print(f"FREE User GET /api/reports/weekly/pdf Status: {res_pdf.status_code}")
    assert res_pdf.status_code == 403, f"Expected 403 Forbidden for FREE user, got {res_pdf.status_code}"
    print("[OK] PDF report correctly forbidden for FREE user.")

    # CSV Export -> Expect 403
    res_csv = client.get("/api/exports/threats.csv", headers=free_headers)
    print(f"FREE User GET /api/exports/threats.csv Status: {res_csv.status_code}")
    assert res_csv.status_code == 403, f"Expected 403 Forbidden for FREE user, got {res_csv.status_code}"
    print("[OK] CSV export correctly forbidden for FREE user.")

    # Brand Monitoring -> Expect 403
    res_brand = client.get("/api/brands", headers=free_headers)
    print(f"FREE User GET /api/brands Status: {res_brand.status_code}")
    assert res_brand.status_code == 403, f"Expected 403 Forbidden for FREE user, got {res_brand.status_code}"
    print("[OK] Brand monitoring correctly forbidden for FREE user.")

    # Historical Trends > 1 day -> Expect 403
    res_trend = client.get("/api/dashboard/trends?period=30", headers=free_headers)
    print(f"FREE User GET /api/dashboard/trends?period=30 Status: {res_trend.status_code}")
    assert res_trend.status_code == 403, f"Expected 403 Forbidden for FREE user, got {res_trend.status_code}"
    print("[OK] Historical trends (30 days) correctly forbidden for FREE user.")

    # Admin User List -> Expect 403
    res_admin_users = client.get("/api/admin/users", headers=free_headers)
    print(f"FREE User GET /api/admin/users Status: {res_admin_users.status_code}")
    assert res_admin_users.status_code == 403

    # 3. Test FREE User Allowed Endpoints
    print("\n--- 2. Testing FREE User Allowed Features ---")
    
    # Dashboard Summary -> Expect 200
    res_sum = client.get("/api/dashboard/summary", headers=free_headers)
    assert res_sum.status_code == 200
    print(f"[OK] FREE User GET /api/dashboard/summary returned 200 OK.")

    # Basic IoC Search -> Expect 200
    res_search = client.get("/api/threats/search?indicator=192.168.1.1", headers=free_headers)
    assert res_search.status_code == 200
    print(f"[OK] FREE User IoC Search returned 200 OK.")

    # Basic Alerts -> Expect 200
    res_alerts = client.get("/api/alerts", headers=free_headers)
    assert res_alerts.status_code == 200
    print(f"[OK] FREE User GET /api/alerts returned 200 OK.")

    # Threat Feed 24h Window -> Expect 200
    res_threats = client.get("/api/threats", headers=free_headers)
    assert res_threats.status_code == 200
    print(f"[OK] FREE User GET /api/threats returned 200 OK.")

    # 4. Test PRO User Access
    print("\n--- 3. Testing PRO User Feature Access ---")
    
    # PDF Report -> Expect 200
    res_pro_pdf = client.get("/api/reports/weekly/pdf", headers=pro_headers)
    assert res_pro_pdf.status_code == 200
    print(f"[OK] PRO User GET /api/reports/weekly/pdf returned 200 OK.")

    # CSV Export -> Expect 200
    res_pro_csv = client.get("/api/exports/threats.csv", headers=pro_headers)
    assert res_pro_csv.status_code == 200
    print(f"[OK] PRO User GET /api/exports/threats.csv returned 200 OK.")

    # Brand Monitoring -> Expect 200
    res_pro_brand = client.get("/api/brands", headers=pro_headers)
    assert res_pro_brand.status_code == 200
    print(f"[OK] PRO User GET /api/brands returned 200 OK.")

    # Historical Trends -> Expect 200
    res_pro_trend = client.get("/api/dashboard/trends?period=30", headers=pro_headers)
    assert res_pro_trend.status_code == 200
    print(f"[OK] PRO User GET /api/dashboard/trends?period=30 returned 200 OK.")

    # PRO User trying Admin API -> Expect 403
    res_pro_admin = client.get("/api/admin/users", headers=pro_headers)
    assert res_pro_admin.status_code == 403
    print(f"[OK] PRO User restricted from ADMIN endpoints (403 Forbidden).")

    # 5. Test ADMIN User & Plan Modification Endpoints
    print("\n--- 4. Testing ADMIN User & Plan Change Endpoints ---")

    # ADMIN List Users -> Expect 200
    res_admin_list = client.get("/api/admin/users", headers=admin_headers)
    assert res_admin_list.status_code == 200
    all_users = res_admin_list.json()
    print(f"[OK] ADMIN retrieved {len(all_users)} registered users.")

    # ADMIN Upgrade Free User to PRO
    res_upgrade = client.put(f"/api/admin/users/{free_user.id}/plan", json={"plan": "PRO"}, headers=admin_headers)
    assert res_upgrade.status_code == 200
    assert res_upgrade.json()["plan"] == "PRO"
    print(f"[OK] ADMIN successfully upgraded User #{free_user.id} from FREE to PRO.")

    # Re-test previously restricted endpoint with upgraded token
    res_upgraded_pdf = client.get("/api/reports/weekly/pdf", headers=free_headers)
    assert res_upgraded_pdf.status_code == 200
    print(f"[OK] Upgraded user can now access PRO PDF reports.")

    # ADMIN Downgrade user back to FREE
    res_downgrade = client.put(f"/api/admin/users/{free_user.id}/plan", json={"plan": "FREE"}, headers=admin_headers)
    assert res_downgrade.status_code == 200
    assert res_downgrade.json()["plan"] == "FREE"
    print(f"[OK] ADMIN successfully downgraded User #{free_user.id} back to FREE.")

    print("\nALL PHASE 11 FREE & PRO TIER RESTRICTION TESTS PASSED SUCCESSFULLY!")
    sys.exit(0)

if __name__ == "__main__":
    try:
        run_phase11_tests()
    except Exception as e:
        print(f"\n[X] TEST FAILURE: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
