import sys
import json
from fastapi.testclient import TestClient
from app.main import app
from app.database.session import get_db, engine
from app.models.domain import User, Threat, Alert, Brand, UserRole, UserPlan, IndicatorType, ThreatType, SeverityLevel
from app.core.security import hash_password, create_access_token
from app.services.alert_engine import evaluate_threat_alert_rules, is_brand_impersonation
from sqlalchemy import inspect, text

client = TestClient(app)

def run_phase9_tests():
    print("=========================================")
    print("THREATVIEW PHASE 9 - BRAND MONITORING TESTS")
    print("=========================================\n")

    # 0. Migration check for brands table in SQLite
    inspector = inspect(engine)
    if "brands" not in inspector.get_table_names():
        from app.database.session import Base
        Base.metadata.create_all(bind=engine)
    else:
        columns = [c["name"] for c in inspector.get_columns("brands")]
        if "brand_name" not in columns:
            with engine.connect() as conn:
                conn.execute(text("ALTER TABLE brands RENAME COLUMN name TO brand_name"))
                conn.commit()
        if "enabled" not in columns:
            with engine.connect() as conn:
                conn.execute(text("ALTER TABLE brands ADD COLUMN enabled BOOLEAN DEFAULT 1"))
                conn.commit()

    db = next(get_db())

    # 1. Ensure test user exists
    test_email = "brand_admin@threatview.io"
    user = db.query(User).filter(User.email == test_email).first()
    if not user:
        user = User(
            name="Brand Security Admin",
            email=test_email,
            password_hash=hash_password("BrandPass123!"),
            role=UserRole.ADMIN.value,
            plan=UserPlan.PRO.value,
            industry="Healthcare",
            is_active=True
        )
        db.add(user)
        db.commit()
        db.refresh(user)

    token = create_access_token(subject=user.id)
    headers = {"Authorization": f"Bearer {token}"}
    print(f"[OK] Test user active: ID={user.id} Email={user.email}")

    # 2. Test Brand CRUD API Endpoints
    print("\n--- 1. Testing Brand API Endpoints ---")
    
    # Clean previous brands for user
    db.query(Brand).filter(Brand.user_id == user.id).delete()
    db.commit()

    # POST /api/brands
    brand_payload = {
        "brand_name": "ABC Hospital",
        "domain": "abchospital.com",
        "enabled": True
    }
    res_post = client.post("/api/brands", json=brand_payload, headers=headers)
    print(f"POST /api/brands Status: {res_post.status_code}")
    assert res_post.status_code == 201, f"Create brand failed: {res_post.text}"
    brand_data = res_post.json()
    brand_id = brand_data["id"]
    print(f"[OK] Brand created: ID={brand_id} Name='{brand_data['brand_name']}' Domain='{brand_data['domain']}'")

    # GET /api/brands
    res_get = client.get("/api/brands", headers=headers)
    print(f"GET /api/brands Status: {res_get.status_code}")
    assert res_get.status_code == 200
    brands_list = res_get.json()
    assert len(brands_list) >= 1, "Expected at least 1 brand in list"
    print(f"[OK] GET /api/brands returned {len(brands_list)} brands.")

    # PUT /api/brands/{id} (Toggle disabled)
    res_put = client.put(f"/api/brands/{brand_id}", json={"enabled": False}, headers=headers)
    print(f"PUT /api/brands/{brand_id} Status: {res_put.status_code}")
    assert res_put.status_code == 200
    assert res_put.json()["enabled"] is False
    print(f"[OK] Brand status toggled to disabled.")

    # Re-enable brand
    res_re_enable = client.put(f"/api/brands/{brand_id}", json={"enabled": True}, headers=headers)
    assert res_re_enable.json()["enabled"] is True

    # 3. Testing Pure Domain Impersonation Logic & False Positive Prevention
    print("\n--- 2. Testing Domain Impersonation Logic & False Positives ---")

    official = "abchospital.com"
    brand_name = "ABC Hospital"

    # Test Case A: Exact Official Domain -> MUST NOT ALERT (False Positive Prevention)
    match_exact = is_brand_impersonation("abchospital.com", official, brand_name)
    print(f"Match 'abchospital.com' (Official): {match_exact}")
    assert match_exact is False, "CRITICAL ERROR: Exact official domain triggered an alert!"
    print("[OK] False positive test passed: Official domain excluded.")

    # Test Case B: Lookalike & Keyword Impersonation Domains -> MUST ALERT
    test_cases = [
        ("abchospital-login.com", True),
        ("secure-abchospital.com", True),
        ("abchospital-support.net", True),
        ("abchosp1tal.com", True), # Typosquatting
        ("unrelated-site.com", False)
    ]

    for candidate, expected in test_cases:
        matched = is_brand_impersonation(candidate, official, brand_name)
        print(f"Match '{candidate}': {matched} (Expected: {expected})")
        assert matched == expected, f"Failed domain match test for '{candidate}': expected {expected}, got {matched}"

    print("[OK] Domain similarity & typosquatting detection logic verified.")

    # 4. Testing Detection Pipeline & Brand Impersonation Alert Creation
    print("\n--- 3. Testing Alert Pipeline Integration ---")

    # Clean old alerts for this threat/user
    suspect_indicator = "abchospital-login.com"
    threat = db.query(Threat).filter(Threat.indicator == suspect_indicator).first()
    if not threat:
        threat = Threat(
            indicator=suspect_indicator,
            indicator_type=IndicatorType.DOMAIN.value,
            threat_type=ThreatType.PHISHING.value,
            severity=SeverityLevel.HIGH.value,
            risk_score=75,
            confidence_score=85,
            description="Phishing impersonation domain",
            is_active=True
        )
        db.add(threat)
        db.commit()
        db.refresh(threat)

    db.query(Alert).filter(Alert.threat_id == threat.id, Alert.user_id == user.id).delete()
    db.commit()

    # Evaluate rules
    alerts_created = evaluate_threat_alert_rules(db, threat)
    print(f"Alerts generated for '{suspect_indicator}': {alerts_created}")
    assert alerts_created > 0, "Expected brand impersonation alert to be generated"

    # Verify BRAND_IMPERSONATION alert in DB
    brand_alert = db.query(Alert).filter(
        Alert.user_id == user.id,
        Alert.threat_id == threat.id,
        Alert.alert_type == "BRAND_IMPERSONATION"
    ).first()

    assert brand_alert is not None, "BRAND_IMPERSONATION alert was not found in database"
    print(f"[OK] BRAND_IMPERSONATION Alert created: Title='{brand_alert.title}'")
    print(f"     Message: '{brand_alert.message}'")

    # 5. Test DELETE /api/brands/{id} Endpoint
    print("\n--- 4. Testing DELETE /api/brands/{id} Endpoint ---")
    res_del = client.delete(f"/api/brands/{brand_id}", headers=headers)
    print(f"DELETE /api/brands/{brand_id} Status: {res_del.status_code}")
    assert res_del.status_code == 204
    
    # Verify deletion
    res_check = client.get("/api/brands", headers=headers)
    assert not any(b["id"] == brand_id for b in res_check.json()), "Deleted brand still returned in GET /api/brands"
    print("[OK] DELETE /api/brands endpoint verified.")

    print("\nALL PHASE 9 BRAND MONITORING TESTS PASSED SUCCESSFULLY!")
    sys.exit(0)

if __name__ == "__main__":
    try:
        run_phase9_tests()
    except Exception as e:
        print(f"\n[X] TEST FAILURE: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
