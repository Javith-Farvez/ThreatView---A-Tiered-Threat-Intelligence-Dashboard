import sys
import json
from fastapi.testclient import TestClient
from app.main import app
from app.database.session import get_db
from app.models.domain import User, Threat, Alert, UserRole, UserPlan, IndustryType, SeverityLevel, ThreatType, IndicatorType
from app.core.security import hash_password, create_access_token
from app.services.alert_engine import evaluate_threat_alert_rules
from app.services.email import send_alert_email

client = TestClient(app)

def run_phase8_tests():
    print("=========================================")
    print("THREATVIEW PHASE 8 - ALERT & EMAIL TESTS")
    print("=========================================\n")

    db = next(get_db())

    # 1. Create or retrieve test healthcare user
    test_email = "healthcare_admin@threatview.io"
    user = db.query(User).filter(User.email == test_email).first()
    if not user:
        user = User(
            name="Healthcare SOC Admin",
            email=test_email,
            password_hash=hash_password("SecretPass123!"),
            role=UserRole.ADMIN.value,
            plan=UserPlan.PRO.value,
            industry="Healthcare",
            is_active=True
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    
    print(f"[OK] Test user active: ID={user.id} Email={user.email} Industry={user.industry}")

    # Generate JWT token
    token = create_access_token(subject=user.id)
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Test Email Fallback (Dev Logger fallback)
    print("\n--- 1. Testing Email Fallback & SendGrid Wrapper ---")
    email_sent = send_alert_email(
        to_email=user.email,
        recipient_name=user.name,
        alert_title="Critical Healthcare Ransomware Alert",
        alert_message="Test alert message payload",
        severity="CRITICAL",
        indicator="198[.]51[.]100[.]99"
    )
    assert email_sent is True, "Email dispatch wrapper returned False"
    print("[OK] Email fallback dispatch verified without crashing.")

    # 3. Create test threats to trigger rules
    print("\n--- 2. Testing Rule Engine Evaluation & Duplicate Prevention ---")
    
    # Threat A: Critical Healthcare Ransomware
    threat_a = db.query(Threat).filter(Threat.indicator == "198.51.100.250").first()
    if not threat_a:
        threat_a = Threat(
            indicator="198.51.100.250",
            indicator_type=IndicatorType.IP.value,
            threat_type=ThreatType.RANSOMWARE.value,
            severity=SeverityLevel.CRITICAL.value,
            risk_score=95,
            confidence_score=90,
            country="United States",
            country_code="US",
            industry="Healthcare",
            description="Healthcare Ransomware Infrastructure",
            is_active=True
        )
        db.add(threat_a)
        db.commit()
        db.refresh(threat_a)

    # Clean previous test alerts for threat_a to ensure idempotent test run
    db.query(Alert).filter(Alert.threat_id == threat_a.id).delete()
    db.commit()

    # First evaluation -> should generate alerts
    count1 = evaluate_threat_alert_rules(db, threat_a)
    print(f"First evaluation alerts generated: {count1}")
    assert count1 > 0, "Expected at least 1 alert created on first run"

    # Second evaluation (Duplicate test) -> should generate 0 alerts
    count2 = evaluate_threat_alert_rules(db, threat_a)
    print(f"Duplicate evaluation alerts generated: {count2}")
    assert count2 == 0, f"Expected 0 duplicate alerts, but got {count2}"
    print("[OK] Duplicate alert prevention verified.")

    # 4. Test GET /api/alerts Endpoint
    print("\n--- 3. Testing GET /api/alerts Endpoint ---")
    res_get = client.get("/api/alerts", headers=headers)
    print(f"GET /api/alerts Status: {res_get.status_code}")
    assert res_get.status_code == 200, f"GET /api/alerts failed with status {res_get.status_code}"
    
    alerts_payload = res_get.json()
    print(f"Total Alerts Found: {alerts_payload['total']} | Unread: {alerts_payload['unread_count']}")
    assert alerts_payload["total"] > 0, "Expected non-zero alerts in payload"
    
    sample_alert = alerts_payload["items"][0]
    alert_id = sample_alert["id"]
    print(f"Sample Alert #{alert_id}: '{sample_alert['title']}' (Severity: {sample_alert['severity']})")
    print("[OK] GET /api/alerts endpoint verified.")

    # 5. Test PUT /api/alerts/{id}/read Endpoint
    print("\n--- 4. Testing PUT /api/alerts/{id}/read Endpoint ---")
    res_read = client.put(f"/api/alerts/{alert_id}/read", headers=headers)
    print(f"PUT /api/alerts/{alert_id}/read Status: {res_read.status_code}")
    assert res_read.status_code == 200, f"Mark as read failed with status {res_read.status_code}"
    
    read_payload = res_read.json()
    assert read_payload["is_read"] is True, "Expected is_read=True"
    print(f"[OK] Alert #{alert_id} successfully marked as read.")

    # 6. Test POST /api/alerts/read-all Endpoint
    print("\n--- 5. Testing POST /api/alerts/read-all Endpoint ---")
    res_read_all = client.post("/api/alerts/read-all", headers=headers)
    print(f"POST /api/alerts/read-all Status: {res_read_all.status_code}")
    assert res_read_all.status_code == 200, f"Mark all as read failed with status {res_read_all.status_code}"
    
    # Verify 0 unread alerts remaining
    res_verify = client.get("/api/alerts?unread_only=true", headers=headers)
    assert res_verify.json()["unread_count"] == 0, "Expected 0 unread alerts remaining"
    print("[OK] Mark all alerts as read verified.")

    print("\nALL PHASE 8 TESTS PASSED SUCCESSFULLY!")
    sys.exit(0)

if __name__ == "__main__":
    try:
        run_phase8_tests()
    except Exception as e:
        print(f"\n[X] TEST FAILURE: {e}")
        sys.exit(1)
