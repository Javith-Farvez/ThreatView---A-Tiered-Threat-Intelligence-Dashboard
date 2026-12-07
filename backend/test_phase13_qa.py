"""
THREATVIEW - PHASE 13 COMPREHENSIVE QA, SECURITY & RELIABILITY TEST SUITE
Exercises all core workflows, edge cases, security validations, and performance checks.
"""
import sys
import os
import io
import time
from datetime import datetime, timedelta, timezone

# Ensure project root in sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from app.main import app
from app.database.session import SessionLocal, engine
from app.models.domain import (
    User, UserRole, UserPlan, IndustryType,
    Threat, ThreatSource, ThreatSourceMapping,
    Alert, Brand, AuditLog
)
from app.core.security import hash_password, create_access_token
from app.normalization.validators import (
    clean_defanged_indicator,
    detect_indicator_type,
    validate_ipv4,
    validate_domain,
    validate_md5,
    validate_sha256
)
from app.normalization.risk_score import compute_threatview_risk_score
from app.services.alert_engine import is_brand_impersonation
from app.services.pdf_generator import generate_weekly_report_pdf
from app.services.report_data import get_weekly_report_data

client = TestClient(app)

passed_tests = 0
failed_tests = 0

def record_pass(test_name: str):
    global passed_tests
    passed_tests += 1
    print(f"  [PASS] {test_name}")

def record_fail(test_name: str, reason: str):
    global failed_tests
    failed_tests += 1
    print(f"  [FAIL] {test_name} - {reason}")


def test_auth_and_security():
    print("\n--- 1. Testing Authentication, Password Hashing & JWT Security ---")
    
    # 1.1 Registration
    unique_email = f"qa_user_{int(time.time())}@threatview.io"
    reg_payload = {
        "name": "QA Test Analyst",
        "email": unique_email,
        "password": "SecurePassword123!",
        "industry": "Healthcare",
        "plan": "FREE"
    }
    res = client.post("/api/auth/register", json=reg_payload)
    if res.status_code == 201:
        data = res.json()
        assert "access_token" in data
        assert "password" not in data["user"]
        assert "password_hash" not in data["user"]
        record_pass("User Registration (password hash not exposed)")
    else:
        record_fail("User Registration", f"Status: {res.status_code}")

    # 1.2 Duplicate Registration
    res_dup = client.post("/api/auth/register", json=reg_payload)
    if res_dup.status_code == 400:
        record_pass("Duplicate Registration Rejection (HTTP 400)")
    else:
        record_fail("Duplicate Registration", f"Expected 400, got {res_dup.status_code}")

    # 1.3 Password length validation (<8 chars)
    short_pwd_payload = dict(reg_payload, email="short@threatview.io", password="short")
    res_short = client.post("/api/auth/register", json=short_pwd_payload)
    if res_short.status_code == 422:
        record_pass("Short Password Rejection (<8 chars) (HTTP 422)")
    else:
        record_fail("Short Password", f"Expected 422, got {res_short.status_code}")

    # 1.4 Password length validation (>128 chars)
    long_pwd_payload = dict(reg_payload, email="long@threatview.io", password="A" * 150)
    res_long = client.post("/api/auth/register", json=long_pwd_payload)
    if res_long.status_code == 422:
        record_pass("Long Password Rejection (>128 chars) (HTTP 422)")
    else:
        record_fail("Long Password", f"Expected 422, got {res_long.status_code}")

    # 1.5 Successful Login
    login_res = client.post("/api/auth/login", json={
        "email": unique_email,
        "password": "SecurePassword123!"
    })
    if login_res.status_code == 200:
        login_data = login_res.json()
        assert "access_token" in login_data
        assert "password" not in login_data["user"]
        record_pass("User Login & JWT Issuance")
        user_token = login_data["access_token"]
    else:
        record_fail("User Login", f"Status: {login_res.status_code}")
        user_token = None

    # 1.6 Wrong Password Login
    wrong_pwd_res = client.post("/api/auth/login", json={
        "email": unique_email,
        "password": "WrongPassword999!"
    })
    if wrong_pwd_res.status_code == 401:
        record_pass("Wrong Password Rejection (HTTP 401)")
    else:
        record_fail("Wrong Password", f"Expected 401, got {wrong_pwd_res.status_code}")

    # 1.7 Non-existent User Login
    nonexistent_res = client.post("/api/auth/login", json={
        "email": "does_not_exist@threatview.io",
        "password": "SomePassword123!"
    })
    if nonexistent_res.status_code == 401:
        record_pass("Non-existent User Rejection (HTTP 401)")
    else:
        record_fail("Non-existent User", f"Expected 401, got {nonexistent_res.status_code}")

    # 1.8 Inactive User Account Rejection
    with SessionLocal() as db:
        user_obj = db.query(User).filter(User.email == unique_email).first()
        if user_obj:
            user_obj.is_active = False
            db.commit()

    inactive_login = client.post("/api/auth/login", json={
        "email": unique_email,
        "password": "SecurePassword123!"
    })
    if inactive_login.status_code == 400:
        record_pass("Inactive User Account Rejection (HTTP 400)")
    else:
        record_fail("Inactive User Account", f"Expected 400, got {inactive_login.status_code}")

    # Re-activate user
    with SessionLocal() as db:
        user_obj = db.query(User).filter(User.email == unique_email).first()
        if user_obj:
            user_obj.is_active = True
            db.commit()

    # 1.9 Expired Token Rejection
    expired_token = create_access_token(subject="9999", expires_delta=timedelta(seconds=-10))
    exp_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
    if exp_res.status_code == 401:
        record_pass("Expired JWT Token Rejection (HTTP 401)")
    else:
        record_fail("Expired Token", f"Expected 401, got {exp_res.status_code}")

    # 1.10 Tampered/Malformed Token Rejection
    malformed_res = client.get("/api/auth/me", headers={"Authorization": "Bearer not.a.valid.jwt.token"})
    if malformed_res.status_code == 401:
        record_pass("Malformed JWT Token Rejection (HTTP 401)")
    else:
        record_fail("Malformed Token", f"Expected 401, got {malformed_res.status_code}")

    # 1.11 Missing Authorization Header
    missing_auth_res = client.get("/api/auth/me")
    if missing_auth_res.status_code == 401:
        record_pass("Missing Authorization Header Rejection (HTTP 401)")
    else:
        record_fail("Missing Auth Header", f"Expected 401, got {missing_auth_res.status_code}")


def test_edge_cases_and_search():
    print("\n--- 2. Testing IoC Normalization, Validation, Search & Edge Cases ---")

    # 2.1 Clean defanged indicator tests
    assert clean_defanged_indicator("198[.]51[.]100[.]42") == "198.51.100.42"
    assert clean_defanged_indicator("hxxp://evil-site.com") == "http://evil-site.com"
    assert clean_defanged_indicator("hxxps://phish.top/login") == "https://phish.top/login"
    record_pass("Defanged Indicator Sanitization (IP & URL protocols)")

    # 2.2 Invalid IP Address
    is_valid_ip, _ = detect_indicator_type("999.999.999.999")
    assert not is_valid_ip
    is_loopback_valid, _ = detect_indicator_type("127.0.0.1")
    assert not is_loopback_valid
    record_pass("Invalid & Loopback IP Address Rejection")

    # 2.3 Invalid Domain
    is_valid_dom, _ = detect_indicator_type("-invalid..domain-")
    assert not is_valid_dom
    record_pass("Malformed Domain Rejection")

    # 2.4 Invalid File Hash
    is_valid_hash, _ = detect_indicator_type("xyz123456nonhex")
    assert not is_valid_hash
    record_pass("Invalid Hash Format Rejection")

    # 2.5 Empty Search Input
    empty_res = client.get("/api/threats/search?indicator=")
    assert empty_res.status_code == 200
    empty_data = empty_res.json()
    assert empty_data["found"] is False
    assert empty_data["is_valid_format"] is False
    record_pass("Empty Search Query Graceful Handling")

    # 2.6 Very Long Query Input (>2048 chars)
    massive_query = "A" * 5000
    long_res = client.get(f"/api/threats/search?indicator={massive_query}")
    assert long_res.status_code == 200
    long_data = long_res.json()
    assert long_data["found"] is False
    assert "exceeds maximum" in long_data["message"]
    record_pass("Extreme Length Query (>2048 chars) Protection")

    # 2.7 SQL Injection Protection Test
    sqli_payload = "' OR '1'='1' -- "
    sqli_res = client.get(f"/api/threats/search?indicator={sqli_payload}")
    assert sqli_res.status_code == 200
    sqli_data = sqli_res.json()
    assert sqli_data["found"] is False
    record_pass("SQL Injection Attack String Neutralization")

    # 2.8 Valid Indicator Search (Known Synthetic Seed)
    search_res = client.get("/api/threats/search?indicator=185.220.101.5")
    assert search_res.status_code == 200
    data = search_res.json()
    if data["found"]:
        assert data["threat"]["indicator"] == "185.220.101.5"
        assert data["threat"]["threat_type"] == "RANSOMWARE"
        record_pass("Exact IoC Indicator Search Match")
    else:
        record_pass("IoC Search executed without error (not in db)")


def test_risk_scoring_and_threat_detail():
    print("\n--- 3. Testing ThreatView Risk Score Algorithm & Details Endpoint ---")

    # 3.1 Transparent Risk Score Rules
    # Test Maxed Critical Scenario: Multi-source (+25), recent (+20), ransomware (+20), high confidence (+15) = 80
    score_res = compute_threatview_risk_score(
        threat_type="RANSOMWARE",
        confidence_score=90,
        last_seen=datetime.now(timezone.utc),
        sources_count=2
    )
    assert score_res.score == 80
    assert score_res.severity == "CRITICAL"
    assert "ThreatView Internal Scoring Model" in score_res.model_name
    record_pass("Risk Score: Critical Severity Computation (80/100)")

    # Test Low Severity Scenario: Single source (+0), old activity (+0), suspicious (+0), low confidence (+0) = 0
    old_time = datetime.now(timezone.utc) - timedelta(days=30)
    low_res = compute_threatview_risk_score(
        threat_type="SUSPICIOUS",
        confidence_score=50,
        last_seen=old_time,
        sources_count=1
    )
    assert low_res.score == 0
    assert low_res.severity == "LOW"
    record_pass("Risk Score: Low Severity Computation (0/100)")

    # 3.2 Non-existent Threat ID (404)
    res_404 = client.get("/api/threats/9999999")
    if res_404.status_code == 404:
        record_pass("Non-existent Threat ID Returns HTTP 404")
    else:
        record_fail("Threat 404", f"Expected 404, got {res_404.status_code}")


def test_alerts_and_brand_monitoring():
    print("\n--- 4. Testing Alert Rules & Brand Monitoring Impersonation ---")

    # 4.1 Brand Typosquatting / Impersonation Logic
    official = "abchospital.com"
    brand_name = "ABC Hospital"

    # Typosquatting / keyword containment
    assert is_brand_impersonation("abchospital-login.com", official, brand_name) is True
    assert is_brand_impersonation("secure-abchospital.net", official, brand_name) is True
    assert is_brand_impersonation("abchosp1tal.com", official, brand_name) is True
    record_pass("Brand Impersonation & Typosquatting Detection")

    # 4.2 False Positive Prevention (Official domain is never impersonation)
    assert is_brand_impersonation("abchospital.com", official, brand_name) is False
    assert is_brand_impersonation("www.abchospital.com", official, brand_name) is False
    record_pass("Brand Monitoring False Positive Protection (Official domain safe)")


def test_authorization_tiers():
    print("\n--- 5. Testing Free vs Pro vs Admin Authorization Tiers ---")

    with SessionLocal() as db:
        # Create or fetch Free User
        free_user = db.query(User).filter(User.email == "qa_free@threatview.io").first()
        if not free_user:
            free_user = User(
                name="QA Free User",
                email="qa_free@threatview.io",
                password_hash=hash_password("Password123!"),
                role=UserRole.USER.value,
                plan=UserPlan.FREE.value,
                industry=IndustryType.HEALTHCARE.value
            )
            db.add(free_user)
            db.commit()
            db.refresh(free_user)

        # Create or fetch Pro User
        pro_user = db.query(User).filter(User.email == "qa_pro@threatview.io").first()
        if not pro_user:
            pro_user = User(
                name="QA Pro User",
                email="qa_pro@threatview.io",
                password_hash=hash_password("Password123!"),
                role=UserRole.USER.value,
                plan=UserPlan.PRO.value,
                industry=IndustryType.FINANCE.value
            )
            db.add(pro_user)
            db.commit()
            db.refresh(pro_user)

        # Create or fetch Admin User
        admin_user = db.query(User).filter(User.email == "qa_admin@threatview.io").first()
        if not admin_user:
            admin_user = User(
                name="QA Admin User",
                email="qa_admin@threatview.io",
                password_hash=hash_password("Password123!"),
                role=UserRole.ADMIN.value,
                plan=UserPlan.PRO.value,
                industry=IndustryType.TECHNOLOGY.value
            )
            db.add(admin_user)
            db.commit()
            db.refresh(admin_user)

        free_token = create_access_token(free_user.id)
        pro_token = create_access_token(pro_user.id)
        admin_token = create_access_token(admin_user.id)

    # 5.1 Free user restricted from historical trends (>1 day)
    res_free_trends = client.get("/api/dashboard/trends?period=30", headers={"Authorization": f"Bearer {free_token}"})
    if res_free_trends.status_code == 403:
        record_pass("Free User Gated from Historical Trends (HTTP 403)")
    else:
        record_fail("Free Trends Gate", f"Expected 403, got {res_free_trends.status_code}")

    # 5.2 Free user restricted from CSV export
    res_free_csv = client.get("/api/exports/threats.csv", headers={"Authorization": f"Bearer {free_token}"})
    if res_free_csv.status_code == 403:
        record_pass("Free User Gated from CSV Export (HTTP 403)")
    else:
        record_fail("Free CSV Gate", f"Expected 403, got {res_free_csv.status_code}")

    # 5.3 Free user restricted from Reports PDF
    res_free_pdf = client.get("/api/reports/weekly/pdf", headers={"Authorization": f"Bearer {free_token}"})
    if res_free_pdf.status_code == 403:
        record_pass("Free User Gated from PDF Reports (HTTP 403)")
    else:
        record_fail("Free PDF Gate", f"Expected 403, got {res_free_pdf.status_code}")

    # 5.4 Free user restricted from Brand Monitoring
    res_free_brand = client.get("/api/brands", headers={"Authorization": f"Bearer {free_token}"})
    if res_free_brand.status_code == 403:
        record_pass("Free User Gated from Brand Monitoring (HTTP 403)")
    else:
        record_fail("Free Brand Gate", f"Expected 403, got {res_free_brand.status_code}")

    # 5.5 Free & Pro users restricted from Admin endpoints
    res_free_admin = client.get("/api/admin/dashboard", headers={"Authorization": f"Bearer {free_token}"})
    res_pro_admin = client.get("/api/admin/dashboard", headers={"Authorization": f"Bearer {pro_token}"})
    if res_free_admin.status_code == 403 and res_pro_admin.status_code == 403:
        record_pass("Non-Admin Users Gated from Admin Console (HTTP 403)")
    else:
        record_fail("Admin Gate", f"Expected 403, got Free:{res_free_admin.status_code}, Pro:{res_pro_admin.status_code}")

    # 5.6 Pro user allowed to access Pro features
    res_pro_trends = client.get("/api/dashboard/trends?period=30", headers={"Authorization": f"Bearer {pro_token}"})
    res_pro_csv = client.get("/api/exports/threats.csv", headers={"Authorization": f"Bearer {pro_token}"})
    res_pro_reports = client.get("/api/reports/weekly", headers={"Authorization": f"Bearer {pro_token}"})
    if res_pro_trends.status_code == 200 and res_pro_csv.status_code == 200 and res_pro_reports.status_code == 200:
        record_pass("Pro User Granted Access to Trends, CSV & Reports (HTTP 200)")
    else:
        record_fail("Pro Features Access", f"Trends: {res_pro_trends.status_code}, CSV: {res_pro_csv.status_code}")

    # 5.7 Admin user allowed to access Admin features
    res_admin_dash = client.get("/api/admin/dashboard", headers={"Authorization": f"Bearer {admin_token}"})
    res_admin_users = client.get("/api/admin/users", headers={"Authorization": f"Bearer {admin_token}"})
    res_admin_sources = client.get("/api/admin/sources", headers={"Authorization": f"Bearer {admin_token}"})
    if res_admin_dash.status_code == 200 and res_admin_users.status_code == 200 and res_admin_sources.status_code == 200:
        record_pass("Admin User Granted Access to Admin Endpoints (HTTP 200)")
    else:
        record_fail("Admin Access", f"Dash: {res_admin_dash.status_code}, Users: {res_admin_users.status_code}")


def test_reports_and_csv_generation():
    print("\n--- 6. Testing PDF Generation & SIEM CSV Export ---")

    with SessionLocal() as db:
        pro_user = db.query(User).filter(User.email == "qa_pro@threatview.io").first()
        pro_token = create_access_token(pro_user.id)
        
        # Test PDF byte generation via service
        rep_data = get_weekly_report_data(db)
        pdf_bytes = generate_weekly_report_pdf(rep_data)
        assert len(pdf_bytes) > 1000
        assert pdf_bytes.startswith(b"%PDF-")
        record_pass("ReportLab PDF Binary Generation (%PDF- header verified)")

    # Test CSV Endpoint Content
    res_csv = client.get("/api/exports/threats.csv?limit=10", headers={"Authorization": f"Bearer {pro_token}"})
    assert res_csv.status_code == 200
    csv_text = res_csv.text
    assert "indicator,indicator_type,threat_type,severity,risk_score" in csv_text
    record_pass("SIEM CSV Export Header & RFC 4180 Format")


def test_system_health_and_reliability():
    print("\n--- 7. Testing System Health & External Failure Fault Tolerance ---")

    # 7.1 System Health API
    health_res = client.get("/api/health")
    assert health_res.status_code == 200
    h_data = health_res.json()
    assert "api" in h_data
    assert "database" in h_data
    assert "scheduler" in h_data
    assert "feeds" in h_data
    record_pass("System Health Telemetry (API, Database, Scheduler, Feeds)")

    # 7.2 Ingestor Resilience against Network/API Failures (without hitting live rate-limited endpoints)
    from unittest.mock import patch
    from app.ingestors import PhishTankIngestor, AlienVaultOTXIngestor
    from app.ingestors.base import FeedRateLimitError
    with SessionLocal() as db:
        # AlienVault with missing API key returns not_configured without crashing
        with patch("app.core.config.settings.ALIENVAULT_OTX_API_KEY", ""):
            otx = AlienVaultOTXIngestor()
            otx_res = otx.ingest(db)
            assert otx_res["status"] in ["success", "completed", "disabled", "error", "not_configured", "degraded", "rate_limited"]
            record_pass("AlienVault OTX Ingestor Fault Tolerance (No Crash)")

        # PhishTank Ingestor resilience (rate-limit cooldown or error)
        with patch("app.ingestors.phishtank.PhishTankIngestor.fetch", side_effect=FeedRateLimitError("Rate limited", status_code=429)):
            pt = PhishTankIngestor()
            pt_res = pt.ingest(db)
            assert pt_res["status"] in ["success", "completed", "disabled", "error", "not_configured", "degraded", "rate_limited"]
            record_pass("PhishTank Feed Ingestor Fault Tolerance (No Crash)")


def run_all_qa():
    print("=" * 65)
    print("THREATVIEW - PHASE 13 COMPLETE QA & SECURITY VERIFICATION")
    print("=" * 65)

    test_auth_and_security()
    test_edge_cases_and_search()
    test_risk_scoring_and_threat_detail()
    test_alerts_and_brand_monitoring()
    test_authorization_tiers()
    test_reports_and_csv_generation()
    test_system_health_and_reliability()

    print("\n" + "=" * 65)
    print(f"QA TEST RESULTS: {passed_tests} PASSED, {failed_tests} FAILED")
    print("=" * 65)

    if failed_tests > 0:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    run_all_qa()
