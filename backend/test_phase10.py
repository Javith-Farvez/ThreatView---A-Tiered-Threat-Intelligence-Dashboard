import sys
import io
import csv
from fastapi.testclient import TestClient
from app.main import app
from app.database.session import get_db
from app.models.domain import User, Threat, UserRole, UserPlan, IndicatorType, ThreatType, SeverityLevel
from app.core.security import hash_password, create_access_token

client = TestClient(app)

def run_phase10_tests():
    print("=========================================")
    print("THREATVIEW PHASE 10 - REPORT & EXPORT TESTS")
    print("=========================================\n")

    db = next(get_db())

    # 1. Ensure test user exists
    test_email = "reporting_admin@threatview.io"
    user = db.query(User).filter(User.email == test_email).first()
    if not user:
        user = User(
            name="Reporting SOC Admin",
            email=test_email,
            password_hash=hash_password("ReportPass123!"),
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

    # Ensure some threats exist in database for testing
    threat_count = db.query(Threat).count()
    if threat_count < 5:
        print("Seeding sample test threats...")
        for i in range(10):
            t = Threat(
                indicator=f"192.168.10.{i+10}",
                indicator_type=IndicatorType.IP.value,
                threat_type=ThreatType.RANSOMWARE.value if i % 2 == 0 else ThreatType.PHISHING.value,
                severity=SeverityLevel.CRITICAL.value if i < 3 else SeverityLevel.HIGH.value,
                risk_score=85 - (i * 3),
                confidence_score=90,
                country="United States" if i % 2 == 0 else "Germany",
                is_active=True
            )
            db.add(t)
        db.commit()
        threat_count = db.query(Threat).count()

    print(f"[OK] Database active threat count: {threat_count}")

    # 2. Test GET /api/reports/weekly (JSON report metrics & executive summary)
    print("\n--- 1. Testing GET /api/reports/weekly (JSON Report Preview) ---")
    res_json = client.get("/api/reports/weekly", headers=headers)
    print(f"GET /api/reports/weekly Status: {res_json.status_code}")
    assert res_json.status_code == 200, f"Weekly report JSON failed: {res_json.text}"

    report_data = res_json.json()
    assert "executive_summary" in report_data, "Executive summary missing from response"
    assert "total_threats" in report_data, "total_threats missing from response"
    assert report_data["total_threats"] >= 1, "Expected total_threats >= 1"

    print(f"[OK] Dynamic Executive Summary generated: '{report_data['executive_summary'][:100]}...'")
    print(f"     Total Threats: {report_data['total_threats']} | Critical: {report_data['critical_threats']}")

    # 3. Test GET /api/reports/weekly/pdf (ReportLab PDF Generation)
    print("\n--- 2. Testing GET /api/reports/weekly/pdf (PDF Generation) ---")
    res_pdf = client.get("/api/reports/weekly/pdf", headers=headers)
    print(f"GET /api/reports/weekly/pdf Status: {res_pdf.status_code}")
    assert res_pdf.status_code == 200, f"Weekly report PDF failed: {res_pdf.text}"
    assert res_pdf.headers["content-type"] == "application/pdf"

    pdf_content = res_pdf.content
    print(f"[OK] ReportLab PDF generated successfully. Bytes length: {len(pdf_content)} bytes")
    assert len(pdf_content) > 1000, f"Expected non-empty PDF file, got {len(pdf_content)} bytes"
    assert pdf_content.startswith(b"%PDF"), "PDF binary header verification failed"
    print("[OK] PDF binary header %PDF verified.")

    # 4. Test GET /api/exports/threats.csv (CSV Export)
    print("\n--- 3. Testing GET /api/exports/threats.csv (CSV Export) ---")
    res_csv = client.get("/api/exports/threats.csv?limit=50", headers=headers)
    print(f"GET /api/exports/threats.csv Status: {res_csv.status_code}")
    assert res_csv.status_code == 200, f"CSV export failed: {res_csv.text}"
    assert "text/csv" in res_csv.headers["content-type"]

    csv_text = res_csv.text
    print(f"[OK] CSV exported. Content length: {len(csv_text)} characters")

    # Verify CSV structure & columns
    reader = list(csv.reader(io.StringIO(csv_text)))
    assert len(reader) >= 2, "Expected CSV header + data rows"

    header = reader[0]
    expected_columns = [
        "indicator",
        "indicator_type",
        "threat_type",
        "severity",
        "risk_score",
        "confidence_score",
        "country",
        "source",
        "first_seen",
        "last_seen"
    ]
    print(f"Header columns: {header}")
    for col in expected_columns:
        assert col in header, f"Required column '{col}' missing from CSV export header"

    sample_row = reader[1]
    print(f"Sample Row: {sample_row}")
    print("[OK] CSV headers and structure verified.")

    # 5. Test Large Dataset Export
    print("\n--- 4. Testing Large Dataset CSV Export ---")
    res_large = client.get("/api/exports/threats.csv?limit=5000", headers=headers)
    assert res_large.status_code == 200
    print(f"[OK] Large dataset CSV request returned 200 OK without timeout/memory error.")

    print("\nALL PHASE 10 REPORTING & EXPORT TESTS PASSED SUCCESSFULLY!")
    sys.exit(0)

if __name__ == "__main__":
    try:
        run_phase10_tests()
    except Exception as e:
        print(f"\n[X] TEST FAILURE: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
