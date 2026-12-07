import os
import sys
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.normalization.risk_score import compute_threatview_risk_score
from app.main import app
from app.database.session import Base, get_db
from app.models.domain import Threat, ThreatSource, ThreatSourceMapping

SQLALCHEMY_DATABASE_URL = "sqlite:///:memory:"
engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


def test_risk_score_model_ranges():
    print("=== Testing ThreatView Risk Score Rules & Severity Ranges ===")
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=30)

    res_low = compute_threatview_risk_score(
        threat_type="SUSPICIOUS",
        confidence_score=50,
        last_seen=old,
        sources_count=1
    )
    assert res_low.severity == "LOW", f"Expected LOW, got {res_low.severity}"
    print("[OK] LOW severity range verified.")

    res_med = compute_threatview_risk_score(
        threat_type="SUSPICIOUS",
        confidence_score=90,
        last_seen=now,
        sources_count=1
    )
    assert res_med.severity == "MEDIUM", f"Expected MEDIUM, got {res_med.severity}"
    print("[OK] MEDIUM severity range verified.")

    res_high = compute_threatview_risk_score(
        threat_type="MALWARE",
        confidence_score=50,
        last_seen=now,
        sources_count=2
    )
    assert res_high.severity == "HIGH", f"Expected HIGH, got {res_high.severity}"
    print("[OK] HIGH severity range verified.")

    res_crit = compute_threatview_risk_score(
        threat_type="RANSOMWARE",
        confidence_score=95,
        last_seen=now,
        sources_count=2
    )
    assert res_crit.severity == "CRITICAL", f"Expected CRITICAL, got {res_crit.severity}"
    print("[OK] CRITICAL severity range verified.")


def test_api_detail_endpoint():
    print("\n=== Testing GET /api/threats/{id} Endpoint Payload ===")
    prev_override = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override_get_db
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)

    try:
        with TestingSessionLocal() as db:
            src = ThreatSource(name="AlienVault OTX", source_type="API", enabled=True)
            db.add(src)
            db.flush()
            t = Threat(
                indicator="45.83.220.14",
                indicator_type="IP",
                threat_type="BOTNET",
                severity="CRITICAL",
                risk_score=90,
                confidence_score=85,
                first_seen=datetime.now(timezone.utc),
                last_seen=datetime.now(timezone.utc),
            )
            db.add(t)
            db.flush()
            db.add(ThreatSourceMapping(threat_id=t.id, source_id=src.id, external_id="pulse-1"))
            db.commit()
            tid = t.id

        response = client.get(f"/api/threats/{tid}")
        assert response.status_code == 200, f"Failed with status {response.status_code}"
        data = response.json()
        assert data["sources"] == ["AlienVault OTX"]
        for key in ("threat", "sources", "threatview_risk_score", "recommendation", "timeline", "related_intelligence"):
            assert key in data, f"Missing '{key}'"
        print("[OK] GET /api/threats/{id} detail response structure & real attribution verified.")
    finally:
        if prev_override is not None:
            app.dependency_overrides[get_db] = prev_override
        else:
            app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=engine)


if __name__ == "__main__":
    test_risk_score_model_ranges()
    test_api_detail_endpoint()
    print("\nALL PHASE 7 TESTS PASSED SUCCESSFULLY!")
