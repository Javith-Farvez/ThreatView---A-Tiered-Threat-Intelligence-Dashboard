import os
import sys
import json
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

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


def seed_isolated_real_format_data():
    with TestingSessionLocal() as db:
        src = ThreatSource(name="AlienVault OTX", source_type="API", enabled=True)
        db.add(src)
        db.flush()
        items = [
            ("45.83.220.14", "IP", "BOTNET", "CRITICAL", 90),
            ("evil-c2-lookup.net", "DOMAIN", "PHISHING", "HIGH", 85),
            ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "HASH", "RANSOMWARE", "CRITICAL", 95),
        ]
        for ind, itype, ttype, sev, score in items:
            t = Threat(
                indicator=ind,
                indicator_type=itype,
                threat_type=ttype,
                severity=sev,
                risk_score=score,
                confidence_score=85,
                first_seen=datetime.now(timezone.utc),
                last_seen=datetime.now(timezone.utc),
            )
            db.add(t)
            db.flush()
            db.add(ThreatSourceMapping(threat_id=t.id, source_id=src.id, external_id="pulse-1"))
        db.commit()


def run_tests():
    print("=========================================")
    print("THREATVIEW PHASE 6 - IOC SEARCH TESTS")
    print("=========================================\n")

    prev_override = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override_get_db
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)

    try:
        seed_isolated_real_format_data()

        test_cases = [
            ("1. Valid IP Search", "/api/threats/search?indicator=45.83.220.14", True),
            ("2. Defanged IP Search", "/api/threats/search?indicator=45[.]83[.]220[.]14", True),
            ("3. Domain Search", "/api/threats/search?indicator=evil-c2-lookup.net", True),
            ("4. Defanged Domain Search", "/api/threats/search?indicator=evil-c2-lookup[.]net", True),
            ("5. Hash Search", "/api/threats/search?indicator=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", True),
            ("6. Unknown Indicator", "/api/threats/search?indicator=199.99.99.99", False),
            ("7. Invalid Indicator Format", "/api/threats/search?indicator=invalid_junk_format!!!", False),
            ("8. Empty Search Query", "/api/threats/search?indicator=", False),
        ]

        all_passed = True
        for title, endpoint, expect_found in test_cases:
            response = client.get(endpoint)
            if response.status_code == 200:
                data = response.json()
                json_str = json.dumps(data).lower()
                if "safe" in json_str:
                    print(f"[X] ERROR ({title}): Output contains forbidden word 'safe'")
                    all_passed = False
                if expect_found and not data.get("found"):
                    print(f"[X] Expected found=True for {endpoint}")
                    all_passed = False
                elif not expect_found and data.get("found"):
                    print(f"[X] Expected found=False for {endpoint}")
                    all_passed = False
                else:
                    print(f"[OK] {title} (found={data.get('found')})")
            else:
                print(f"[X] ERROR ({title}): Received status {response.status_code}")
                all_passed = False

        if all_passed:
            print("\nALL PHASE 6 SEARCH TESTS PASSED SUCCESSFULLY!")
        else:
            sys.exit(1)
    finally:
        if prev_override is not None:
            app.dependency_overrides[get_db] = prev_override
        else:
            app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=engine)


if __name__ == "__main__":
    run_tests()
