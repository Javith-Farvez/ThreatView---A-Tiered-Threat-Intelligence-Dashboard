"""
THREATVIEW - FEED HEALTH MONITORING TEST SUITE (REAL DATA ONLY)
Uses an isolated in-memory SQLite database so tests never pollute production storage.
Tests:
- All 5 status computations: Connected, Degraded, Rate Limited (429), Failed (503), Not Configured
- Concurrent sync lock prevention (409 Conflict)
- RBAC permissions (non-admin 403)
- Sync logs pagination & audit logging
"""
import os
import sys
import time
import threading
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database.session import Base, get_db
from app.models.domain import (
    User,
    UserRole,
    UserPlan,
    IndustryType,
    AuditLog,
    ThreatSource,
)
from app.core.security import hash_password, create_access_token
from app.ingestors.base import FeedFetchError, FeedRateLimitError
from app.services.sync_lock import acquire_source_sync, release_source_sync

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


def setup_test_users():
    ts = int(time.time())
    with TestingSessionLocal() as db:
        regular_user = User(
            name="Feed Health Analyst",
            email=f"fh_user_{ts}@threatview.io",
            password_hash=hash_password("AnalystPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.FREE.value,
            industry=IndustryType.FINANCE.value,
            is_active=True,
        )
        admin_user = User(
            name="Feed Health Admin",
            email=f"fh_admin_{ts}@threatview.io",
            password_hash=hash_password("AdminPass123!"),
            role=UserRole.ADMIN.value,
            plan=UserPlan.PRO.value,
            industry=IndustryType.TECHNOLOGY.value,
            is_active=True,
        )
        db.add_all([regular_user, admin_user])
        db.commit()
        db.refresh(regular_user)
        db.refresh(admin_user)

        user_token = create_access_token(regular_user.id)
        admin_token = create_access_token(admin_user.id)
        return regular_user.id, admin_user.id, user_token, admin_token


def run_tests():
    print("=================================================================")
    print("THREATVIEW - FEED HEALTH MONITORING VERIFICATION (REAL SOURCES)")
    print("=================================================================")

    prev_override = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override_get_db
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)

    try:
        user_id, admin_id, user_token, admin_token = setup_test_users()
        user_headers = {"Authorization": f"Bearer {user_token}"}
        admin_headers = {"Authorization": f"Bearer {admin_token}"}

        # 1. Unauthenticated access rejected
        r = client.get("/api/feeds/health")
        if r.status_code == 401:
            record_pass("Unauthenticated GET /api/feeds/health rejected (401)")
        else:
            record_fail("Unauthenticated GET /api/feeds/health rejected", f"got {r.status_code}")

        r = client.post("/api/feeds/1/sync")
        if r.status_code == 401:
            record_pass("Unauthenticated POST /api/feeds/{id}/sync rejected (401)")
        else:
            record_fail("Unauthenticated POST /api/feeds/{id}/sync rejected", f"got {r.status_code}")

        # 2. Only real sources registered (no Demo feed)
        r = client.get("/api/feeds/health", headers=user_headers)
        if r.status_code == 200 and "summary" in r.json() and "sources" in r.json():
            data = r.json()
            source_names = [s["name"] for s in data["sources"]]
            if (
                "PhishTank" in source_names
                and "AlienVault OTX" in source_names
                and not any("demo" in n.lower() for n in source_names)
            ):
                record_pass("GET /api/feeds/health returns ONLY real sources (AlienVault OTX, PhishTank)")
            else:
                record_fail("GET /api/feeds/health sources", f"unexpected sources: {source_names}")
        else:
            record_fail("GET /api/feeds/health", f"status={r.status_code} body={r.text}")
            return

        r = client.get("/api/feeds/health/summary", headers=user_headers)
        if r.status_code == 200 and "connected_count" in r.json() and "rate_limited_count" in r.json():
            record_pass("GET /api/feeds/health/summary exposes all 5 real status counters")
        else:
            record_fail("GET /api/feeds/health/summary", f"status={r.status_code} body={r.text}")

        sources = client.get("/api/feeds/health", headers=user_headers).json()["sources"]
        otx_src = next(s for s in sources if s["name"] == "AlienVault OTX")
        phish_src = next(s for s in sources if s["name"] == "PhishTank")

        # 3. Non-admin blocked from manual sync
        r = client.post(f"/api/feeds/{phish_src['id']}/sync", headers=user_headers)
        if r.status_code == 403:
            record_pass("Non-admin blocked from POST /api/feeds/{id}/sync (403)")
        else:
            record_fail("Non-admin blocked from manual sync", f"got {r.status_code}")

        r = client.post("/api/feeds/sync-all", headers=user_headers)
        if r.status_code == 403:
            record_pass("Non-admin blocked from POST /api/feeds/sync-all (403)")
        else:
            record_fail("Non-admin blocked from sync-all", f"got {r.status_code}")

        # 4. AlienVault OTX without API key -> Not Configured
        with patch("app.core.config.settings.ALIENVAULT_OTX_API_KEY", ""):
            r = client.post(f"/api/feeds/{otx_src['id']}/sync", headers=admin_headers)
            if r.status_code == 200:
                body = r.json()
                if (
                    body["sync_report"]["status"] == "not_configured"
                    and body["source"]["health_status"] == "Not Configured"
                ):
                    record_pass("Unconfigured AlienVault OTX reports 'Not Configured' (never fake success)")
                else:
                    record_fail("Unconfigured AlienVault OTX", f"unexpected body: {body}")
            else:
                record_fail("Unconfigured AlienVault OTX", f"status={r.status_code}")

        # 5. Connected status on valid OTX response + duplicate prevention on resync
        sample_otx_payload = {
            "results": [
                {
                    "id": "otx-pulse-real-101",
                    "name": "Cobalt Strike C2 Beacon Cluster",
                    "description": "Active C2 infrastructure observed targeting enterprise finance",
                    "tags": ["c2", "botnet"],
                    "targeted_countries": ["United States"],
                    "industries": ["Financial Services"],
                    "created": "2026-12-01T10:00:00Z",
                    "modified": "2026-12-05T12:00:00Z",
                    "indicators": [
                        {"indicator": "45.83.220.14", "type": "IPv4", "created": "2026-12-01T10:00:00Z"}
                    ],
                }
            ]
        }

        def fake_otx_fetch(self_ingestor):
            self_ingestor.last_api_status = 200
            return sample_otx_payload

        with patch("app.core.config.settings.ALIENVAULT_OTX_API_KEY", "test-secret-key-xyz"), \
             patch("app.ingestors.alienvault.AlienVaultOTXIngestor.fetch", autospec=True, side_effect=fake_otx_fetch):
            r = client.post(f"/api/feeds/{otx_src['id']}/sync", headers=admin_headers)
            if r.status_code == 200:
                body = r.json()
                if (
                    body["sync_report"]["status"] == "success"
                    and body["sync_report"]["created"] == 1
                    and body["source"]["health_status"] == "Connected"
                    and body["source"]["last_api_status"] == 200
                    and body["source"]["last_success_at"] is not None
                ):
                    record_pass("Admin manual sync with real OTX payload -> Connected & 1 created")
                else:
                    record_fail("Connected OTX sync", f"unexpected body: {body}")
            else:
                record_fail("Connected OTX sync", f"status={r.status_code}")

            # Resync same payload -> 0 created, 1 updated (duplicate prevention)
            r2 = client.post(f"/api/feeds/{otx_src['id']}/sync", headers=admin_headers)
            if r2.status_code == 200 and r2.json()["sync_report"]["created"] == 0 and r2.json()["sync_report"]["updated"] == 1:
                record_pass("Re-sync prevents duplicate indicators & updates last_seen")
            else:
                record_fail("Duplicate prevention on resync", f"body={r2.text}")

        # 5b. Connected status preserved when unsupported non-IoC metadata is skipped, plus quality & 6 counters exposed
        sample_otx_unsupported = {
            "results": [
                {
                    "id": "otx-pulse-meta-202",
                    "name": "CVE & YARA Telemetry Pulse",
                    "description": "Contains CVE indicator alongside YARA and Mutex metadata",
                    "tags": ["cve", "exploit"],
                    "created": "2026-12-03T08:00:00Z",
                    "modified": "2026-12-06T10:00:00Z",
                    "indicators": [
                        {"indicator": "CVE-2025-1234", "type": "CVE"},
                        {"indicator": "rule DetectStealer { condition: true }", "type": "YARA"},
                        {"indicator": "Global\\StealerMutex01", "type": "Mutex"},
                    ],
                }
            ]
        }

        def fake_otx_unsupported(self_ingestor):
            self_ingestor.last_api_status = 200
            return sample_otx_unsupported

        with patch("app.core.config.settings.ALIENVAULT_OTX_API_KEY", "test-secret-key-xyz"), \
             patch("app.ingestors.alienvault.AlienVaultOTXIngestor.fetch", autospec=True, side_effect=fake_otx_unsupported):
            r_meta = client.post(f"/api/feeds/{otx_src['id']}/sync", headers=admin_headers)
            body_m = r_meta.json()
            src_m = body_m.get("source", {})
            rep_m = body_m.get("sync_report", {})
            if (
                r_meta.status_code == 200
                and src_m.get("health_status") == "Connected"
                and src_m.get("normalization_quality") == "Unsupported Metadata Skipped"
                and src_m.get("last_error") is None
                and rep_m.get("fetched") == 3
                and rep_m.get("inserted") == 1
                and rep_m.get("updated") == 0
                and rep_m.get("duplicate") == 0
                and rep_m.get("rejected") == 0
                and rep_m.get("unsupported") == 2
                and src_m.get("last_fetched_count") == 3
                and src_m.get("last_unsupported_count") == 2
            ):
                record_pass("Unsupported non-IoC metadata keeps feed 'Connected' with distinct quality & 6 counters")
            else:
                record_fail("Unsupported metadata feed health", f"body={body_m}")

        # 6. Rate Limited (HTTP 429) -> Rate Limited
        with patch(
            "app.ingestors.phishtank.PhishTankIngestor.fetch",
            side_effect=FeedRateLimitError("PhishTank Rate Limit Exceeded (HTTP 429).", status_code=429),
        ):
            r = client.post(f"/api/feeds/{phish_src['id']}/sync", headers=admin_headers)
            if r.status_code == 200:
                body = r.json()
                if (
                    body["sync_report"]["status"] == "rate_limited"
                    and body["source"]["health_status"] == "Rate Limited"
                    and body["source"]["last_api_status"] == 429
                ):
                    record_pass("HTTP 429 reports 'Rate Limited' accurately")
                else:
                    record_fail("Rate Limited status", f"unexpected body: {body}")
            else:
                record_fail("Rate Limited status", f"status={r.status_code}")

        # 6b. Verify rate-limit cooldown skips sending repeated upstream HTTP requests while 429 active
        with patch("app.ingestors.phishtank.PhishTankIngestor.fetch") as mock_fetch:
            r_cool = client.post(f"/api/feeds/{phish_src['id']}/sync", headers=admin_headers)
            if (
                r_cool.status_code == 200
                and r_cool.json()["sync_report"]["status"] == "rate_limited"
                and "cooldown" in r_cool.json()["sync_report"]["error"].lower()
                and not mock_fetch.called
            ):
                record_pass("Rate-limit cooldown avoids repeated upstream calls after HTTP 429")
            else:
                record_fail("Rate-limit cooldown guard", f"called={mock_fetch.called} body={r_cool.text}")

        # Reset cooldown window in test DB to verify HTTP 503 failure path next
        with TestingSessionLocal() as db:
            ps = db.query(ThreatSource).filter(ThreatSource.id == phish_src["id"]).first()
            ps.last_api_status = None
            db.commit()

        # 7. HTTP 503 failure -> Failed & increments failed_requests_count
        prev_failed = client.get("/api/feeds/health", headers=user_headers).json()["sources"][1]["failed_requests_count"]
        with patch(
            "app.ingestors.phishtank.PhishTankIngestor.fetch",
            side_effect=FeedFetchError("PhishTank HTTP Error 503: Service Unavailable", status_code=503),
        ):
            r = client.post(f"/api/feeds/{phish_src['id']}/sync", headers=admin_headers)
            if r.status_code == 200:
                body = r.json()
                src_out = body["source"]
                if (
                    body["sync_report"]["status"] == "error"
                    and src_out["health_status"] == "Failed"
                    and src_out["last_api_status"] == 503
                    and src_out["failed_requests_count"] == prev_failed + 1
                ):
                    record_pass("HTTP 503 failure reports 'Failed' & increments failed_requests_count")
                else:
                    record_fail("Failed feed fetch", f"unexpected body: {body}")
            else:
                record_fail("Failed feed fetch", f"status={r.status_code}")

        # 8. Malformed / rejected records -> Degraded
        def fake_phish_bad(self_ingestor):
            self_ingestor.last_api_status = 200
            return [{"url": "not_a_valid_url_at_all", "phish_id": "999"}]

        with patch("app.ingestors.phishtank.PhishTankIngestor.fetch", autospec=True, side_effect=fake_phish_bad):
            r = client.post(f"/api/feeds/{phish_src['id']}/sync", headers=admin_headers)
            if r.status_code == 200 and r.json()["source"]["health_status"] == "Degraded":
                record_pass("Rejected/malformed records report 'Degraded' status")
            else:
                record_fail("Degraded status check", f"status={r.status_code} body={r.text}")

        # 9. Concurrent sync lock returns HTTP 409 Conflict
        assert acquire_source_sync(phish_src["id"]) is True
        try:
            r_conflict = client.post(f"/api/feeds/{phish_src['id']}/sync", headers=admin_headers)
            if r_conflict.status_code == 409:
                record_pass("Concurrent duplicate sync blocked with HTTP 409 Conflict")
            else:
                record_fail("Concurrent sync lock", f"expected 409, got {r_conflict.status_code}")
        finally:
            release_source_sync(phish_src["id"])

        # 10. Sync logs pagination & 404 check
        r = client.get(f"/api/feeds/{phish_src['id']}/logs?skip=0&limit=1", headers=user_headers)
        if r.status_code == 200 and len(r.json()["items"]) == 1 and r.json()["total"] >= 2:
            record_pass("GET /api/feeds/{id}/logs supports pagination")
        else:
            record_fail("Sync logs pagination", f"status={r.status_code} body={r.text}")

        r = client.get("/api/feeds/999999/logs", headers=user_headers)
        if r.status_code == 404:
            record_pass("Non-existent source logs returns 404")
        else:
            record_fail("Non-existent source logs 404", f"got {r.status_code}")

        # 11. Audit log recorded for manual sync without leaking secret keys
        with TestingSessionLocal() as db:
            audit_entry = (
                db.query(AuditLog)
                .filter(AuditLog.user_id == admin_id, AuditLog.action == "MANUAL_FEED_SYNC")
                .first()
            )
            all_audits = " ".join((a.details or "") for a in db.query(AuditLog).all())
            if audit_entry and "test-secret-key-xyz" not in all_audits:
                record_pass("Manual feed sync creates AuditLog entry & never exposes API keys")
            else:
                record_fail("AuditLog verification", "Missing audit log or secret leaked")

    finally:
        if prev_override is not None:
            app.dependency_overrides[get_db] = prev_override
        else:
            app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=engine)

    print("=================================================================")
    print(f"FEED HEALTH TEST RESULTS: {passed} PASSED, {failed} FAILED")
    print("=================================================================")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()
