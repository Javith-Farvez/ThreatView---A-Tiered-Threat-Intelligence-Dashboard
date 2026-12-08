"""
THREATVIEW - CRITICAL SECURITY REMEDIATION & HARDENING VERIFICATION SUITE
Uses isolated in-memory / temporary SQLite storage so production threatview.db
and its 671 genuine threat records are never modified or polluted.
"""
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.cli.provision_admin import provision_admin_user
from app.core.config import Settings
from app.core.rate_limit import (
    auth_limiter,
    export_limiter,
    register_limiter,
    search_limiter,
    sync_limiter,
)
from app.core.security import create_access_token, decode_access_token, hash_password
from app.database.session import Base, SessionLocal, get_db
from app.main import app
from app.models.domain import (
    Alert,
    AlertRule,
    AuditLog,
    Investigation,
    RevokedToken,
    Threat,
    User,
    UserPlan,
    UserRole,
    WatchlistItem,
)
from app.services.scheduler import start_scheduler, shutdown_scheduler
from app.services.sync_lock import (
    acquire_distributed_lock,
    release_distributed_lock,
)

ISO_ENGINE = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
IsoSession = sessionmaker(autocommit=False, autoflush=False, bind=ISO_ENGINE)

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


def reset_rate_limiters():
    for lim in (auth_limiter, register_limiter, search_limiter, export_limiter, sync_limiter):
        lim.reset()


def run_tests():
    print("=================================================================")
    print("THREATVIEW - SECURITY REMEDIATION & HARDENING VERIFICATION")
    print("=================================================================")

    prev_override = app.dependency_overrides.get(get_db)

    def _override_db():
        db = IsoSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    Base.metadata.create_all(bind=ISO_ENGINE)
    client = TestClient(app)

    try:
        reset_rate_limiters()

        # ------------------------------------------------------------------
        # PHASE 1: Privilege Escalation & Admin CLI Provisioning
        # ------------------------------------------------------------------
        r_adm = client.post(
            "/api/auth/register",
            json={
                "name": "Evil Admin",
                "email": "evil_admin@example.com",
                "password": "StrongPassword123!",
                "industry": "Technology",
                "role": "ADMIN",
            },
        )
        if r_adm.status_code == 403:
            record_pass("Public registration with role=ADMIN rejected (HTTP 403)")
        else:
            record_fail("Public role=ADMIN rejection", f"got {r_adm.status_code}: {r_adm.text}")

        r_pro = client.post(
            "/api/auth/register",
            json={
                "name": "Evil Pro",
                "email": "evil_pro@example.com",
                "password": "StrongPassword123!",
                "industry": "Finance",
                "plan": "PRO",
            },
        )
        if r_pro.status_code == 403:
            record_pass("Public registration with plan=PRO rejected (HTTP 403)")
        else:
            record_fail("Public plan=PRO rejection", f"got {r_pro.status_code}: {r_pro.text}")

        r_ok = client.post(
            "/api/auth/register",
            json={
                "name": "Normal Analyst",
                "email": "analyst_pub@example.com",
                "password": "StrongPassword123!",
                "industry": "Healthcare",
            },
        )
        if (
            r_ok.status_code == 201
            and r_ok.json()["user"]["role"] == "USER"
            and r_ok.json()["user"]["plan"] == "FREE"
        ):
            record_pass("Normal public registration strictly assigns USER/FREE")
        else:
            record_fail("Normal public registration", f"status={r_ok.status_code} body={r_ok.text}")

        analyst_token = r_ok.json()["access_token"]
        analyst_id = r_ok.json()["user"]["id"]
        analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

        # Attempt self-upgrade plan/role
        r_self_plan = client.put(
            f"/api/admin/users/{analyst_id}/plan",
            json={"plan": "PRO"},
            headers=analyst_headers,
        )
        r_self_role = client.put(
            f"/api/admin/users/{analyst_id}/role",
            json={"role": "ADMIN"},
            headers=analyst_headers,
        )
        if r_self_plan.status_code == 403 and r_self_role.status_code in (403, 404, 405):
            record_pass("Standard users cannot modify their own role or subscription plan")
        else:
            record_fail("Self privilege modification", f"plan={r_self_plan.status_code}, role={r_self_role.status_code}")

        # CLI admin provisioning authorization guard
        cli_no_auth = subprocess.run(
            [
                sys.executable,
                "-m",
                "app.cli.provision_admin",
                "--name",
                "CliAdmin",
                "--email",
                "cli_admin@example.com",
            ],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            capture_output=True,
            text=True,
        )
        if cli_no_auth.returncode != 0 and "authorization" in cli_no_auth.stderr.lower():
            record_pass("CLI admin provisioning fails safely without --confirm-admin-provision")
        else:
            record_fail("CLI admin auth flag check", f"rc={cli_no_auth.returncode} err={cli_no_auth.stderr}")

        with patch("app.cli.provision_admin.SessionLocal", IsoSession):
            cli_uid = provision_admin_user(
                name="Provisioned Admin",
                email="prov_admin@example.com",
                password="VeryStrongAdminPassword!2026",
            )
            with IsoSession() as db:
                adm_row = db.query(User).filter(User.id == cli_uid).first()
                adm_audit = db.query(AuditLog).filter(AuditLog.action == "CLI_ADMIN_PROVISIONED").first()
                if (
                    adm_row
                    and adm_row.role == "ADMIN"
                    and adm_row.plan == "PRO"
                    and adm_audit is not None
                    and "VeryStrongAdminPassword" not in (adm_audit.details or "")
                ):
                    record_pass("CLI admin provisioning creates ADMIN/PRO with secret-free AuditLog")
                else:
                    record_fail("CLI admin DB verification", f"row={adm_row} audit={adm_audit}")

        # ------------------------------------------------------------------
        # PHASE 2: Production JWT Security & Server-Side Revocation
        # ------------------------------------------------------------------
        # Production Settings validation: SECRET_KEY, REDIS_URL, CORS_ALLOWED_ORIGINS
        try:
            Settings(
                ENVIRONMENT="production",
                SECRET_KEY="threatview_super_secret_jwt_key_2026_phase1_change_in_prod",
                REDIS_URL="redis://redis:6379/0",
                _env_file=None,
            )
            record_fail("Default SECRET_KEY rejection", "Allowed insecure default SECRET_KEY in production")
        except ValueError:
            record_pass("Production Settings rejects default/weak SECRET_KEY")

        try:
            Settings(
                ENVIRONMENT="production",
                SECRET_KEY="A" * 48,
                REDIS_URL="",
                ALLOW_INMEMORY_RATE_LIMIT_SINGLE_WORKER=False,
                _env_file=None,
            )
            record_fail("Production REDIS_URL requirement", "Allowed empty REDIS_URL in production")
        except ValueError:
            record_pass("Production Settings requires REDIS_URL unless single-worker opt-in is explicit")

        prod_cfg = Settings(
            ENVIRONMENT="production",
            SECRET_KEY="X" * 48,
            REDIS_URL="redis://redis:6379/0",
            CORS_ALLOWED_ORIGINS='["https://soc.threatview.io"]',
            _env_file=None,
        )
        if prod_cfg.CORS_ORIGINS == ["https://soc.threatview.io"]:
            record_pass("Production Settings supports CORS_ALLOWED_ORIGINS and strong secret + Redis config")
        else:
            record_fail("CORS_ALLOWED_ORIGINS parsing", f"got {prod_cfg.CORS_ORIGINS}")

        # Redis rate limiter path & strict fail-closed production check on Redis outage
        from unittest.mock import MagicMock
        fake_redis = MagicMock()
        fake_pipe = MagicMock()
        fake_pipe.execute.return_value = [0, 0]
        fake_redis.pipeline.return_value = fake_pipe
        with patch("app.core.rate_limit.InMemoryRateLimiter._get_redis", return_value=fake_redis):
            search_limiter.check("10.0.0.5")
            if fake_redis.pipeline.called:
                record_pass("Redis sliding-window rate limiter executes pipeline commands when Redis available")
            else:
                record_fail("Redis rate limiter", "Pipeline was not invoked")

        with patch("app.core.rate_limit.settings.ENVIRONMENT", "production"), \
             patch("app.core.rate_limit.settings.ALLOW_INMEMORY_RATE_LIMIT_SINGLE_WORKER", False), \
             patch("app.core.rate_limit.settings.REDIS_URL", "redis://127.0.0.1:6399/0"):
            search_limiter._redis_client = None
            try:
                search_limiter.check("10.0.0.9")
                record_fail("Production Redis outage handling", "Silently fell back to in-memory limiter in prod")
            except Exception as exc:
                if getattr(exc, "status_code", None) == 503:
                    record_pass("Production rate limiter fails closed (HTTP 503) instead of silent in-memory fallback")
                else:
                    record_fail("Production Redis outage status", f"unexpected error: {exc}")
        search_limiter._redis_client = None

        # Redis distributed lock path & conflict check
        fake_lock_redis = MagicMock()
        fake_lock_redis.set.side_effect = [True, False]
        fake_lock_redis.get.return_value = "worker-a"
        with patch("app.services.sync_lock._get_redis_client", return_value=fake_lock_redis):
            lk1 = acquire_distributed_lock("redis_test_lock", ttl_seconds=60, owner_id="worker-a")
            lk2 = acquire_distributed_lock("redis_test_lock", ttl_seconds=60, owner_id="worker-b")
            release_distributed_lock("redis_test_lock", owner_id="worker-a")
            if lk1 is True and lk2 is False and fake_lock_redis.delete.called:
                record_pass("Redis distributed lock enforces SET NX EX mutual exclusion & owner release")
            else:
                record_fail("Redis distributed lock", f"lk1={lk1}, lk2={lk2}, del={fake_lock_redis.delete.called}")

        # Valid token includes jti, expired/tampered fail, logout revokes jti
        payload = decode_access_token(analyst_token)
        expired_tok = create_access_token(analyst_id, expires_delta=timedelta(minutes=-5))
        tampered_tok = analyst_token[:-4] + "XXXX"
        r_exp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_tok}"})
        r_tamp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {tampered_tok}"})
        if payload and payload.get("jti") and r_exp.status_code == 401 and r_tamp.status_code == 401:
            record_pass("JWT issues unique jti and rejects expired/tampered tokens (401)")
        else:
            record_fail("JWT validation", f"payload={payload}, exp={r_exp.status_code}, tamp={r_tamp.status_code}")

        r_logout = client.post("/api/auth/logout", headers=analyst_headers)
        r_after_logout = client.get("/api/auth/me", headers=analyst_headers)
        with IsoSession() as db:
            rev_row = db.query(RevokedToken).filter(RevokedToken.jti == payload["jti"]).first()
        if r_logout.status_code == 200 and r_after_logout.status_code == 401 and rev_row is not None:
            record_pass("Logout persists jti revocation and blocks subsequent API use (HTTP 401)")
        else:
            record_fail("Token revocation", f"logout={r_logout.status_code}, reuse={r_after_logout.status_code}")

        # Re-issue fresh token for analyst for isolation tests
        fresh_analyst_token = create_access_token(analyst_id)
        analyst_headers = {"Authorization": f"Bearer {fresh_analyst_token}"}

        # ------------------------------------------------------------------
        # PHASE 3: Rate Limiting & Untrusted Proxy Header Protection
        # ------------------------------------------------------------------
        reset_rate_limiters()
        spoofed_429 = False
        for i in range(12):
            # Spoofing a different X-Forwarded-For IP every request MUST NOT bypass rate limit
            res_rl = client.post(
                "/api/auth/register",
                json={"name": "Bad", "email": "not-an-email", "password": "123"},
                headers={"X-Forwarded-For": f"198.51.100.{i + 10}"},
            )
            if res_rl.status_code == 429:
                spoofed_429 = True
                break
        if spoofed_429:
            record_pass("Rate limiter enforces HTTP 429 on /auth/register despite spoofed X-Forwarded-For")
        else:
            record_fail("Register rate limit / proxy spoof defense", "Did not trigger HTTP 429")

        reset_rate_limiters()
        search_429 = False
        for _ in range(65):
            rs = client.get("/api/threats/search?indicator=1.2.3.4")
            if rs.status_code == 429:
                search_429 = True
                break
        if search_429:
            record_pass("GET /api/threats/search triggers HTTP 429 under burst traffic")
        else:
            record_fail("Search rate limiting", "Did not trigger HTTP 429")
        reset_rate_limiters()

        # ------------------------------------------------------------------
        # PHASE 4: Scheduler Singleton & Distributed Lock Safety
        # ------------------------------------------------------------------
        from app.main import settings as live_settings

        api_embedded = live_settings.ENABLE_EMBEDDED_SCHEDULER
        # Simulate two competing scheduler workers acquiring the leader lock against IsoSession
        with patch("app.services.sync_lock.SessionLocal", IsoSession), \
             patch("app.services.scheduler.SessionLocal", IsoSession), \
             patch("app.services.sync_lock._get_redis_client", return_value=None):
            w1 = acquire_distributed_lock("threatview_scheduler_leader", ttl_seconds=120, owner_id="worker-1")
            w2 = acquire_distributed_lock("threatview_scheduler_leader", ttl_seconds=120, owner_id="worker-2")
            release_distributed_lock("threatview_scheduler_leader", owner_id="worker-1")
            w2_after = acquire_distributed_lock("threatview_scheduler_leader", ttl_seconds=120, owner_id="worker-2")
            release_distributed_lock("threatview_scheduler_leader", owner_id="worker-2")

        if api_embedded is False and w1 is True and w2 is False and w2_after is True:
            record_pass("Scheduler decoupled from API servers & singleton leader lock blocks competing workers")
        else:
            record_fail("Scheduler isolation", f"embedded={api_embedded}, w1={w1}, w2={w2}, w2_after={w2_after}")

        # Real multi-process OS verification: launch two `python -m app.scheduler_worker` processes
        import tempfile, time as _time
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            mp_db_path = tf.name
        mp_env = os.environ.copy()
        mp_env["DISABLE_SQLALCHEMY_CEXT"] = "1"
        mp_env["DATABASE_URL"] = "sqlite:///" + mp_db_path.replace("\\", "/")
        p1 = subprocess.Popen(
            [sys.executable, "-m", "app.scheduler_worker"],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env=mp_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        p2 = None
        try:
            # Wait up to 8s for p1 to acquire leader lock and write heartbeat
            deadline = _time.time() + 8.0
            while _time.time() < deadline:
                if p1.poll() is not None:
                    break
                try:
                    import sqlite3 as _sq
                    with _sq.connect(mp_db_path) as _c:
                        row = _c.execute(
                            "SELECT COUNT(*) FROM distributed_sync_locks WHERE lock_key='threatview_scheduler_leader'"
                        ).fetchone()
                        if row and row[0] == 1:
                            break
                except Exception:
                    pass
                _time.sleep(0.3)

            p2 = subprocess.Popen(
                [sys.executable, "-m", "app.scheduler_worker"],
                cwd=os.path.dirname(os.path.abspath(__file__)),
                env=mp_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            p2_rc = p2.wait(timeout=15)
            p1_alive = p1.poll() is None
            if p1_alive and p2_rc == 1:
                record_pass("Multi-process test: second OS scheduler worker exits cleanly while singleton leads")
            else:
                record_fail("Multi-process scheduler test", f"p1_alive={p1_alive}, p2_rc={p2_rc}")
        finally:
            if p2 is not None and p2.poll() is None:
                p2.kill()
            if p1.poll() is None:
                p1.terminate()
                try:
                    p1.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p1.kill()
            try:
                os.remove(mp_db_path)
            except OSError:
                pass

        # ------------------------------------------------------------------
        # PHASE 5: User Data Isolation & Dashboard Privacy Scoping
        # ------------------------------------------------------------------
        with IsoSession() as db:
            other_user = User(
                name="Other Analyst",
                email="other_analyst@example.com",
                password_hash=hash_password("OtherPass123!"),
                role=UserRole.USER.value,
                plan=UserPlan.PRO.value,
                is_active=True,
            )
            db.add(other_user)
            db.commit()
            db.refresh(other_user)

            other_inv = Investigation(
                case_number="INV-SEC-9999",
                title="Confidential Other Case",
                status="Open",
                created_by_id=other_user.id,
            )
            other_wl = WatchlistItem(
                user_id=other_user.id,
                indicator="45.33.32.156",
                indicator_type="IP",
            )
            other_alert = Alert(
                user_id=other_user.id,
                title="Private Alert",
                message="Private alert body",
                severity="HIGH",
                is_read=False,
            )
            other_rule = AlertRule(
                user_id=other_user.id,
                name="Private Rule",
                condition_type="SEVERITY",
                severity="CRITICAL",
            )
            other_audit = AuditLog(
                user_id=other_user.id,
                action="EXPORT_THREATS_CSV",
                details="Confidential other user export",
                status="SUCCESS",
            )
            db.add_all([other_inv, other_wl, other_alert, other_rule, other_audit])
            db.commit()
            db.refresh(other_inv)
            db.refresh(other_wl)
            db.refresh(other_alert)
            db.refresh(other_rule)

        # Unauthenticated dashboard summary must NOT expose private counts or audit logs
        r_unauth_dash = client.get("/api/dashboard/summary").json()
        r_user_dash = client.get("/api/dashboard/summary", headers=analyst_headers).json()
        if (
            r_unauth_dash["active_watchlist_count"] == 0
            and r_unauth_dash["open_investigations_count"] == 0
            and r_unauth_dash["unread_alerts_count"] == 0
            and r_unauth_dash["recent_security_activities"] == []
            and r_user_dash["open_investigations_count"] == 0
            and all(a["action"] != "EXPORT_THREATS_CSV" for a in r_user_dash["recent_security_activities"])
        ):
            record_pass("Dashboard summary prevents unauthenticated & cross-user leakage of alerts/cases/audits")
        else:
            record_fail("Dashboard privacy scoping", f"unauth={r_unauth_dash} user={r_user_dash}")

        # Cross-user access blocked
        r_x_inv = client.get(f"/api/investigations/{other_inv.id}", headers=analyst_headers)
        r_x_wl = client.delete(f"/api/watchlist/{other_wl.id}", headers=analyst_headers)
        r_x_al = client.put(f"/api/alerts/{other_alert.id}/read", headers=analyst_headers)
        r_x_rule = client.delete(f"/api/alert-rules/{other_rule.id}", headers=analyst_headers)
        r_audit_nonadm = client.get("/api/audit", headers=analyst_headers)
        if (
            r_x_inv.status_code == 403
            and r_x_wl.status_code == 404
            and r_x_al.status_code == 404
            and r_x_rule.status_code == 404
            and r_audit_nonadm.status_code == 403
        ):
            record_pass("Cross-user investigations/watchlist/alerts/rules and non-admin audit blocked (403/404)")
        else:
            record_fail(
                "Cross-user isolation",
                f"inv={r_x_inv.status_code} wl={r_x_wl.status_code} al={r_x_al.status_code} rule={r_x_rule.status_code} audit={r_audit_nonadm.status_code}",
            )

        # One-shot GitHub Actions runner (--once): exit codes, cooldown handling, lock skip, and URI redaction
        from app.scheduler_worker import _summarize_one_shot, run_once as worker_run_once
        from app.ingestors.base import redact_secrets

        with patch("app.core.config.settings.DATABASE_URL", "postgresql+psycopg2://prod_user:TopSecretDBPass@db.example.com:5432/threatview"), \
             patch("app.core.config.settings.REDIS_URL", "redis://:RedisPass99@cache.example.com:6379/0"), \
             patch("app.core.config.settings.SECRET_KEY", "JwtSuperSecretKeyForTestRedaction1234567890"):
            redacted = redact_secrets(
                "Error connecting postgresql+psycopg2://prod_user:TopSecretDBPass@db.example.com:5432/threatview "
                "and redis://:RedisPass99@cache.example.com:6379/0 with JwtSuperSecretKeyForTestRedaction1234567890"
            )
            if (
                "TopSecretDBPass" not in redacted
                and "db.example.com" not in redacted
                and "RedisPass99" not in redacted
                and "JwtSuperSecretKey" not in redacted
            ):
                record_pass("redact_secrets masks JWT secrets, Redis/DB credentials, and connection hosts")
            else:
                record_fail("URI/secret redaction", f"leaked in: {redacted}")

        rc_ok_cooldown = _summarize_one_shot([
            {"source": "AlienVault OTX", "status": "success", "health_status": "Connected", "fetched": 10, "inserted": 1, "updated": 9, "duplicate": 9, "rejected": 0, "unsupported": 0, "api_status": 200},
            {"source": "PhishTank", "status": "rate_limited", "health_status": "Rate Limited", "error": "Rate limit cooldown active after HTTP 429", "api_status": 429},
        ])
        rc_fail_err = _summarize_one_shot([
            {"source": "AlienVault OTX", "status": "error", "health_status": "Failed", "error": "HTTP 401 Unauthorized", "api_status": 401},
            {"source": "PhishTank", "status": "rate_limited", "health_status": "Rate Limited", "api_status": 429},
        ])
        rc_fail_unconf = _summarize_one_shot([
            {"source": "AlienVault OTX", "status": "not_configured", "health_status": "Not Configured"},
        ])
        if rc_ok_cooldown == 0 and rc_fail_err == 1 and rc_fail_unconf == 1:
            record_pass("One-shot runner preserves cooldown as exit 0 and fails (exit 1) on feed error/unconfigured")
        else:
            record_fail("One-shot exit code matrix", f"ok_cd={rc_ok_cooldown}, err={rc_fail_err}, unconf={rc_fail_unconf}")

        with patch("app.scheduler_worker.Base.metadata.create_all"), \
             patch("app.scheduler_worker.acquire_distributed_lock", return_value=False):
            rc_locked = worker_run_once(triggered_by="github-actions")
            if rc_locked == 0:
                record_pass("One-shot runner skips cleanly when distributed scheduler leader lock is held")
            else:
                record_fail("One-shot lock skip", f"expected 0, got {rc_locked}")

        # 7. Deployment/config hardening: OTX_API_KEY alias, fail-fast production DB, SQLite->Target migration
        alias_cfg = Settings(OTX_API_KEY="alias-otx-key-only", _env_file=None)
        if alias_cfg.ALIENVAULT_OTX_API_KEY == "alias-otx-key-only":
            record_pass("Settings accepts OTX_API_KEY alias for ALIENVAULT_OTX_API_KEY")
        else:
            record_fail("OTX_API_KEY alias", f"got {alias_cfg.ALIENVAULT_OTX_API_KEY}")

        # Production database session MUST raise RuntimeError rather than falling back to SQLite
        prod_db_env = os.environ.copy()
        prod_db_env.update({
            "DISABLE_SQLALCHEMY_CEXT": "1",
            "ENVIRONMENT": "production",
            "SECRET_KEY": "ProdSessionTestSecretKeyAtLeast32CharsLong!",
            "REDIS_URL": "redis://localhost:6379/0",
            "DATABASE_URL": "postgresql+psycopg2://pguser:SuperSecretPgPass@db.internal:5432/threatview",
        })
        prod_probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sqlalchemy; sqlalchemy.create_engine = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError('pg down')); import app.database.session",
            ],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env=prod_db_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        combined_probe = (prod_probe.stdout or "") + (prod_probe.stderr or "")
        if (
            prod_probe.returncode != 0
            and "RuntimeError" in combined_probe
            and "SQLite fallback is disabled" in combined_probe
            and "SuperSecretPgPass" not in combined_probe
        ):
            record_pass("Production database session fails fast (RuntimeError, redacted URI) with no SQLite fallback")
        else:
            record_fail("Production DB fail-fast", f"rc={prod_probe.returncode}, out={combined_probe[:240]}")

        # Development fallback is explicit (IS_SQLITE_FALLBACK=True + redacted PG_CONNECTION_ERROR),
        # and DISABLE_PG_SQLITE_FALLBACK=true refuses silent fallback in dev as well.
        dev_fb_env = os.environ.copy()
        dev_fb_env.update({
            "DISABLE_SQLALCHEMY_CEXT": "1",
            "ENVIRONMENT": "development",
            "DATABASE_URL": "postgresql+psycopg2://pguser:SuperSecretPgPass@db.internal:5432/threatview",
        })
        dev_fb_probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sqlalchemy; orig=sqlalchemy.create_engine; sqlalchemy.create_engine=lambda *a,**kw: (_ for _ in ()).throw(RuntimeError('pg timeout SuperSecretPgPass')) if a and 'postgresql' in a[0] else orig(*a,**kw); import app.database.session as s; print('FB:', s.IS_SQLITE_FALLBACK, 'ERR:', s.PG_CONNECTION_ERROR)",
            ],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env=dev_fb_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        fb_out = (dev_fb_probe.stdout or "") + (dev_fb_probe.stderr or "")
        if (
            dev_fb_probe.returncode == 0
            and "FB: True" in fb_out
            and "RuntimeError: pg timeout" in fb_out
            and "SuperSecretPgPass" not in fb_out
        ):
            record_pass("Development SQLite fallback exposes explicit redacted PG_CONNECTION_ERROR & IS_SQLITE_FALLBACK=True")
        else:
            record_fail("Development explicit fallback", f"rc={dev_fb_probe.returncode}, out={fb_out[:240]}")

        strict_dev_env = {**dev_fb_env, "DISABLE_PG_SQLITE_FALLBACK": "true"}
        strict_probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sqlalchemy; sqlalchemy.create_engine = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError('pg refused')); import app.database.session",
            ],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env=strict_dev_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if strict_probe.returncode != 0 and "RuntimeError" in (strict_probe.stdout + strict_probe.stderr):
            record_pass("DISABLE_PG_SQLITE_FALLBACK=true blocks SQLite fallback even in development mode")
        else:
            record_fail("Strict PostgreSQL flag", f"rc={strict_probe.returncode}")

        # Non-destructive genuine threat migration transfers 671 genuine IoCs and omits historical QA users/alerts
        import tempfile
        from pathlib import Path
        from app.cli.migrate_sqlite_to_postgres import migrate_genuine_threats

        source_sqlite = Path(os.path.dirname(os.path.abspath(__file__))) / "threatview.db"
        fd_mig, mig_path = tempfile.mkstemp(prefix="tv_mig_target_", suffix=".db")
        os.close(fd_mig)
        try:
            mig_engine = None
            mig_stats = migrate_genuine_threats(source_sqlite, f"sqlite:///{Path(mig_path).as_posix()}")
            by_type = {
                (k.value if hasattr(k, "value") else str(k)): v
                for k, v in (mig_stats.get("target_by_type") or {}).items()
            }
            by_source = mig_stats.get("target_by_source") or {}

            mig_engine = create_engine(f"sqlite:///{Path(mig_path).as_posix()}")
            MigSession = sessionmaker(bind=mig_engine)
            with MigSession() as mdb:
                mig_users = mdb.query(func.count(User.id)).scalar()
                mig_alerts = mdb.query(func.count(Alert.id)).scalar()

            if (
                mig_stats.get("target_total_threats") == 671
                and by_source.get("AlienVault OTX") == 471
                and by_source.get("PhishTank") == 200
                and by_type.get("CVE") == 15
                and mig_stats.get("target_duplicates") == 0
                and mig_users == 0
                and mig_alerts == 0
            ):
                record_pass("migrate_genuine_threats cleanly migrates 671 genuine IoCs (471 OTX, 200 PhishTank, 15 CVE) with 0 QA users/alerts")
            else:
                record_fail("migrate_genuine_threats", f"stats={mig_stats}, by_type={by_type}, users={mig_users}, alerts={mig_alerts}")
        finally:
            if mig_engine is not None:
                mig_engine.dispose()
            if os.path.exists(mig_path):
                os.remove(mig_path)

        # Real PostgreSQL/SQLite production DB still holds 671 genuine threats intact
        with SessionLocal() as real_db:
            real_cnt = real_db.query(func.count(Threat.id)).scalar()
            if real_cnt == 671:
                record_pass("Production SQLite database preserves all 671 genuine threat indicators intact")
            else:
                record_fail("Production indicator preservation", f"Expected 671, found {real_cnt}")

    finally:
        if prev_override is not None:
            app.dependency_overrides[get_db] = prev_override
        else:
            app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=ISO_ENGINE)
        reset_rate_limiters()

    print("=================================================================")
    print(f"SECURITY HARDENING TEST RESULTS: {passed} PASSED, {failed} FAILED")
    print("=================================================================")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()

