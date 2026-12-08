"""
Independent PostgreSQL & SSL/TLS connection diagnostic tool for ThreatView.
Reads DATABASE_URL directly from local backend/.env without importing
app.database.session (so SQLite fallback never masks PostgreSQL failures)
and never prints passwords or complete connection strings.
"""
import re
import socket
import sys
from pathlib import Path
from typing import Tuple
from urllib.parse import parse_qs, unquote, urlparse

from dotenv import dotenv_values
from sqlalchemy import create_engine, text

BACKEND_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import ENV_FILE_PATH, normalize_database_url  # noqa: E402


def _redact(text_val: str, raw_pw: str = "") -> str:
    cleaned = text_val or ""
    if raw_pw:
        cleaned = cleaned.replace(raw_pw, "***REDACTED***")
        decoded = unquote(raw_pw)
        if decoded:
            cleaned = cleaned.replace(decoded, "***REDACTED***")
    return re.sub(r"://[^@\s]+@", "://***REDACTED***@", cleaned)


def _classify_pg_error(message: str) -> str:
    low = (message or "").lower()
    if "password authentication failed" in low:
        return "AUTHENTICATION_FAILED (password in backend/.env does not match Supabase user password)"
    if "tenant/user" in low or "enotfound" in low:
        return "POOLER_TENANT_NOT_FOUND (incorrect pooler region or tenant user)"
    if "timeout expired" in low or "timed out" in low or "network is unreachable" in low:
        return (
            "NETWORK_TIMEOUT_OR_FIREWALL_BLOCK "
            "(port 5432 unreachable/timed out; e.g. temporary Supabase IP ban after failed logins, "
            "IPv6 routing block, or need IPv4 Session Pooler URI)"
        )
    if "could not translate host name" in low or "name or service not known" in low or "getaddrinfo failed" in low:
        return "DNS_RESOLUTION_FAILED"
    if "ssl" in low or "certificate" in low or "tlsv" in low:
        return "SSL_TLS_ERROR"
    return "POSTGRESQL_OPERATIONAL_ERROR"


def verify_direct_postgres(timeout_seconds: int = 10) -> Tuple[int, str]:
    if not ENV_FILE_PATH.exists():
        print("RESULT: FAIL")
        print(f"ERROR_CATEGORY: MISSING_ENV_FILE ({ENV_FILE_PATH})")
        return 2, "MISSING_ENV_FILE"

    raw_values = dotenv_values(ENV_FILE_PATH)
    raw_db_url = (raw_values.get("DATABASE_URL") or "").strip()
    if not raw_db_url:
        print("RESULT: FAIL")
        print("ERROR_CATEGORY: MISSING_DATABASE_URL")
        return 2, "MISSING_DATABASE_URL"

    norm_url = normalize_database_url(raw_db_url)
    parsed = urlparse(norm_url)
    qs = parse_qs(parsed.query)
    raw_pw = parsed.password or ""

    if parsed.scheme != "postgresql+psycopg2":
        print("RESULT: FAIL")
        print(f"ERROR_CATEGORY: INVALID_SCHEME_OR_DRIVER (expected postgresql+psycopg2, got {parsed.scheme!r})")
        return 2, "INVALID_SCHEME_OR_DRIVER"

    ssl_modes = [v.lower() for v in qs.get("sslmode", [])]
    if "require" not in ssl_modes and "verify-full" not in ssl_modes and "verify-ca" not in ssl_modes:
        print("RESULT: FAIL")
        print(f"ERROR_CATEGORY: SSLMODE_NOT_REQUIRED (got sslmode={qs.get('sslmode')})")
        return 2, "SSLMODE_NOT_REQUIRED"

    host = parsed.hostname or ""
    port = parsed.port or 5432

    # Check DNS & socket reachability independently so IPv6/network issues are unmistakable
    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        families = sorted({info[0].name for info in addr_infos})
    except Exception as dns_exc:
        print("RESULT: FAIL")
        print("DRIVER: postgresql+psycopg2")
        print("ERROR_CATEGORY: DNS_RESOLUTION_FAILED")
        print("DETAIL:", _redact(str(dns_exc), raw_pw))
        return 1, "DNS_RESOLUTION_FAILED"

    engine = create_engine(
        norm_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": timeout_seconds},
    )
    try:
        with engine.connect() as conn:
            db_name, pg_version = conn.execute(text("SELECT current_database(), version()")).fetchone()

            # Inspect client-to-server (e.g., client-to-Supavisor-pooler) libpq TLS state
            driver_conn = conn.connection.driver_connection
            client_ssl_enabled = bool(getattr(driver_conn.info, "ssl_in_use", False))
            ssl_protocol = driver_conn.info.ssl_attribute("protocol") if client_ssl_enabled else None
            ssl_cipher = driver_conn.info.ssl_attribute("cipher") if client_ssl_enabled else None
            dsn_params = getattr(driver_conn.info, "dsn_parameters", {}) or {}
            actual_host = dsn_params.get("host", host)
            actual_port = dsn_params.get("port", str(port))
            actual_sslmode = dsn_params.get("sslmode", "")

            # Server-side pg_stat_ssl reflects backend pooler-to-DB hop when behind Supavisor
            try:
                backend_ssl_row = conn.execute(
                    text("SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
                ).fetchone()
                backend_ssl = tuple(backend_ssl_row) if backend_ssl_row else None
            except Exception:
                backend_ssl = None

            tls_ok = client_ssl_enabled and ssl_protocol in ("TLSv1.2", "TLSv1.3")
            expected_db = parsed.path.lstrip("/") or "postgres"
            passed = (
                tls_ok
                and db_name == expected_db
                and engine.dialect.name == "postgresql"
                and engine.dialect.driver == "psycopg2"
                and actual_host == host
            )

            print(f"DATABASE: {db_name}")
            print(f"DRIVER: {engine.dialect.name}+{engine.dialect.driver}")
            print(f"HOST: {actual_host}:{actual_port} (DNS families: {', '.join(families)}, sslmode={actual_sslmode})")
            print(f"CLIENT_SSL_ENABLED: {client_ssl_enabled}")
            print(f"SSL_PROTOCOL: {ssl_protocol}")
            print(f"SSL_CIPHER: {ssl_cipher}")
            if backend_ssl is not None:
                print(f"POOLER_BACKEND_PG_STAT_SSL: {backend_ssl}")
            print(f"VERSION: {pg_version}")
            print(f"RESULT: {'PASS' if passed else 'FAIL'}")
            return (0 if passed else 1), ("PASS" if passed else "CLIENT_SSL_OR_DB_MISMATCH")
    except Exception as exc:
        orig = getattr(exc, "orig", None)
        redacted_msg = _redact(str(orig or exc), raw_pw)
        category = _classify_pg_error(redacted_msg)
        print("DATABASE: N/A (not connected; no SQLite fallback used)")
        print(f"DRIVER: {engine.dialect.name}+{engine.dialect.driver}")
        print(f"HOST: {host}:{port} (DNS families: {', '.join(families)})")
        print("CLIENT_SSL_ENABLED: False")
        print("SSL_PROTOCOL: None")
        print(f"ERROR_CATEGORY: {category}")
        print(f"DETAIL: {type(orig or exc).__name__}: {redacted_msg}")
        print("RESULT: FAIL")
        return 1, category
    finally:
        engine.dispose()


if __name__ == "__main__":
    rc, _ = verify_direct_postgres()
    raise SystemExit(rc)

