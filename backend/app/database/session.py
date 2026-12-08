import logging
import os
import re
from pathlib import Path
from typing import Optional
from urllib.parse import unquote, urlparse
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
from app.core.config import settings, normalize_database_url

logger = logging.getLogger("threatview.database")
BACKEND_DIR = Path(__file__).resolve().parents[2]


def _redact_db_error(raw_url: str, exc: Exception) -> str:
    """Scrub passwords and authority credentials from connection URLs/messages."""
    msg = str(getattr(exc, "orig", None) or exc)
    parsed = urlparse(raw_url)
    if parsed.password:
        msg = msg.replace(parsed.password, "***REDACTED***")
        decoded = unquote(parsed.password)
        if decoded:
            msg = msg.replace(decoded, "***REDACTED***")
    return re.sub(r"://[^@\s]+@", "://***REDACTED***@", msg)


db_url = normalize_database_url(settings.DATABASE_URL)

connect_args = {}
if db_url.startswith("sqlite"):
    connect_args["check_same_thread"] = False

engine_kwargs = {
    "pool_pre_ping": True,
    "connect_args": connect_args
}
if not db_url.startswith("sqlite"):
    engine_kwargs.update({
        "pool_size": 10,
        "max_overflow": 20,
        "pool_recycle": 1800,
    })

IS_SQLITE_FALLBACK: bool = False
PG_CONNECTION_ERROR: Optional[str] = None

try:
    engine = create_engine(db_url, **engine_kwargs)
    # Test connection attempt
    with engine.connect() as conn:
        pass
except Exception as e:
    safe_db_url = re.sub(r"://[^\s/]+", "://***REDACTED***", db_url)
    safe_err = _redact_db_error(db_url, e)
    PG_CONNECTION_ERROR = f"{type(e).__name__}: {safe_err}"
    strict_pg = os.getenv("DISABLE_PG_SQLITE_FALLBACK", "").strip().lower() in ("1", "true", "yes")
    if (settings.ENVIRONMENT or "").strip().lower() == "production" or strict_pg:
        logger.critical(
            f"PostgreSQL connection to {safe_db_url} failed ({PG_CONNECTION_ERROR}); "
            "refusing SQLite fallback."
        )
        raise RuntimeError(
            f"Production PostgreSQL connection failed ({safe_db_url}). "
            f"Reason: {PG_CONNECTION_ERROR}. "
            "SQLite fallback is disabled when ENVIRONMENT=production."
        ) from e
    IS_SQLITE_FALLBACK = True
    sqlite_path = (BACKEND_DIR / "threatview.db").as_posix()
    logger.warning(
        f"PostgreSQL connection to {safe_db_url} failed ({PG_CONNECTION_ERROR}). "
        "Falling back to local SQLite storage."
    )
    db_url = f"sqlite:///{sqlite_path}"
    engine = create_engine(
        db_url,
        pool_pre_ping=True,
        connect_args={"check_same_thread": False}
    )

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
