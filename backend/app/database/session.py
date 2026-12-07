import logging
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
from app.core.config import settings

logger = logging.getLogger("threatview.database")
BACKEND_DIR = Path(__file__).resolve().parents[2]

db_url = settings.DATABASE_URL

# Normalize postgresql:// or postgres:// to postgresql+psycopg2:// for SQLAlchemy compatibility
if db_url.startswith("postgresql://"):
    db_url = db_url.replace("postgresql://", "postgresql+psycopg2://", 1)
elif db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql+psycopg2://", 1)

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

try:
    engine = create_engine(db_url, **engine_kwargs)
    # Test connection attempt
    with engine.connect() as conn:
        pass
except Exception as e:
    import re
    safe_db_url = re.sub(r"://[^\s/]+", "://***REDACTED***", db_url)
    if (settings.ENVIRONMENT or "").strip().lower() == "production":
        logger.critical(
            f"PostgreSQL connection to {safe_db_url} failed in production; "
            "refusing SQLite fallback."
        )
        raise RuntimeError(
            f"Production PostgreSQL connection failed ({safe_db_url}). "
            "SQLite fallback is disabled when ENVIRONMENT=production."
        ) from e
    sqlite_path = (BACKEND_DIR / "threatview.db").as_posix()
    logger.warning(f"PostgreSQL connection to {safe_db_url} failed. Falling back to local SQLite storage.")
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
