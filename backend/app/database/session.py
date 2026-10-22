import logging
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
from app.core.config import settings

logger = logging.getLogger("threatview.database")

db_url = settings.DATABASE_URL

# Normalize postgresql:// to postgresql+psycopg2:// for SQLAlchemy compatibility
if db_url.startswith("postgresql://"):
    db_url = db_url.replace("postgresql://", "postgresql+psycopg2://", 1)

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
    logger.warning(f"PostgreSQL connection to {db_url} failed ({e}). Falling back to local SQLite threatview.db")
    db_url = "sqlite:///./threatview.db"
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
