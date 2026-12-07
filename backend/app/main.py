from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.api import api_router
from app.database.session import engine, SessionLocal, Base
import app.models  # Load domain models
from app.services.scheduler import start_scheduler, shutdown_scheduler

# Create database tables automatically if they do not exist
Base.metadata.create_all(bind=engine)

# Auto-migration helper for SQLite / Postgres if existing tables are missing new columns
try:
    from sqlalchemy import inspect, text
    inspector = inspect(engine)
    table_names = inspector.get_table_names()
    if "alerts" in table_names:
        columns = [c["name"] for c in inspector.get_columns("alerts")]
        if "alert_type" not in columns:
            with engine.connect() as conn:
                conn.execute(text("ALTER TABLE alerts ADD COLUMN alert_type VARCHAR(50)"))
                conn.commit()
        if "rule_id" not in columns:
            with engine.connect() as conn:
                conn.execute(text("ALTER TABLE alerts ADD COLUMN rule_id INTEGER"))
                conn.commit()
    if "audit_logs" in table_names:
        audit_cols = {c["name"] for c in inspector.get_columns("audit_logs")}
        if "status" not in audit_cols:
            with engine.connect() as conn:
                conn.execute(text("ALTER TABLE audit_logs ADD COLUMN status VARCHAR(50) DEFAULT 'SUCCESS'"))
                conn.commit()
    if "threat_sources" in table_names:
        ts_columns = {c["name"] for c in inspector.get_columns("threat_sources")}
        alter_stmts = []
        if "last_api_status" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_api_status INTEGER")
        if "last_duration_ms" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_duration_ms INTEGER")
        if "failed_requests_count" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN failed_requests_count INTEGER NOT NULL DEFAULT 0")
        if "last_indicators_collected" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_indicators_collected INTEGER NOT NULL DEFAULT 0")
        if "last_quality_status" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_quality_status VARCHAR(64)")
        if "last_fetched_count" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_fetched_count INTEGER NOT NULL DEFAULT 0")
        if "last_inserted_count" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_inserted_count INTEGER NOT NULL DEFAULT 0")
        if "last_updated_count" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_updated_count INTEGER NOT NULL DEFAULT 0")
        if "last_duplicate_count" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_duplicate_count INTEGER NOT NULL DEFAULT 0")
        if "last_rejected_count" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_rejected_count INTEGER NOT NULL DEFAULT 0")
        if "last_unsupported_count" not in ts_columns:
            alter_stmts.append("ALTER TABLE threat_sources ADD COLUMN last_unsupported_count INTEGER NOT NULL DEFAULT 0")
        if alter_stmts:
            with engine.connect() as conn:
                for stmt in alter_stmts:
                    conn.execute(text(stmt))
                conn.commit()

    if "feed_sync_logs" in table_names:
        fsl_columns = {c["name"] for c in inspector.get_columns("feed_sync_logs")}
        fsl_alter_stmts = []
        if "fetched_count" not in fsl_columns:
            fsl_alter_stmts.append("ALTER TABLE feed_sync_logs ADD COLUMN fetched_count INTEGER NOT NULL DEFAULT 0")
        if "duplicate_count" not in fsl_columns:
            fsl_alter_stmts.append("ALTER TABLE feed_sync_logs ADD COLUMN duplicate_count INTEGER NOT NULL DEFAULT 0")
        if "unsupported_count" not in fsl_columns:
            fsl_alter_stmts.append("ALTER TABLE feed_sync_logs ADD COLUMN unsupported_count INTEGER NOT NULL DEFAULT 0")
        if "quality_status" not in fsl_columns:
            fsl_alter_stmts.append("ALTER TABLE feed_sync_logs ADD COLUMN quality_status VARCHAR(64)")
        if fsl_alter_stmts:
            with engine.connect() as conn:
                for stmt in fsl_alter_stmts:
                    conn.execute(text(stmt))
                conn.commit()
except Exception:
    pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    # API processes stay independent from background scheduler by default
    # (production runs dedicated singleton `python -m app.scheduler_worker`).
    if settings.ENABLE_EMBEDDED_SCHEDULER:
        start_scheduler(require_leader_lock=True)
    yield
    if settings.ENABLE_EMBEDDED_SCHEDULER:
        shutdown_scheduler()


app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url=f"{settings.API_V1_STR}/docs",
    redoc_url=f"{settings.API_V1_STR}/redoc",
    lifespan=lifespan
)

# CORS Configuration
if settings.CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# Include API Router under /api
app.include_router(api_router, prefix=settings.API_V1_STR)

# Direct root health endpoint for convenience
from app.api.health import get_health as get_system_health
from fastapi import Depends
from sqlalchemy.orm import Session
from app.database.session import get_db

@app.get("/health", tags=["health"])
def root_health(db: Session = Depends(get_db)):
    return get_system_health(db)

@app.get("/", tags=["root"])
def root():
    return {
        "name": settings.PROJECT_NAME,
        "version": "1.0.0",
        "mode": "real_data_only",
        "description": "ThreatView - Real-Time Threat Intelligence Platform",
        "status": "online"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
