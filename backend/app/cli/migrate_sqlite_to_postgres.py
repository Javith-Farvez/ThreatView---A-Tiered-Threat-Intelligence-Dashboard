"""
Migrates genuine ThreatView threat intelligence data from local SQLite (`threatview.db`)
into a migrated PostgreSQL (e.g. Supabase) database without deleting SQLite and without
migrating historical QA users, test alerts, investigations, or audit logs.

Usage:
  cd backend
  python -m app.cli.migrate_sqlite_to_postgres --target-url "$DATABASE_URL"
"""
import argparse
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from sqlalchemy import create_engine, func
from sqlalchemy.orm import sessionmaker

from app.models.domain import (
    Base,
    Threat,
    ThreatEvent,
    ThreatSource,
    ThreatSourceMapping,
)

BACKEND_DIR = Path(__file__).resolve().parents[2]
DEFAULT_SQLITE_PATH = BACKEND_DIR / "threatview.db"


def _parse_sqlite_dt(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    raw = str(value).strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _normalize_pg_url(url: str) -> str:
    cleaned = url.strip()
    if cleaned.startswith("postgresql://"):
        cleaned = cleaned.replace("postgresql://", "postgresql+psycopg2://", 1)
    elif cleaned.startswith("postgres://"):
        cleaned = cleaned.replace("postgres://", "postgresql+psycopg2://", 1)
    return cleaned


def migrate_genuine_threats(
    sqlite_path: Path,
    target_database_url: str,
) -> Dict[str, Any]:
    if not sqlite_path.exists():
        raise FileNotFoundError(f"Source SQLite database not found: {sqlite_path}")

    target_url = _normalize_pg_url(target_database_url)
    target_engine = create_engine(target_url, pool_pre_ping=True)
    Base.metadata.create_all(bind=target_engine)
    TargetSession = sessionmaker(autocommit=False, autoflush=False, bind=target_engine)

    src_uri = f"file:{sqlite_path.as_posix()}?mode=ro"
    sconn = sqlite3.connect(src_uri, uri=True)
    sconn.row_factory = sqlite3.Row

    stats: Dict[str, Any] = {
        "sources_inserted": 0,
        "threats_inserted": 0,
        "mappings_inserted": 0,
        "events_inserted": 0,
        "skipped_synthetic": 0,
    }

    try:
        src_rows = sconn.execute("SELECT * FROM threat_sources ORDER BY id ASC").fetchall()
        threat_rows = sconn.execute("SELECT * FROM threats ORDER BY id ASC").fetchall()
        map_rows = sconn.execute("SELECT * FROM threat_source_mappings ORDER BY id ASC").fetchall()
        try:
            event_rows = sconn.execute(
                "SELECT * FROM threat_events WHERE event_type != 'INVESTIGATION_EVENT' ORDER BY id ASC"
            ).fetchall()
        except sqlite3.OperationalError:
            event_rows = []

        with TargetSession() as tdb:
            source_id_map: Dict[int, int] = {}
            for row in src_rows:
                name = row["name"]
                if "demo" in name.lower():
                    continue
                existing = tdb.query(ThreatSource).filter(ThreatSource.name == name).first()
                if not existing:
                    existing = ThreatSource(
                        name=name,
                        source_type=row["source_type"],
                        api_url=row["api_url"],
                        enabled=bool(row["enabled"]),
                        last_sync_at=_parse_sqlite_dt(row["last_sync_at"]),
                        last_success_at=_parse_sqlite_dt(row["last_success_at"]),
                        last_error=row["last_error"],
                        last_api_status=row["last_api_status"] if "last_api_status" in row.keys() else None,
                        last_duration_ms=row["last_duration_ms"] if "last_duration_ms" in row.keys() else None,
                        failed_requests_count=row["failed_requests_count"] if "failed_requests_count" in row.keys() else 0,
                        last_indicators_collected=row["last_indicators_collected"] if "last_indicators_collected" in row.keys() else 0,
                        last_quality_status=row["last_quality_status"] if "last_quality_status" in row.keys() else None,
                        last_fetched_count=row["last_fetched_count"] if "last_fetched_count" in row.keys() else 0,
                        last_inserted_count=row["last_inserted_count"] if "last_inserted_count" in row.keys() else 0,
                        last_updated_count=row["last_updated_count"] if "last_updated_count" in row.keys() else 0,
                        last_duplicate_count=row["last_duplicate_count"] if "last_duplicate_count" in row.keys() else 0,
                        last_rejected_count=row["last_rejected_count"] if "last_rejected_count" in row.keys() else 0,
                        last_unsupported_count=row["last_unsupported_count"] if "last_unsupported_count" in row.keys() else 0,
                        created_at=_parse_sqlite_dt(row["created_at"]) or datetime.now(timezone.utc),
                    )
                    tdb.add(existing)
                    tdb.flush()
                    stats["sources_inserted"] += 1
                source_id_map[int(row["id"])] = existing.id

            threat_id_map: Dict[int, int] = {}
            for row in threat_rows:
                ind = str(row["indicator"] or "").strip()
                desc = str(row["description"] or "")
                if (
                    not ind
                    or "demo data" in desc.lower()
                    or "synthetic threat indicator" in desc.lower()
                    or ind.endswith(".fake")
                    or ind.endswith(".example")
                ):
                    stats["skipped_synthetic"] += 1
                    continue

                existing_t = tdb.query(Threat).filter(Threat.indicator == ind).first()
                if not existing_t:
                    existing_t = Threat(
                        indicator=ind,
                        indicator_type=row["indicator_type"],
                        threat_type=row["threat_type"],
                        severity=row["severity"],
                        risk_score=int(row["risk_score"]),
                        confidence_score=int(row["confidence_score"]),
                        country=row["country"],
                        country_code=row["country_code"],
                        industry=row["industry"],
                        description=row["description"],
                        first_seen=_parse_sqlite_dt(row["first_seen"]),
                        last_seen=_parse_sqlite_dt(row["last_seen"]),
                        is_active=bool(row["is_active"]),
                        created_at=_parse_sqlite_dt(row["created_at"]) or datetime.now(timezone.utc),
                        updated_at=_parse_sqlite_dt(row["updated_at"]) or datetime.now(timezone.utc),
                    )
                    tdb.add(existing_t)
                    tdb.flush()
                    stats["threats_inserted"] += 1
                threat_id_map[int(row["id"])] = existing_t.id

            for row in map_rows:
                old_tid = int(row["threat_id"])
                old_sid = int(row["source_id"])
                if old_tid not in threat_id_map or old_sid not in source_id_map:
                    continue
                new_tid = threat_id_map[old_tid]
                new_sid = source_id_map[old_sid]
                exists_m = (
                    tdb.query(ThreatSourceMapping)
                    .filter(
                        ThreatSourceMapping.threat_id == new_tid,
                        ThreatSourceMapping.source_id == new_sid,
                    )
                    .first()
                )
                if not exists_m:
                    tdb.add(
                        ThreatSourceMapping(
                            threat_id=new_tid,
                            source_id=new_sid,
                            external_id=row["external_id"],
                            raw_reference=row["raw_reference"],
                            created_at=_parse_sqlite_dt(row["created_at"]) or datetime.now(timezone.utc),
                        )
                    )
                    stats["mappings_inserted"] += 1

            for row in event_rows:
                old_tid = int(row["threat_id"])
                if old_tid not in threat_id_map:
                    continue
                new_tid = threat_id_map[old_tid]
                exists_ev = (
                    tdb.query(ThreatEvent)
                    .filter(
                        ThreatEvent.threat_id == new_tid,
                        ThreatEvent.event_type == row["event_type"],
                        ThreatEvent.title == row["title"],
                    )
                    .first()
                )
                if exists_ev:
                    continue
                tdb.add(
                    ThreatEvent(
                        threat_id=new_tid,
                        event_type=row["event_type"],
                        title=row["title"],
                        description=row["description"],
                        source_name=row["source_name"],
                        old_severity=row["old_severity"],
                        new_severity=row["new_severity"],
                        occurred_at=_parse_sqlite_dt(row["occurred_at"]) or datetime.now(timezone.utc),
                        created_at=_parse_sqlite_dt(row["created_at"]) or datetime.now(timezone.utc),
                    )
                )
                stats["events_inserted"] += 1

            tdb.commit()

            stats["target_total_threats"] = tdb.query(func.count(Threat.id)).scalar() or 0
            stats["target_by_type"] = dict(
                tdb.query(Threat.indicator_type, func.count(Threat.id))
                .group_by(Threat.indicator_type)
                .all()
            )
            stats["target_by_source"] = dict(
                tdb.query(ThreatSource.name, func.count(ThreatSourceMapping.id))
                .join(ThreatSourceMapping, ThreatSource.id == ThreatSourceMapping.source_id)
                .group_by(ThreatSource.name)
                .all()
            )
            stats["target_duplicates"] = (
                tdb.query(Threat.indicator, func.count(Threat.id))
                .group_by(Threat.indicator)
                .having(func.count(Threat.id) > 1)
                .count()
            )

        return stats
    finally:
        sconn.close()
        target_engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Migrate genuine ThreatView IoCs & sources from SQLite to PostgreSQL safely."
    )
    parser.add_argument(
        "--sqlite-path",
        default=str(DEFAULT_SQLITE_PATH),
        help="Path to source SQLite database (opened read-only)",
    )
    parser.add_argument(
        "--target-url",
        default=os.getenv("TARGET_DATABASE_URL") or os.getenv("DATABASE_URL") or "",
        help="Target PostgreSQL SQLAlchemy URL (defaults to DATABASE_URL env var)",
    )
    args = parser.parse_args()

    if not args.target_url or args.target_url.startswith("sqlite"):
        print(
            "ERROR: Provide a PostgreSQL target URL via --target-url or DATABASE_URL.",
            file=sys.stderr,
        )
        return 2

    safe_url = re.sub(r"://[^\s/]+", "://***REDACTED***", args.target_url)
    print(f"Migrating genuine indicators from read-only SQLite to {safe_url}...")
    res = migrate_genuine_threats(Path(args.sqlite_path), args.target_url)
    print("MIGRATION_SUMMARY:", res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

