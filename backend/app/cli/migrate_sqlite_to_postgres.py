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

from sqlalchemy import create_engine, func, text
from sqlalchemy.orm import sessionmaker

from app.core.config import normalize_database_url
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


def migrate_genuine_threats(
    sqlite_path: Path,
    target_database_url: str,
) -> Dict[str, Any]:
    if not sqlite_path.exists():
        raise FileNotFoundError(f"Source SQLite database not found: {sqlite_path}")

    target_url = normalize_database_url(target_database_url)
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
            try:
                existing_sources = {s.name: s for s in tdb.query(ThreatSource).all()}
                existing_source_ids = {s.id for s in existing_sources.values()}
                source_id_map: Dict[int, int] = {}

                for row in src_rows:
                    name = row["name"]
                    if "demo" in name.lower():
                        continue
                    src_id = int(row["id"])
                    existing = existing_sources.get(name)
                    if not existing:
                        kwargs = {}
                        if src_id not in existing_source_ids:
                            kwargs["id"] = src_id
                        existing = ThreatSource(
                            **kwargs,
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
                        existing_sources[name] = existing
                        existing_source_ids.add(existing.id)
                        stats["sources_inserted"] += 1
                    source_id_map[src_id] = existing.id

                existing_threats_by_ind = {
                    ind_val: tid for tid, ind_val in tdb.query(Threat.id, Threat.indicator).all()
                }
                existing_threat_ids = set(existing_threats_by_ind.values())
                threat_id_map: Dict[int, int] = {}
                new_threats = []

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

                    old_tid = int(row["id"])
                    if ind in existing_threats_by_ind:
                        threat_id_map[old_tid] = existing_threats_by_ind[ind]
                        continue

                    if old_tid not in existing_threat_ids:
                        new_tid = old_tid
                    else:
                        new_tid = max(existing_threat_ids, default=0) + 1
                    existing_threat_ids.add(new_tid)
                    existing_threats_by_ind[ind] = new_tid
                    threat_id_map[old_tid] = new_tid

                    new_threats.append(
                        Threat(
                            id=new_tid,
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
                    )
                    stats["threats_inserted"] += 1

                if new_threats:
                    tdb.add_all(new_threats)
                    tdb.flush()

                existing_mappings = set(
                    tdb.query(ThreatSourceMapping.threat_id, ThreatSourceMapping.source_id).all()
                )
                existing_mapping_ids = {
                    mid for (mid,) in tdb.query(ThreatSourceMapping.id).all()
                }
                new_mappings = []
                for row in map_rows:
                    old_tid = int(row["threat_id"])
                    old_sid = int(row["source_id"])
                    if old_tid not in threat_id_map or old_sid not in source_id_map:
                        raise ValueError(f"Orphan threat_source_mapping id={row['id']} (threat_id={old_tid}, source_id={old_sid})")
                    new_tid = threat_id_map[old_tid]
                    new_sid = source_id_map[old_sid]
                    if (new_tid, new_sid) in existing_mappings:
                        continue
                    existing_mappings.add((new_tid, new_sid))
                    old_mid = int(row["id"])
                    kwargs = {"id": old_mid} if old_mid not in existing_mapping_ids else {}
                    if "id" in kwargs:
                        existing_mapping_ids.add(old_mid)
                    new_mappings.append(
                        ThreatSourceMapping(
                            **kwargs,
                            threat_id=new_tid,
                            source_id=new_sid,
                            external_id=row["external_id"],
                            raw_reference=row["raw_reference"],
                            created_at=_parse_sqlite_dt(row["created_at"]) or datetime.now(timezone.utc),
                        )
                    )
                    stats["mappings_inserted"] += 1

                if new_mappings:
                    tdb.add_all(new_mappings)

                existing_events = set(
                    tdb.query(ThreatEvent.threat_id, ThreatEvent.event_type, ThreatEvent.title).all()
                )
                existing_event_ids = {eid for (eid,) in tdb.query(ThreatEvent.id).all()}
                new_events = []
                for row in event_rows:
                    old_tid = int(row["threat_id"])
                    if old_tid not in threat_id_map:
                        raise ValueError(f"Orphan threat_event id={row['id']} (threat_id={old_tid})")
                    new_tid = threat_id_map[old_tid]
                    ev_key = (new_tid, row["event_type"], row["title"])
                    if ev_key in existing_events:
                        continue
                    existing_events.add(ev_key)
                    old_eid = int(row["id"])
                    kwargs = {"id": old_eid} if old_eid not in existing_event_ids else {}
                    if "id" in kwargs:
                        existing_event_ids.add(old_eid)
                    new_events.append(
                        ThreatEvent(
                            **kwargs,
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

                if new_events:
                    tdb.add_all(new_events)

                tdb.commit()

                # Synchronize PostgreSQL SERIAL sequences after explicit ID preservation
                if target_engine.dialect.name == "postgresql":
                    seq_state: Dict[str, int] = {}
                    for tbl in ("threat_sources", "threats", "threat_source_mappings", "threat_events"):
                        seq_val = tdb.execute(
                            text(
                                f"SELECT setval("
                                f"pg_get_serial_sequence('{tbl}', 'id'), "
                                f"COALESCE((SELECT MAX(id) FROM {tbl}), 1), "
                                f"(SELECT MAX(id) IS NOT NULL FROM {tbl}))"
                            )
                        ).scalar()
                        seq_state[tbl] = int(seq_val or 0)
                    tdb.commit()
                    stats["pg_sequences"] = seq_state
            except Exception:
                tdb.rollback()
                raise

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

