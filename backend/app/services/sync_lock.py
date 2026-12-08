import logging
import os
import socket
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Set

from sqlalchemy.exc import IntegrityError

from app.core.config import settings
from app.database.session import SessionLocal
from app.models.domain import DistributedSyncLock

logger = logging.getLogger("threatview.sync_lock")

_sync_mutex = threading.Lock()
_active_source_ids: Set[int] = set()
_sync_all_active: bool = False

PROCESS_OWNER_PREFIX = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
_redis_client = None


def _get_redis_client():
    global _redis_client
    redis_url = (settings.REDIS_URL or "").strip()
    if not redis_url:
        return None
    if _redis_client is not None:
        return _redis_client
    try:
        import redis  # type: ignore

        client = redis.Redis.from_url(
            redis_url,
            socket_connect_timeout=5.0,
            socket_timeout=5.0,
            health_check_interval=30,
            retry_on_timeout=True,
            decode_responses=True,
        )
        client.ping()
        _redis_client = client
        return _redis_client
    except Exception:
        return None


def acquire_distributed_lock(
    lock_key: str,
    ttl_seconds: int = 1800,
    owner_id: Optional[str] = None,
) -> bool:
    """
    Acquires a cross-process distributed lock backed by Redis (when configured)
    or the database `distributed_sync_locks` table (PostgreSQL & SQLite compatible).
    """
    owner = owner_id or PROCESS_OWNER_PREFIX

    client = _get_redis_client()
    if client is not None:
        try:
            acquired = bool(client.set(f"threatview:lock:{lock_key}", owner, nx=True, ex=ttl_seconds))
            return acquired
        except Exception as exc:
            logger.warning(f"Redis lock acquisition failed for '{lock_key}' ({exc}); using DB lock.")

    now_utc = datetime.now(timezone.utc)
    expires_at = now_utc + timedelta(seconds=ttl_seconds)

    try:
        with SessionLocal() as db:
            # Clean up expired leases from crashed workers before attempting insert
            db.query(DistributedSyncLock).filter(
                DistributedSyncLock.lock_key == lock_key,
                DistributedSyncLock.expires_at < now_utc,
            ).delete(synchronize_session=False)
            db.commit()

            lock_row = DistributedSyncLock(
                lock_key=lock_key,
                owner_id=owner,
                acquired_at=now_utc,
                expires_at=expires_at,
            )
            db.add(lock_row)
            db.commit()
            return True
    except IntegrityError:
        return False
    except Exception as exc:
        logger.warning(f"Database lock fallback skipped for '{lock_key}': {exc}")
        return True


def renew_distributed_lock(
    lock_key: str,
    ttl_seconds: int = 180,
    owner_id: Optional[str] = None,
) -> bool:
    """Extends TTL for an already-held lock owned by `owner_id`."""
    owner = owner_id or PROCESS_OWNER_PREFIX
    client = _get_redis_client()
    if client is not None:
        try:
            cur = client.get(f"threatview:lock:{lock_key}")
            if cur == owner:
                return bool(client.expire(f"threatview:lock:{lock_key}", ttl_seconds))
            return False
        except Exception:
            pass

    now_utc = datetime.now(timezone.utc)
    new_exp = now_utc + timedelta(seconds=ttl_seconds)
    try:
        with SessionLocal() as db:
            updated = (
                db.query(DistributedSyncLock)
                .filter(
                    DistributedSyncLock.lock_key == lock_key,
                    DistributedSyncLock.owner_id == owner,
                )
                .update({"expires_at": new_exp}, synchronize_session=False)
            )
            db.commit()
            return updated > 0
    except Exception:
        return False


def release_distributed_lock(lock_key: str, owner_id: Optional[str] = None) -> None:
    """Releases a distributed lock if held by `owner_id` (or unconditionally if owner_id is None)."""
    owner = owner_id or PROCESS_OWNER_PREFIX
    client = _get_redis_client()
    if client is not None:
        try:
            rkey = f"threatview:lock:{lock_key}"
            if client.get(rkey) == owner:
                client.delete(rkey)
        except Exception:
            pass

    try:
        with SessionLocal() as db:
            q = db.query(DistributedSyncLock).filter(DistributedSyncLock.lock_key == lock_key)
            if owner_id is not None:
                q = q.filter(DistributedSyncLock.owner_id == owner)
            q.delete(synchronize_session=False)
            db.commit()
    except Exception:
        pass


def acquire_source_sync(source_id: int) -> bool:
    """
    Attempts to acquire an exclusive synchronization lock for a ThreatSource ID
    both in-process (thread-safe) and across worker processes (Redis/DB lock).
    """
    with _sync_mutex:
        if source_id in _active_source_ids:
            return False
        _active_source_ids.add(source_id)

    if not acquire_distributed_lock(f"source_sync:{source_id}", ttl_seconds=1800, owner_id=PROCESS_OWNER_PREFIX):
        with _sync_mutex:
            _active_source_ids.discard(source_id)
        return False
    return True


def release_source_sync(source_id: int) -> None:
    """Releases the synchronization lock for a ThreatSource ID."""
    try:
        release_distributed_lock(f"source_sync:{source_id}", owner_id=PROCESS_OWNER_PREFIX)
    finally:
        with _sync_mutex:
            _active_source_ids.discard(source_id)


def is_source_syncing(source_id: int) -> bool:
    """Returns True if a synchronization job is currently running for source_id."""
    with _sync_mutex:
        if source_id in _active_source_ids:
            return True
    try:
        now_utc = datetime.now(timezone.utc)
        with SessionLocal() as db:
            row = (
                db.query(DistributedSyncLock)
                .filter(
                    DistributedSyncLock.lock_key == f"source_sync:{source_id}",
                    DistributedSyncLock.expires_at >= now_utc,
                )
                .first()
            )
            return row is not None
    except Exception:
        return False


def acquire_sync_all() -> bool:
    """Prevents overlapping global sync-all / scheduler ingestion runs across processes."""
    global _sync_all_active
    with _sync_mutex:
        if _sync_all_active:
            return False
        _sync_all_active = True

    if not acquire_distributed_lock("sync_all_global", ttl_seconds=1800, owner_id=PROCESS_OWNER_PREFIX):
        with _sync_mutex:
            _sync_all_active = False
        return False
    return True


def release_sync_all() -> None:
    """Releases global sync-all guard."""
    global _sync_all_active
    try:
        release_distributed_lock("sync_all_global", owner_id=PROCESS_OWNER_PREFIX)
    finally:
        with _sync_mutex:
            _sync_all_active = False
