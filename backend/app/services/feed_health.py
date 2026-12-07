from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.ingestors import (
    BaseIngestor,
    PhishTankIngestor,
    AlienVaultOTXIngestor,
)
from app.models.domain import (
    ThreatSource,
    ThreatSourceMapping,
    FeedSyncLog,
    FeedHealthStatus,
)
from app.schemas.feed import (
    FeedHealthItemOut,
    FeedHealthListResponse,
    FeedHealthSummaryOut,
    FeedSyncLogOut,
)
from app.services.scheduler import is_scheduler_alive, scheduler


def get_ingestor_for_source_name(source_name: str) -> Optional[BaseIngestor]:
    """Resolves the concrete real-data ingestor instance for a ThreatSource name."""
    name_lower = (source_name or "").lower()
    if "phishtank" in name_lower:
        return PhishTankIngestor()
    if "alienvault" in name_lower or "otx" in name_lower:
        return AlienVaultOTXIngestor()
    return None


def ensure_default_sources_registered(db: Session) -> None:
    """Ensures all genuine threat intelligence sources exist in the database."""
    for ingestor in (AlienVaultOTXIngestor(), PhishTankIngestor()):
        ingestor.get_or_create_source(db)


def get_next_scheduled_sync(source: Optional[ThreatSource] = None) -> Optional[datetime]:
    """
    Returns the next scheduled synchronization timestamp from APScheduler if running,
    otherwise estimates from last_sync_at + INGESTION_INTERVAL_MINUTES when enabled.
    """
    try:
        if scheduler.running:
            job = scheduler.get_job("threat_ingestion_job")
            if job and job.next_run_time:
                return job.next_run_time
    except Exception:
        pass

    if source and source.enabled and source.last_sync_at:
        last_sync = source.last_sync_at
        if last_sync.tzinfo is None:
            last_sync = last_sync.replace(tzinfo=timezone.utc)
        return last_sync + timedelta(minutes=settings.INGESTION_INTERVAL_MINUTES)

    return None


def compute_source_health(
    source: ThreatSource,
    configured: bool,
    latest_log: Optional[FeedSyncLog] = None,
) -> Tuple[str, str]:
    """
    Computes (health_status, connection_status) strictly from real configuration and DB telemetry.
    Statuses: Connected, Failed, Not Configured, Rate Limited, Degraded.
    """
    if not configured:
        return FeedHealthStatus.NOT_CONFIGURED.value, "Not Configured"

    if not source.enabled:
        return FeedHealthStatus.DEGRADED.value, "Disabled"

    # Never synced yet
    if source.last_sync_at is None and source.last_success_at is None:
        if source.last_api_status == 429:
            return FeedHealthStatus.RATE_LIMITED.value, "Rate Limited"
        if source.last_error:
            return FeedHealthStatus.FAILED.value, "Failed"
        return FeedHealthStatus.NOT_CONFIGURED.value, "Pending First Sync"

    # Explicit Rate Limit telemetry (HTTP 429)
    if (latest_log and latest_log.status == FeedHealthStatus.RATE_LIMITED.value) or (
        source.last_api_status == 429 and source.last_error
    ):
        # Verify this rate limit happened on or after the last success
        last_sync = source.last_sync_at
        last_success = source.last_success_at
        if not last_success:
            return FeedHealthStatus.RATE_LIMITED.value, "Rate Limited"
        if last_sync and last_success:
            if last_sync.tzinfo is None:
                last_sync = last_sync.replace(tzinfo=timezone.utc)
            if last_success.tzinfo is None:
                last_success = last_success.replace(tzinfo=timezone.utc)
            if last_sync >= last_success:
                return FeedHealthStatus.RATE_LIMITED.value, "Rate Limited"

    # Explicit latest failure or connected log takes precedence cleanly
    if latest_log and latest_log.status == FeedHealthStatus.FAILED.value:
        return FeedHealthStatus.FAILED.value, "Failed"

    if latest_log and latest_log.status == FeedHealthStatus.CONNECTED.value and source.last_success_at is not None:
        return FeedHealthStatus.CONNECTED.value, "Connected"

    if source.last_error and source.last_error.strip():
        if source.last_success_at is None:
            return FeedHealthStatus.FAILED.value, "Failed"
        last_sync = source.last_sync_at
        last_success = source.last_success_at
        if last_sync and last_success:
            if last_sync.tzinfo is None:
                last_sync = last_sync.replace(tzinfo=timezone.utc)
            if last_success.tzinfo is None:
                last_success = last_success.replace(tzinfo=timezone.utc)
            if last_sync > last_success:
                return FeedHealthStatus.FAILED.value, "Failed"
        return FeedHealthStatus.DEGRADED.value, "Degraded"

    if latest_log and latest_log.status == FeedHealthStatus.DEGRADED.value:
        return FeedHealthStatus.DEGRADED.value, "Degraded"

    if source.last_success_at is not None:
        return FeedHealthStatus.CONNECTED.value, "Connected"

    return FeedHealthStatus.NOT_CONFIGURED.value, "Pending First Sync"


def get_feed_health_overview(db: Session, logs_per_source: int = 5) -> FeedHealthListResponse:
    """
    Builds complete Feed Health Monitoring overview from database records and scheduler state.
    """
    ensure_default_sources_registered(db)
    sources = db.query(ThreatSource).order_by(ThreatSource.id.asc()).all()

    record_counts: Dict[int, int] = dict(
        db.query(ThreatSourceMapping.source_id, func.count(ThreatSourceMapping.id))
        .group_by(ThreatSourceMapping.source_id)
        .all()
    )

    items: List[FeedHealthItemOut] = []
    connected_count = 0
    degraded_count = 0
    rate_limited_count = 0
    failed_count = 0
    not_configured_count = 0
    disabled_count = 0
    total_indicators = 0
    total_failed_requests = 0
    latest_sync_at: Optional[datetime] = None

    for src in sources:
        ingestor = get_ingestor_for_source_name(src.name)
        configured = ingestor.is_configured() if ingestor else False

        recent_logs = (
            db.query(FeedSyncLog)
            .filter(FeedSyncLog.source_id == src.id)
            .order_by(FeedSyncLog.started_at.desc(), FeedSyncLog.id.desc())
            .limit(logs_per_source)
            .all()
        )
        latest_log = recent_logs[0] if recent_logs else None

        health_status, connection_status = compute_source_health(src, configured, latest_log)

        if not src.enabled:
            disabled_count += 1

        if health_status == FeedHealthStatus.CONNECTED.value:
            connected_count += 1
        elif health_status == FeedHealthStatus.DEGRADED.value:
            degraded_count += 1
        elif health_status == FeedHealthStatus.RATE_LIMITED.value:
            rate_limited_count += 1
        elif health_status == FeedHealthStatus.FAILED.value:
            failed_count += 1
        else:
            not_configured_count += 1

        ind_count = record_counts.get(src.id, 0)
        total_indicators += ind_count
        total_failed_requests += src.failed_requests_count or 0

        if src.last_sync_at:
            s_sync = src.last_sync_at
            if s_sync.tzinfo is None:
                s_sync = s_sync.replace(tzinfo=timezone.utc)
            if latest_sync_at is None or s_sync > latest_sync_at:
                latest_sync_at = s_sync

        norm_quality = src.last_quality_status or (latest_log.quality_status if latest_log else None)
        if not configured:
            norm_quality = "Unconfigured"
        elif not norm_quality:
            if health_status == FeedHealthStatus.CONNECTED.value:
                norm_quality = "Clean"
            elif health_status == FeedHealthStatus.RATE_LIMITED.value:
                norm_quality = "Rate Limited"
            elif health_status == FeedHealthStatus.FAILED.value:
                norm_quality = "Upstream Error"
            elif health_status == FeedHealthStatus.DEGRADED.value:
                norm_quality = "Degraded"
            else:
                norm_quality = "Pending"

        items.append(
            FeedHealthItemOut(
                id=src.id,
                name=src.name,
                source_type=src.source_type,
                api_url=src.api_url,
                enabled=src.enabled,
                is_configured=configured,
                health_status=health_status,  # type: ignore[arg-type]
                connection_status=connection_status,
                normalization_quality=norm_quality,
                last_sync_at=src.last_sync_at,
                last_success_at=src.last_success_at,
                next_scheduled_sync=get_next_scheduled_sync(src),
                indicators_collected=ind_count,
                last_indicators_collected=src.last_indicators_collected or 0,
                last_fetched_count=src.last_fetched_count or 0,
                last_inserted_count=src.last_inserted_count or 0,
                last_updated_count=src.last_updated_count or 0,
                last_duplicate_count=src.last_duplicate_count or 0,
                last_rejected_count=src.last_rejected_count or 0,
                last_unsupported_count=src.last_unsupported_count or 0,
                failed_requests_count=src.failed_requests_count or 0,
                last_error=src.last_error,
                last_api_status=src.last_api_status,
                last_duration_ms=src.last_duration_ms,
                recent_logs=[FeedSyncLogOut.model_validate(log) for log in recent_logs],
            )
        )

    global_next_sync = get_next_scheduled_sync(sources[0] if sources else None)
    summary = FeedHealthSummaryOut(
        total_sources=len(items),
        connected_count=connected_count,
        degraded_count=degraded_count,
        rate_limited_count=rate_limited_count,
        failed_count=failed_count,
        not_configured_count=not_configured_count,
        disabled_count=disabled_count,
        total_indicators=total_indicators,
        total_failed_requests=total_failed_requests,
        last_sync_at=latest_sync_at,
        next_scheduled_sync=global_next_sync,
        scheduler_running=bool(is_scheduler_alive(db)),
        sync_interval_minutes=settings.INGESTION_INTERVAL_MINUTES,
    )

    return FeedHealthListResponse(summary=summary, sources=items)
