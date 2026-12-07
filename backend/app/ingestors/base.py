import logging
import re
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta, timezone
import time
from sqlalchemy.orm import Session
from app.models.domain import (
    Threat,
    ThreatEvent,
    ThreatSource,
    ThreatSourceMapping,
    FeedSyncLog,
    FeedHealthStatus,
    IndicatorType,
)
from app.core.config import settings
from app.normalization.normalizer import NormalizedThreat, normalize_record
from app.normalization.validators import detect_indicator_type, clean_defanged_indicator
from app.services.alert_engine import evaluate_threat_alert_rules
from app.services.sync_lock import acquire_source_sync, release_source_sync

logger = logging.getLogger("threatview.ingestor")


def redact_secrets(text: str) -> str:
    """Masks any configured API keys, JWT secrets, or DB/Redis connection URIs before logging."""
    if not text:
        return text
    sanitized = str(text)
    for secret in (
        settings.ALIENVAULT_OTX_API_KEY,
        settings.PHISHTANK_API_KEY,
        settings.SENDGRID_API_KEY,
        settings.SECRET_KEY,
        settings.DATABASE_URL,
        settings.REDIS_URL,
    ):
        if secret and str(secret).strip():
            sanitized = sanitized.replace(str(secret).strip(), "***REDACTED***")
    # Mask any embedded URI user:password@host authority strings defensively
    sanitized = re.sub(r"([a-zA-Z0-9+.-]+://)[^/@\s]+@[^\s/]+", r"\1***REDACTED***", sanitized)
    return sanitized


class FeedNotConfiguredError(Exception):
    """Raised when a threat feed lacks required API keys or configuration."""
    def __init__(self, message: str):
        super().__init__(message)
        self.message = redact_secrets(message)


class FeedFetchError(Exception):
    """Raised when an external threat feed request fails (HTTP or network error)."""
    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.message = redact_secrets(message)
        self.status_code = status_code


class FeedRateLimitError(FeedFetchError):
    """Raised when an external threat feed returns HTTP 429 Too Many Requests."""
    def __init__(
        self,
        message: str = "Rate limit exceeded (HTTP 429).",
        status_code: Optional[int] = 429,
        retry_after_seconds: Optional[int] = None,
    ):
        super().__init__(message=message, status_code=status_code)
        self.retry_after_seconds = retry_after_seconds


class BaseIngestor(ABC):
    """
    Abstract Base Class for all Threat Intelligence Feed Ingestors.
    Pipeline: EXTRACT -> TRANSFORM -> NORMALIZE -> VALIDATE -> DEDUPLICATE -> LOAD.
    """

    source_name: str = "Generic Feed"
    source_type: str = "API"
    rate_limit_cooldown_seconds: int = 3600  # Default 1 hour backoff after HTTP 429

    def __init__(self, source_name: str, api_url: Optional[str] = None):
        self.source_name = source_name
        self.api_url = api_url
        self.last_api_status: Optional[int] = None

    def is_configured(self) -> bool:
        """Override in subclasses that require API keys or feature flags."""
        return True

    def is_unsupported_metadata(self, item: Dict[str, Any]) -> bool:
        """Override in subclasses to flag non-IoC metadata separated from invalid records."""
        return False

    @abstractmethod
    def fetch(self) -> Any:
        """EXTRACT: Fetches raw threat data from external API / source."""
        pass

    @abstractmethod
    def parse(self, raw_data: Any) -> List[Dict[str, Any]]:
        """TRANSFORM: Parses raw feed response into intermediate item dictionaries."""
        pass

    def normalize(self, item: Dict[str, Any]) -> Optional[NormalizedThreat]:
        """NORMALIZE & VALIDATE: Standardizes raw record using normalization engine."""
        return normalize_record(item, default_source_name=self.source_name)

    def get_or_create_source(self, db: Session) -> ThreatSource:
        """Ensures ThreatSource entity exists in the database without leaking secret credentials."""
        safe_url = redact_secrets(self.api_url or "") or None
        source = db.query(ThreatSource).filter(ThreatSource.name == self.source_name).first()
        if not source:
            source = ThreatSource(
                name=self.source_name,
                source_type=self.source_type,
                api_url=safe_url,
                enabled=True
            )
            db.add(source)
            db.commit()
            db.refresh(source)
        return source

    def ingest(self, db: Session, triggered_by: str = "scheduler") -> Dict[str, Any]:
        """
        Executes complete pipeline: EXTRACT -> TRANSFORM -> NORMALIZE -> VALIDATE -> DEDUPLICATE -> LOAD.
        Failure of one source does NOT stop other sources.
        Prevents concurrent duplicate sync jobs for the same source.
        Never records a fake successful synchronization.
        """
        logger.info(f"Ingestion started for feed source: '{self.source_name}'")
        source = self.get_or_create_source(db)
        start_mono = time.monotonic()
        now_utc = datetime.now(timezone.utc)
        self.last_api_status = None

        if not source.enabled:
            logger.info(f"Feed source '{self.source_name}' is disabled. Skipping ingestion.")
            return {
                "source": self.source_name,
                "status": "disabled",
                "created": 0,
                "updated": 0,
                "failed": 0,
                "duration_ms": 0,
                "api_status": None,
            }

        if not acquire_source_sync(source.id):
            logger.warning(f"Concurrent sync skipped for '{self.source_name}': already in progress.")
            return {
                "source": self.source_name,
                "status": "in_progress",
                "error": f"Synchronization already in progress for '{self.source_name}'.",
                "created": 0,
                "updated": 0,
                "duplicates": 0,
                "rejected": 0,
                "duration_ms": 0,
                "api_status": None,
            }

        # Respect upstream rate-limit cooldown so repeated requests are not sent while HTTP 429 active
        has_new_auth_key = bool(getattr(self, "api_key", "") and str(getattr(self, "api_key", "")).strip())
        if source.last_api_status == 429 and source.last_sync_at and not has_new_auth_key:
            last_sync_utc = source.last_sync_at
            if last_sync_utc.tzinfo is None:
                last_sync_utc = last_sync_utc.replace(tzinfo=timezone.utc)
            elapsed = (now_utc - last_sync_utc).total_seconds()
            if elapsed < self.rate_limit_cooldown_seconds:
                remaining_min = max(1, int((self.rate_limit_cooldown_seconds - elapsed) // 60) + 1)
                cooldown_msg = (
                    f"Rate limit cooldown active after HTTP 429 ({remaining_min}m remaining). "
                    f"Skipping upstream request."
                )
                logger.warning(f"Skipping '{self.source_name}': {cooldown_msg}")
                release_source_sync(source.id)
                return {
                    "source": self.source_name,
                    "status": "rate_limited",
                    "health_status": FeedHealthStatus.RATE_LIMITED.value,
                    "quality_status": "Rate Limited",
                    "error": cooldown_msg,
                    "fetched": 0,
                    "inserted": 0,
                    "created": 0,
                    "updated": 0,
                    "duplicate": 0,
                    "duplicates": 0,
                    "rejected": 0,
                    "unsupported": 0,
                    "duration_ms": 0,
                    "api_status": 429,
                }

        source.last_sync_at = now_utc

        created_count = 0
        updated_count = 0
        duplicate_count = 0
        rejected_count = 0
        unsupported_count = 0
        fetched_count = 0
        seen_batch_indicators = set()

        try:
            if not self.is_configured():
                raise FeedNotConfiguredError(
                    f"Feed '{self.source_name}' is not configured (missing API key or disabled in settings)."
                )

            # 1. EXTRACT
            raw_data = self.fetch()
            
            # 2. TRANSFORM
            parsed_items = self.parse(raw_data)
            fetched_count = len(parsed_items)
            logger.info(f"Extracted {fetched_count} raw records from '{self.source_name}'")

            for item in parsed_items:
                try:
                    # 2b. Separate non-IoC metadata cleanly before normalization
                    if self.is_unsupported_metadata(item):
                        unsupported_count += 1
                        continue

                    # 3. NORMALIZE & 4. VALIDATE
                    norm = self.normalize(item)
                    if not norm or not norm.indicator:
                        rejected_count += 1
                        continue

                    clean_indicator = clean_defanged_indicator(norm.indicator)
                    is_valid, detected_type = detect_indicator_type(clean_indicator)
                    
                    if not is_valid or not detected_type:
                        rejected_count += 1
                        continue

                    if detected_type in [IndicatorType.DOMAIN, IndicatorType.EMAIL, IndicatorType.HASH]:
                        clean_indicator = clean_indicator.lower()
                    elif detected_type == IndicatorType.CVE:
                        clean_indicator = clean_indicator.upper()

                    # Skip intra-batch duplicates without inflating updated_count
                    if clean_indicator in seen_batch_indicators:
                        duplicate_count += 1
                        continue
                    seen_batch_indicators.add(clean_indicator)

                    # 5. DEDUPLICATE & 6. LOAD
                    existing_threat = db.query(Threat).filter(Threat.indicator == clean_indicator).first()

                    if existing_threat:
                        duplicate_count += 1
                        incoming_last_seen = norm.last_seen or now_utc
                        if incoming_last_seen.tzinfo is None:
                            incoming_last_seen = incoming_last_seen.replace(tzinfo=timezone.utc)
                        existing_last_seen = existing_threat.last_seen
                        if existing_last_seen is not None and existing_last_seen.tzinfo is None:
                            existing_last_seen = existing_last_seen.replace(tzinfo=timezone.utc)
                        if existing_last_seen is None or incoming_last_seen > existing_last_seen:
                            existing_threat.last_seen = incoming_last_seen
                        
                        # Upgrade risk score / severity if higher threat identified
                        if norm.risk_score > existing_threat.risk_score:
                            old_sev = existing_threat.severity
                            new_sev = norm.severity.value if hasattr(norm.severity, 'value') else str(norm.severity)
                            existing_threat.risk_score = norm.risk_score
                            existing_threat.severity = new_sev
                            if old_sev != new_sev:
                                db.add(
                                    ThreatEvent(
                                        threat_id=existing_threat.id,
                                        event_type="SEVERITY_CHANGED",
                                        title="Severity Escalated",
                                        description=f"Severity changed from {old_sev} to {new_sev} based on telemetry from {source.name}.",
                                        source_name=source.name,
                                        old_severity=old_sev,
                                        new_severity=new_sev,
                                        occurred_at=now_utc,
                                    )
                                )

                        if norm.country and not existing_threat.country:
                            existing_threat.country = norm.country
                            existing_threat.country_code = norm.country_code

                        # Associate with source mapping if not already associated
                        mapping = db.query(ThreatSourceMapping).filter(
                            ThreatSourceMapping.threat_id == existing_threat.id,
                            ThreatSourceMapping.source_id == source.id
                        ).first()

                        if not mapping:
                            new_map = ThreatSourceMapping(
                                threat_id=existing_threat.id,
                                source_id=source.id,
                                external_id=norm.external_id,
                                raw_reference=norm.raw_reference
                            )
                            db.add(new_map)
                            db.add(
                                ThreatEvent(
                                    threat_id=existing_threat.id,
                                    event_type="SOURCE_DETECTED",
                                    title=f"Detected by {source.name}",
                                    description=f"Indicator corroborated by subsequent threat source '{source.name}'.",
                                    source_name=source.name,
                                    occurred_at=now_utc,
                                )
                            )
                        
                        updated_count += 1
                        target_threat = existing_threat
                    else:
                        # Create new Threat entity
                        new_threat = Threat(
                            indicator=clean_indicator,
                            indicator_type=detected_type.value if hasattr(detected_type, 'value') else str(detected_type),
                            threat_type=norm.threat_type.value if hasattr(norm.threat_type, 'value') else str(norm.threat_type),
                            severity=norm.severity.value if hasattr(norm.severity, 'value') else str(norm.severity),
                            risk_score=norm.risk_score,
                            confidence_score=norm.confidence_score,
                            country=norm.country,
                            country_code=norm.country_code,
                            industry=norm.industry,
                            description=norm.description,
                            first_seen=norm.first_seen or now_utc,
                            last_seen=norm.last_seen or now_utc,
                            is_active=True
                        )
                        db.add(new_threat)
                        db.flush()  # populate new_threat.id

                        mapping = ThreatSourceMapping(
                            threat_id=new_threat.id,
                            source_id=source.id,
                            external_id=norm.external_id,
                            raw_reference=norm.raw_reference
                        )
                        db.add(mapping)
                        db.add(
                            ThreatEvent(
                                threat_id=new_threat.id,
                                event_type="FIRST_DETECTED",
                                title=f"First Detected ({source.name})",
                                description=f"Indicator '{clean_indicator}' discovered in '{source.name}' with initial severity {new_threat.severity}.",
                                source_name=source.name,
                                new_severity=new_threat.severity,
                                occurred_at=new_threat.first_seen or now_utc,
                            )
                        )
                        created_count += 1
                        target_threat = new_threat

                    # 7. ALERT EVALUATION PIPELINE
                    try:
                        evaluate_threat_alert_rules(db, target_threat, auto_commit=False)
                    except Exception as alert_err:
                        logger.warning(f"Alert engine evaluation failed for threat {target_threat.id}: {alert_err}")

                except Exception as item_err:
                    logger.error(f"Error processing item in {self.source_name}: {item_err}")
                    rejected_count += 1

            duration_ms = int((time.monotonic() - start_mono) * 1000)
            completed_utc = datetime.now(timezone.utc)
            indicators_collected = created_count + updated_count
            supported_count = max(0, fetched_count - unsupported_count)
            rejection_ratio = (rejected_count / supported_count) if supported_count > 0 else 0.0

            if supported_count > 0 and indicators_collected == 0 and duplicate_count == 0 and rejected_count > 0:
                sync_status = FeedHealthStatus.DEGRADED.value
                quality_status = "Validation Failed"
                sync_error = f"All {rejected_count} extracted records failed validation/normalization."
            elif rejected_count > 0 and rejection_ratio >= 0.25:
                sync_status = FeedHealthStatus.DEGRADED.value
                quality_status = "Partial Rejections"
                sync_error = f"{rejected_count} record(s) rejected during normalization."
            elif rejected_count > 0:
                sync_status = FeedHealthStatus.CONNECTED.value
                quality_status = "Partial Rejections"
                sync_error = f"{rejected_count} minor record(s) rejected during normalization."
            elif unsupported_count > 0:
                sync_status = FeedHealthStatus.CONNECTED.value
                quality_status = "Unsupported Metadata Skipped"
                sync_error = None
            else:
                sync_status = FeedHealthStatus.CONNECTED.value
                quality_status = "Clean"
                sync_error = None

            source.last_success_at = completed_utc
            source.last_error = sync_error
            source.last_api_status = self.last_api_status
            source.last_duration_ms = duration_ms
            source.last_indicators_collected = indicators_collected
            source.last_quality_status = quality_status
            source.last_fetched_count = fetched_count
            source.last_inserted_count = created_count
            source.last_updated_count = updated_count
            source.last_duplicate_count = duplicate_count
            source.last_rejected_count = rejected_count
            source.last_unsupported_count = unsupported_count

            sync_log = FeedSyncLog(
                source_id=source.id,
                status=sync_status,
                api_status_code=self.last_api_status,
                indicators_collected=indicators_collected,
                fetched_count=fetched_count,
                created_count=created_count,
                updated_count=updated_count,
                duplicate_count=duplicate_count,
                rejected_count=rejected_count,
                unsupported_count=unsupported_count,
                quality_status=quality_status,
                duration_ms=duration_ms,
                error_message=sync_error,
                triggered_by=triggered_by,
                started_at=now_utc,
                completed_at=completed_utc,
            )
            db.add(sync_log)
            db.commit()

            logger.info(
                f"Ingestion completed for '{self.source_name}': "
                f"Status={sync_status}, Quality={quality_status}, Fetched={fetched_count}, "
                f"Inserted={created_count}, Updated={updated_count}, Duplicate={duplicate_count}, "
                f"Rejected={rejected_count}, Unsupported={unsupported_count}, Duration={duration_ms}ms"
            )

            return {
                "source": self.source_name,
                "status": "success" if sync_status == FeedHealthStatus.CONNECTED.value else "degraded",
                "health_status": sync_status,
                "quality_status": quality_status,
                "fetched": fetched_count,
                "inserted": created_count,
                "created": created_count,
                "updated": updated_count,
                "duplicate": duplicate_count,
                "duplicates": duplicate_count,
                "rejected": rejected_count,
                "unsupported": unsupported_count,
                "total_processed": fetched_count,
                "duration_ms": duration_ms,
                "api_status": self.last_api_status,
            }

        except FeedNotConfiguredError as nce:
            db.rollback()
            duration_ms = int((time.monotonic() - start_mono) * 1000)
            completed_utc = datetime.now(timezone.utc)
            source = self.get_or_create_source(db)
            safe_err = redact_secrets(nce.message)
            source.last_sync_at = now_utc
            source.last_error = safe_err
            source.last_api_status = None
            source.last_duration_ms = duration_ms
            source.last_indicators_collected = 0
            source.last_quality_status = "Unconfigured"
            source.last_fetched_count = 0
            source.last_inserted_count = 0
            source.last_updated_count = 0
            source.last_duplicate_count = 0
            source.last_rejected_count = 0
            source.last_unsupported_count = 0

            sync_log = FeedSyncLog(
                source_id=source.id,
                status=FeedHealthStatus.NOT_CONFIGURED.value,
                api_status_code=None,
                indicators_collected=0,
                fetched_count=0,
                created_count=0,
                updated_count=0,
                duplicate_count=0,
                rejected_count=0,
                unsupported_count=0,
                quality_status="Unconfigured",
                duration_ms=duration_ms,
                error_message=safe_err,
                triggered_by=triggered_by,
                started_at=now_utc,
                completed_at=completed_utc,
            )
            db.add(sync_log)
            db.commit()
            logger.warning(f"Feed '{self.source_name}' not configured: {safe_err}")
            return {
                "source": self.source_name,
                "status": "not_configured",
                "health_status": FeedHealthStatus.NOT_CONFIGURED.value,
                "quality_status": "Unconfigured",
                "error": safe_err,
                "fetched": 0,
                "inserted": 0,
                "created": 0,
                "updated": 0,
                "duplicate": 0,
                "duplicates": 0,
                "rejected": 0,
                "unsupported": 0,
                "duration_ms": duration_ms,
                "api_status": None,
            }

        except FeedFetchError as ffe:
            db.rollback()
            duration_ms = int((time.monotonic() - start_mono) * 1000)
            completed_utc = datetime.now(timezone.utc)
            source = self.get_or_create_source(db)
            safe_err = redact_secrets(ffe.message)
            is_rate_limited = ffe.status_code == 429 or isinstance(ffe, FeedRateLimitError)
            failure_status = (
                FeedHealthStatus.RATE_LIMITED.value if is_rate_limited else FeedHealthStatus.FAILED.value
            )
            failure_quality = "Rate Limited" if is_rate_limited else "Upstream Error"
            source.last_sync_at = now_utc
            source.last_error = safe_err
            source.last_api_status = ffe.status_code
            source.last_duration_ms = duration_ms
            source.last_indicators_collected = 0
            source.last_quality_status = failure_quality
            source.last_fetched_count = 0
            source.last_inserted_count = 0
            source.last_updated_count = 0
            source.last_duplicate_count = 0
            source.last_rejected_count = 0
            source.last_unsupported_count = 0
            source.failed_requests_count = (source.failed_requests_count or 0) + 1

            sync_log = FeedSyncLog(
                source_id=source.id,
                status=failure_status,
                api_status_code=ffe.status_code,
                indicators_collected=0,
                fetched_count=0,
                created_count=0,
                updated_count=0,
                duplicate_count=0,
                rejected_count=0,
                unsupported_count=0,
                quality_status=failure_quality,
                duration_ms=duration_ms,
                error_message=safe_err,
                triggered_by=triggered_by,
                started_at=now_utc,
                completed_at=completed_utc,
            )
            db.add(sync_log)
            db.commit()
            logger.error(f"Ingestion fetch failed for '{self.source_name}': {safe_err}")
            return {
                "source": self.source_name,
                "status": "rate_limited" if is_rate_limited else "error",
                "health_status": failure_status,
                "quality_status": failure_quality,
                "error": safe_err,
                "fetched": 0,
                "inserted": 0,
                "created": 0,
                "updated": 0,
                "duplicate": 0,
                "duplicates": 0,
                "rejected": 0,
                "unsupported": 0,
                "duration_ms": duration_ms,
                "api_status": ffe.status_code,
            }

        except Exception as e:
            db.rollback()
            duration_ms = int((time.monotonic() - start_mono) * 1000)
            completed_utc = datetime.now(timezone.utc)
            error_msg = redact_secrets(str(e))
            logger.error(f"Ingestion pipeline failed for '{self.source_name}': {error_msg}")
            source = self.get_or_create_source(db)
            source.last_sync_at = now_utc
            source.last_error = error_msg
            source.last_api_status = self.last_api_status
            source.last_duration_ms = duration_ms
            source.last_indicators_collected = 0
            source.last_quality_status = "Pipeline Error"
            source.last_fetched_count = fetched_count
            source.last_inserted_count = 0
            source.last_updated_count = 0
            source.last_duplicate_count = duplicate_count
            source.last_rejected_count = rejected_count
            source.last_unsupported_count = unsupported_count
            source.failed_requests_count = (source.failed_requests_count or 0) + 1

            sync_log = FeedSyncLog(
                source_id=source.id,
                status=FeedHealthStatus.FAILED.value,
                api_status_code=self.last_api_status,
                indicators_collected=0,
                fetched_count=fetched_count,
                created_count=0,
                updated_count=0,
                duplicate_count=duplicate_count,
                rejected_count=rejected_count,
                unsupported_count=unsupported_count,
                quality_status="Pipeline Error",
                duration_ms=duration_ms,
                error_message=error_msg,
                triggered_by=triggered_by,
                started_at=now_utc,
                completed_at=completed_utc,
            )
            db.add(sync_log)
            db.commit()
            return {
                "source": self.source_name,
                "status": "error",
                "health_status": FeedHealthStatus.FAILED.value,
                "quality_status": "Pipeline Error",
                "error": error_msg,
                "fetched": fetched_count,
                "inserted": 0,
                "created": 0,
                "updated": 0,
                "duplicate": duplicate_count,
                "duplicates": duplicate_count,
                "rejected": rejected_count,
                "unsupported": unsupported_count,
                "duration_ms": duration_ms,
                "api_status": self.last_api_status,
            }
        finally:
            release_source_sync(source.id)
