from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.models.domain import (
    Threat,
    ThreatSource,
    ThreatSourceMapping,
    IndicatorType,
)
from app.normalization.normalizer import NormalizedThreat, normalize_record
from app.normalization.validators import detect_indicator_type, clean_defanged_indicator
from app.services.alert_engine import evaluate_threat_alert_rules
import logging

logger = logging.getLogger("threatview.ingestor")


class BaseIngestor(ABC):
    """
    Abstract Base Class for all Threat Intelligence Feed Ingestors.
    Pipeline: EXTRACT -> TRANSFORM -> NORMALIZE -> VALIDATE -> DEDUPLICATE -> LOAD.
    """

    source_name: str = "Generic Feed"
    source_type: str = "API"

    def __init__(self, source_name: str, api_url: Optional[str] = None):
        self.source_name = source_name
        self.api_url = api_url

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
        """Ensures ThreatSource entity exists in the database."""
        source = db.query(ThreatSource).filter(ThreatSource.name == self.source_name).first()
        if not source:
            source = ThreatSource(
                name=self.source_name,
                source_type=self.source_type,
                api_url=self.api_url,
                enabled=True
            )
            db.add(source)
            db.commit()
            db.refresh(source)
        return source

    def ingest(self, db: Session) -> Dict[str, Any]:
        """
        Executes complete pipeline: EXTRACT -> TRANSFORM -> NORMALIZE -> VALIDATE -> DEDUPLICATE -> LOAD.
        Failure of one source does NOT stop other sources.
        """
        logger.info(f"Ingestion started for feed source: '{self.source_name}'")
        source = self.get_or_create_source(db)
        
        if not source.enabled:
            logger.info(f"Feed source '{self.source_name}' is disabled. Skipping ingestion.")
            return {"source": self.source_name, "status": "disabled", "created": 0, "updated": 0, "failed": 0}

        now_utc = datetime.now(timezone.utc)
        source.last_sync_at = now_utc

        created_count = 0
        updated_count = 0
        duplicate_count = 0
        rejected_count = 0

        try:
            # 1. EXTRACT
            raw_data = self.fetch()
            
            # 2. TRANSFORM
            parsed_items = self.parse(raw_data)
            logger.info(f"Extracted {len(parsed_items)} raw records from '{self.source_name}'")

            for item in parsed_items:
                try:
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

                    # 5. DEDUPLICATE & 6. LOAD
                    existing_threat = db.query(Threat).filter(Threat.indicator == clean_indicator).first()

                    if existing_threat:
                        duplicate_count += 1
                        existing_threat.last_seen = norm.last_seen or now_utc
                        
                        # Upgrade risk score / severity if higher threat identified
                        if norm.risk_score > existing_threat.risk_score:
                            existing_threat.risk_score = norm.risk_score
                            existing_threat.severity = norm.severity.value if hasattr(norm.severity, 'value') else str(norm.severity)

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
                        created_count += 1
                        target_threat = new_threat

                    # 7. ALERT EVALUATION PIPELINE
                    try:
                        evaluate_threat_alert_rules(db, target_threat)
                    except Exception as alert_err:
                        logger.warning(f"Alert engine evaluation failed for threat {target_threat.id}: {alert_err}")

                except Exception as item_err:
                    logger.error(f"Error processing item in {self.source_name}: {item_err}")
                    rejected_count += 1

            db.commit()
            source.last_success_at = datetime.now(timezone.utc)
            source.last_error = None
            db.commit()

            logger.info(
                f"Ingestion completed for '{self.source_name}': "
                f"Inserted={created_count}, Updated={updated_count}, Duplicates={duplicate_count}, Rejected={rejected_count}"
            )

            return {
                "source": self.source_name,
                "status": "success",
                "created": created_count,
                "updated": updated_count,
                "duplicates": duplicate_count,
                "rejected": rejected_count,
                "total_processed": len(parsed_items)
            }

        except Exception as e:
            db.rollback()
            error_msg = str(e)
            logger.error(f"Ingestion pipeline failed for '{self.source_name}': {error_msg}")
            source.last_error = error_msg
            db.commit()
            return {
                "source": self.source_name,
                "status": "error",
                "error": error_msg,
                "created": 0,
                "updated": 0,
                "duplicates": 0,
                "rejected": rejected_count
            }
