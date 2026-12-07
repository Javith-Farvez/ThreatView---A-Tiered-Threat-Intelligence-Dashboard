import logging
from typing import Dict, Any, Optional
from datetime import datetime, timezone
from pydantic import BaseModel, Field
from app.models.domain import IndicatorType, ThreatType, SeverityLevel
from app.normalization.validators import detect_indicator_type, clean_defanged_indicator

logger = logging.getLogger("threatview.normalizer")


class NormalizedThreat(BaseModel):
    indicator: str = Field(..., description="Normalized indicator value (IP, Domain, Hash, URL, Email)")
    indicator_type: IndicatorType = Field(default=IndicatorType.IP)
    threat_type: ThreatType = Field(default=ThreatType.SUSPICIOUS)
    severity: SeverityLevel = Field(default=SeverityLevel.MEDIUM)
    risk_score: int = Field(default=50, ge=0, le=100)
    confidence_score: int = Field(default=70, ge=0, le=100)
    country: Optional[str] = None
    country_code: Optional[str] = None
    industry: Optional[str] = None
    description: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    external_id: Optional[str] = None
    raw_reference: Optional[str] = None


# Field alias mapping for heterogeneous threat sources
INDICATOR_FIELD_ALIASES = [
    "indicator",
    "src_ip",
    "origin_address",
    "ip",
    "ip_address",
    "domain",
    "domain_name",
    "url",
    "phish_url",
    "hash",
    "sha256",
    "md5",
    "file_hash",
    "email",
    "sender_email"
]


def extract_indicator_value(record: Dict[str, Any]) -> Optional[str]:
    """
    Scans a raw feed dictionary for known indicator field aliases.
    """
    for alias in INDICATOR_FIELD_ALIASES:
        val = record.get(alias)
        if val and isinstance(val, str) and val.strip():
            return val.strip()
    return None


def normalize_threat_type(threat_str: Optional[str]) -> ThreatType:
    """
    Maps heterogeneous threat type strings to standardized ThreatType enum.
    """
    if not threat_str:
        return ThreatType.SUSPICIOUS
    
    clean = str(threat_str).upper()
    if "RANSOM" in clean:
        return ThreatType.RANSOMWARE
    elif "PHISH" in clean:
        return ThreatType.PHISHING
    elif "BOT" in clean or "C2" in clean:
        return ThreatType.BOTNET
    elif "TROJAN" in clean:
        return ThreatType.TROJAN
    elif "SPY" in clean:
        return ThreatType.SPYWARE
    elif "EXPLOIT" in clean or "CVE" in clean:
        return ThreatType.EXPLOIT
    elif "MALWARE" in clean or "VIRUS" in clean:
        return ThreatType.MALWARE
    else:
        return ThreatType.SUSPICIOUS


def normalize_severity(severity_str: Optional[str], threat_type: ThreatType) -> SeverityLevel:
    """
    Maps severity strings or derives severity from threat category.
    """
    if severity_str:
        clean = str(severity_str).upper()
        if "CRIT" in clean:
            return SeverityLevel.CRITICAL
        elif "HIGH" in clean:
            return SeverityLevel.HIGH
        elif "MED" in clean:
            return SeverityLevel.MEDIUM
        elif "LOW" in clean:
            return SeverityLevel.LOW

    # Default severity derivation by category
    if threat_type in [ThreatType.RANSOMWARE, ThreatType.BOTNET]:
        return SeverityLevel.CRITICAL
    elif threat_type in [ThreatType.PHISHING, ThreatType.TROJAN, ThreatType.EXPLOIT]:
        return SeverityLevel.HIGH
    elif threat_type == ThreatType.MALWARE:
        return SeverityLevel.HIGH
    else:
        return SeverityLevel.MEDIUM


def calculate_risk_score(severity: SeverityLevel, confidence: int = 80) -> int:
    """
    Calculates unified risk score (0 - 100) based on severity rating and confidence score.
    """
    base = {
        SeverityLevel.CRITICAL: 95,
        SeverityLevel.HIGH: 80,
        SeverityLevel.MEDIUM: 60,
        SeverityLevel.LOW: 30
    }.get(severity, 50)

    adjusted = int(base * (confidence / 100.0) + (base * 0.2))
    return min(100, max(0, adjusted))


def normalize_record(
    raw_record: Dict[str, Any],
    default_source_name: str = "Unknown Source"
) -> Optional[NormalizedThreat]:
    """
    Transforms and normalizes a raw threat feed item into a NormalizedThreat schema.
    Validates indicator syntax and rejects malformed records.
    """
    if not isinstance(raw_record, dict):
        logger.warning(f"Rejected non-dict raw record from {default_source_name}")
        return None

    # 1. Extract raw indicator string using aliases
    raw_val = extract_indicator_value(raw_record)
    if not raw_val:
        logger.warning(f"Rejected record from {default_source_name}: No indicator field found")
        return None

    # 2. Defang and Validate Indicator Syntax
    clean_val = clean_defanged_indicator(raw_val)
    is_valid, detected_type = detect_indicator_type(clean_val)
    
    if not is_valid or not detected_type:
        logger.warning(f"Rejected malformed indicator '{raw_val}' from {default_source_name}")
        return None

    # 3. Standardize indicator casing
    if detected_type in [IndicatorType.DOMAIN, IndicatorType.EMAIL, IndicatorType.HASH]:
        clean_val = clean_val.lower()
    elif detected_type == IndicatorType.CVE:
        clean_val = clean_val.upper()

    # 4. Standardize Threat Type & Severity
    raw_threat_type = raw_record.get("threat_type") or raw_record.get("category") or raw_record.get("type")
    threat_category = normalize_threat_type(raw_threat_type)
    
    raw_sev = raw_record.get("severity") or raw_record.get("threat_level")
    severity = normalize_severity(raw_sev, threat_category)
    
    confidence = int(raw_record.get("confidence", 80))
    risk_score = calculate_risk_score(severity, confidence)

    # 5. Normalize Country & Country Code
    country = raw_record.get("country")
    country_code = raw_record.get("country_code")
    if country_code and isinstance(country_code, str):
        country_code = country_code.strip().upper()[:2]

    # 6. Extract Descriptions
    desc = raw_record.get("description") or raw_record.get("pulse_name") or raw_record.get("title") or f"Threat indicator from {default_source_name}"

    return NormalizedThreat(
        indicator=clean_val,
        indicator_type=detected_type,
        threat_type=threat_category,
        severity=severity,
        risk_score=risk_score,
        confidence_score=confidence,
        country=country,
        country_code=country_code,
        industry=raw_record.get("industry"),
        description=str(desc)[:500],
        external_id=str(raw_record.get("external_id") or raw_record.get("id") or ""),
        raw_reference=raw_record.get("raw_reference"),
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc)
    )
