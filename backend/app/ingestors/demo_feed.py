import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from app.ingestors.base import BaseIngestor, NormalizedThreat
from app.models.domain import IndicatorType, ThreatType, SeverityLevel
from app.core.config import settings

logger = logging.getLogger("threatview.ingestor.demo")


class DemoFeedIngestor(BaseIngestor):
    source_name = "ThreatView Demo Feed"
    source_type = "SYNTHETIC_DEMO"

    def __init__(self):
        super().__init__(source_name=self.source_name, api_url="internal://demo-feed")

    def fetch(self) -> Any:
        """
        Returns synthetic demo threat data without external API calls.
        Supports DEMO_MODE=true.
        """
        if not settings.DEMO_MODE:
            logger.info("DEMO_MODE is disabled. Skipping synthetic demo feed.")
            return []

        return [
            {
                "indicator": "198.51.100.42",
                "type": "IP",
                "threat_type": "BOTNET",
                "severity": "CRITICAL",
                "risk_score": 96,
                "confidence": 98,
                "country": "United States",
                "country_code": "US",
                "industry": "Finance",
                "external_id": "DEMO-IP-001",
                "title": "Cobalt Strike C2 Botnet Infrastructure"
            },
            {
                "indicator": "phish-update-login-credential.top",
                "type": "DOMAIN",
                "threat_type": "PHISHING",
                "severity": "HIGH",
                "risk_score": 88,
                "confidence": 90,
                "country": "Germany",
                "country_code": "DE",
                "industry": "Healthcare",
                "external_id": "DEMO-DOM-002",
                "title": "Credential Harvesting Portal Targeting Office 365 Users"
            },
            {
                "indicator": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "type": "HASH",
                "threat_type": "RANSOMWARE",
                "severity": "CRITICAL",
                "risk_score": 99,
                "confidence": 99,
                "country": "Russia",
                "country_code": "RU",
                "industry": "Retail",
                "external_id": "DEMO-HASH-003",
                "title": "LockBit 3.0 Ransomware Encryptor Payload"
            },
            {
                "indicator": "http://malicious-invoice-download.fake/setup.exe",
                "type": "URL",
                "threat_type": "MALWARE",
                "severity": "HIGH",
                "risk_score": 84,
                "confidence": 85,
                "country": "Netherlands",
                "country_code": "NL",
                "industry": "Technology",
                "external_id": "DEMO-URL-004",
                "title": "Malware Dropper Executable Link"
            },
            {
                "indicator": "spearphish-executive@fraudulent-domain.fake",
                "type": "EMAIL",
                "threat_type": "SPYWARE",
                "severity": "MEDIUM",
                "risk_score": 68,
                "confidence": 75,
                "country": "United Kingdom",
                "country_code": "GB",
                "industry": "Education",
                "external_id": "DEMO-MAIL-005",
                "title": "BEC Spear Phishing Sender Identity"
            },
            {
                "indicator": "203.0.113.19",
                "type": "IP",
                "threat_type": "EXPLOIT",
                "severity": "HIGH",
                "risk_score": 82,
                "confidence": 88,
                "country": "China",
                "country_code": "CN",
                "industry": "Technology",
                "external_id": "DEMO-IP-006",
                "title": "Log4j Remote Code Execution Scanner"
            },
            {
                "indicator": "suspicious-bank-login.fake",
                "type": "DOMAIN",
                "threat_type": "TROJAN",
                "severity": "MEDIUM",
                "risk_score": 62,
                "confidence": 70,
                "country": "Brazil",
                "country_code": "BR",
                "industry": "Finance",
                "external_id": "DEMO-DOM-007",
                "title": "Banking Trojan Drop Domain"
            }
        ]

    def parse(self, raw_data: Any) -> List[Dict[str, Any]]:
        return raw_data if isinstance(raw_data, list) else []

    def normalize(self, item: Dict[str, Any]) -> Optional[NormalizedThreat]:
        indicator_val = item.get("indicator", "").strip()
        if not indicator_val:
            return None

        # Map type
        t_str = item.get("type", "IP")
        try:
            ind_type = IndicatorType(t_str)
        except ValueError:
            ind_type = IndicatorType.IP

        try:
            th_type = ThreatType(item.get("threat_type", "SUSPICIOUS"))
        except ValueError:
            th_type = ThreatType.SUSPICIOUS

        try:
            severity = SeverityLevel(item.get("severity", "MEDIUM"))
        except ValueError:
            severity = SeverityLevel.MEDIUM

        return NormalizedThreat(
            indicator=indicator_val,
            indicator_type=ind_type,
            threat_type=th_type,
            severity=severity,
            risk_score=item.get("risk_score", 50),
            confidence_score=item.get("confidence", 80),
            country=item.get("country"),
            country_code=item.get("country_code"),
            industry=item.get("industry"),
            description=f"DEMO DATA: Synthetic threat indicator for platform testing. {item.get('title', '')}",
            external_id=item.get("external_id"),
            raw_reference=f"https://threatview.local/demo/{item.get('external_id')}",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc)
        )
