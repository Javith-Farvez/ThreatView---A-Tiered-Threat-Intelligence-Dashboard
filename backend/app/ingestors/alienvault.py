import urllib.request
import urllib.error
import json
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from app.ingestors.base import BaseIngestor, NormalizedThreat
from app.models.domain import IndicatorType, ThreatType, SeverityLevel
from app.core.config import settings

logger = logging.getLogger("threatview.ingestor.alienvault")


class AlienVaultOTXIngestor(BaseIngestor):
    source_name = "AlienVault OTX"
    source_type = "API"

    def __init__(self):
        url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
        super().__init__(source_name=self.source_name, api_url=url)
        self.api_key = settings.ALIENVAULT_OTX_API_KEY

    def fetch(self) -> Any:
        """
        Fetches pulses from AlienVault OTX REST API using ALIENVAULT_OTX_API_KEY.
        Handles timeout, rate limiting (HTTP 429), HTTP errors, and missing API key cleanly.
        """
        if not self.api_key:
            logger.warning("ALIENVAULT_OTX_API_KEY is not configured. Skipping live API fetch.")
            return {"results": []}

        headers = {
            "X-OTX-API-KEY": self.api_key,
            "User-Agent": "ThreatView-Platform/1.0"
        }
        
        req = urllib.request.Request(self.api_url, headers=headers)
        
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                if response.status == 200:
                    body = response.read().decode('utf-8')
                    return json.loads(body)
                elif response.status == 429:
                    logger.error("AlienVault OTX Rate Limit Exceeded (HTTP 429).")
                    return {"results": []}
                else:
                    logger.error(f"AlienVault OTX API returned status code {response.status}")
                    return {"results": []}

        except urllib.error.HTTPError as e:
            if e.code == 429:
                logger.error("AlienVault OTX Rate Limit Exceeded (HTTP 429).")
            elif e.code in [401, 403]:
                logger.error("AlienVault OTX Authentication Failed: Invalid API Key.")
            else:
                logger.error(f"AlienVault OTX HTTP Error {e.code}: {e.reason}")
            return {"results": []}

        except urllib.error.URLError as e:
            logger.error(f"AlienVault OTX Connection Error: {e.reason}")
            return {"results": []}

        except Exception as e:
            logger.error(f"Unexpected error fetching AlienVault OTX feed: {e}")
            return {"results": []}

    def parse(self, raw_data: Any) -> List[Dict[str, Any]]:
        """
        Extracts indicator objects from pulses payload.
        """
        parsed_indicators = []
        if not isinstance(raw_data, dict):
            return parsed_indicators

        pulses = raw_data.get("results", [])
        for pulse in pulses:
            pulse_id = pulse.get("id", "")
            pulse_name = pulse.get("name", "OTX Threat Pulse")
            pulse_description = pulse.get("description", "")
            pulse_tags = pulse.get("tags", [])
            indicators = pulse.get("indicators", [])

            for ind in indicators:
                parsed_indicators.append({
                    "indicator_value": ind.get("indicator", ""),
                    "type_str": ind.get("type", ""),
                    "pulse_id": pulse_id,
                    "pulse_name": pulse_name,
                    "pulse_description": pulse_description,
                    "tags": pulse_tags,
                    "created": ind.get("created")
                })

        return parsed_indicators

    def normalize(self, item: Dict[str, Any]) -> Optional[NormalizedThreat]:
        """
        Normalizes raw OTX indicator into standardized NormalizedThreat.
        Handles missing fields gracefully.
        """
        indicator_val = item.get("indicator_value", "").strip()
        if not indicator_val:
            return None

        type_str = item.get("type_str", "").upper()
        
        # Map indicator types
        if type_str in ["IPv4", "IPv6", "IP"]:
            ind_type = IndicatorType.IP
        elif type_str in ["DOMAIN", "HOSTNAME"]:
            ind_type = IndicatorType.DOMAIN
        elif type_str in ["URL", "URI"]:
            ind_type = IndicatorType.URL
        elif type_str in ["FILEHASH-MD5", "FILEHASH-SHA1", "FILEHASH-SHA256", "HASH"]:
            ind_type = IndicatorType.HASH
        elif type_str in ["EMAIL"]:
            ind_type = IndicatorType.EMAIL
        else:
            ind_type = IndicatorType.IP

        # Determine threat type based on tags & description
        tags = [t.lower() for t in item.get("tags", [])]
        desc = item.get("pulse_description", "").lower()

        if any(w in tags or w in desc for w in ["ransomware"]):
            th_type = ThreatType.RANSOMWARE
            severity = SeverityLevel.CRITICAL
            risk_score = 95
        elif any(w in tags or w in desc for w in ["phish", "phishing"]):
            th_type = ThreatType.PHISHING
            severity = SeverityLevel.HIGH
            risk_score = 85
        elif any(w in tags or w in desc for w in ["botnet", "c2"]):
            th_type = ThreatType.BOTNET
            severity = SeverityLevel.CRITICAL
            risk_score = 90
        elif any(w in tags or w in desc for w in ["trojan"]):
            th_type = ThreatType.TROJAN
            severity = SeverityLevel.HIGH
            risk_score = 80
        elif any(w in tags or w in desc for w in ["exploit"]):
            th_type = ThreatType.EXPLOIT
            severity = SeverityLevel.HIGH
            risk_score = 82
        elif any(w in tags or w in desc for w in ["malware"]):
            th_type = ThreatType.MALWARE
            severity = SeverityLevel.HIGH
            risk_score = 80
        else:
            th_type = ThreatType.SUSPICIOUS
            severity = SeverityLevel.MEDIUM
            risk_score = 65

        pulse_name = item.get("pulse_name", "OTX Threat")
        return NormalizedThreat(
            indicator=indicator_val,
            indicator_type=ind_type,
            threat_type=th_type,
            severity=severity,
            risk_score=risk_score,
            confidence_score=85,
            description=f"AlienVault OTX Pulse: {pulse_name}. {item.get('pulse_description', '')}"[:500],
            external_id=str(item.get("pulse_id", "")),
            raw_reference=f"https://otx.alienvault.com/pulse/{item.get('pulse_id', '')}",
            last_seen=datetime.now(timezone.utc)
        )
