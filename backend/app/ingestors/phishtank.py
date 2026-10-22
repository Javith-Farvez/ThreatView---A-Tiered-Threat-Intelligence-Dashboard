import urllib.request
import urllib.error
import json
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from app.ingestors.base import BaseIngestor, NormalizedThreat
from app.models.domain import IndicatorType, ThreatType, SeverityLevel
from app.core.config import settings

logger = logging.getLogger("threatview.ingestor.phishtank")


class PhishTankIngestor(BaseIngestor):
    source_name = "PhishTank"
    source_type = "COMMUNITY_FEED"

    def __init__(self):
        super().__init__(source_name=self.source_name, api_url=settings.PHISHTANK_FEED_URL)
        self.api_key = settings.PHISHTANK_API_KEY

    def fetch(self) -> Any:
        """
        Fetches active phishing data from PhishTank JSON feed.
        Handles networking failures, timeouts, and JSON parsing gracefully.
        """
        headers = {
            "User-Agent": "PhishTank/ThreatView-Platform"
        }
        
        req = urllib.request.Request(self.api_url, headers=headers)

        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                if response.status == 200:
                    body = response.read().decode('utf-8')
                    return json.loads(body)
                else:
                    logger.error(f"PhishTank returned status code {response.status}")
                    return []

        except urllib.error.HTTPError as e:
            logger.error(f"PhishTank HTTP Error {e.code}: {e.reason}")
            return []

        except urllib.error.URLError as e:
            logger.error(f"PhishTank Network Connection Error: {e.reason}")
            return []

        except Exception as e:
            logger.error(f"Unexpected error fetching PhishTank feed: {e}")
            return []

    def parse(self, raw_data: Any) -> List[Dict[str, Any]]:
        """
        Parses PhishTank JSON records.
        """
        if not isinstance(raw_data, list):
            return []
        
        # Limit processing batch for performance
        return raw_data[:100]

    def normalize(self, item: Dict[str, Any]) -> Optional[NormalizedThreat]:
        """
        Normalizes a PhishTank record into NormalizedThreat schema.
        Handles missing fields gracefully.
        """
        url_val = item.get("url", "").strip()
        if not url_val:
            return None

        phish_id = str(item.get("phish_id", ""))
        target = item.get("target", "Unknown Brand")
        verified = item.get("verified", "no") == "yes"

        confidence = 90 if verified else 60
        risk_score = 88 if verified else 70

        return NormalizedThreat(
            indicator=url_val,
            indicator_type=IndicatorType.URL,
            threat_type=ThreatType.PHISHING,
            severity=SeverityLevel.HIGH,
            risk_score=risk_score,
            confidence_score=confidence,
            description=f"Verified Phishing URL targeting {target}. PhishTank ID #{phish_id}.",
            external_id=phish_id,
            raw_reference=item.get("phish_detail_url", f"https://www.phishtank.com/phish_detail.php?phish_id={phish_id}"),
            last_seen=datetime.now(timezone.utc)
        )
