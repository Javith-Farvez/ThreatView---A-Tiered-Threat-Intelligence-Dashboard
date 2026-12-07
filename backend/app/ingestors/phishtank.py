import json
import logging
import socket
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.ingestors.alienvault import parse_iso_timestamp
from app.ingestors.base import (
    BaseIngestor,
    FeedFetchError,
    FeedNotConfiguredError,
    FeedRateLimitError,
    NormalizedThreat,
)
from app.models.domain import IndicatorType, SeverityLevel, ThreatType

logger = logging.getLogger("threatview.ingestor.phishtank")


class PhishTankIngestor(BaseIngestor):
    source_name = "PhishTank"
    source_type = "COMMUNITY_FEED"

    def __init__(self):
        # Store only the clean base URL on ThreatSource (never embed API keys into DB api_url)
        super().__init__(source_name=self.source_name, api_url=settings.PHISHTANK_FEED_URL)
        self.api_key = settings.PHISHTANK_API_KEY

    def _build_request_url(self) -> str:
        """
        Builds the PhishTank feed URL dynamically. If PHISHTANK_API_KEY is configured
        and standard PhishTank domain is targeted, injects the key path segment safely.
        """
        base_url = (self.api_url or "").strip()
        key = (self.api_key or "").strip()
        if not base_url:
            return ""
        if key and "data.phishtank.com/data/online-valid.json" in base_url:
            return f"https://data.phishtank.com/data/{key}/online-valid.json"
        return base_url

    def is_configured(self) -> bool:
        return bool((self.api_url and self.api_url.strip()) or (self.api_key and self.api_key.strip()))

    def fetch(self) -> Any:
        """
        Fetches active phishing data from PhishTank JSON feed.
        Raises FeedNotConfiguredError if unconfigured, FeedRateLimitError on HTTP 429,
        or FeedFetchError on HTTP/timeout/network failures.
        """
        if not self.is_configured():
            raise FeedNotConfiguredError("PhishTank feed URL / API key is not configured.")

        request_url = self._build_request_url()
        timeout_sec = max(5, int(settings.FEED_REQUEST_TIMEOUT_SECONDS))

        headers = {
            "User-Agent": "phishtank/ThreatView-Platform",
            "Accept": "application/json",
        }

        req = urllib.request.Request(request_url, headers=headers)

        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as response:
                self.last_api_status = response.status
                if response.status == 200:
                    body = response.read().decode("utf-8")
                    return json.loads(body)
                elif response.status == 429:
                    raise FeedRateLimitError("PhishTank Rate Limit Exceeded (HTTP 429).", status_code=429)
                else:
                    msg = f"PhishTank returned HTTP {response.status}"
                    logger.error(msg)
                    raise FeedFetchError(msg, status_code=response.status)

        except (FeedFetchError, FeedNotConfiguredError):
            raise

        except urllib.error.HTTPError as e:
            if e.code == 429:
                retry_after = None
                if e.headers:
                    ra_raw = e.headers.get("Retry-After")
                    if ra_raw and ra_raw.isdigit():
                        retry_after = int(ra_raw)
                msg = (
                    f"PhishTank Rate Limit Exceeded (HTTP 429; retry after {retry_after}s)."
                    if retry_after
                    else "PhishTank Rate Limit Exceeded (HTTP 429)."
                )
                logger.error(msg)
                raise FeedRateLimitError(msg, status_code=429, retry_after_seconds=retry_after)
            msg = f"PhishTank HTTP Error {e.code}: {e.reason}"
            logger.error(msg)
            raise FeedFetchError(msg, status_code=e.code)

        except (TimeoutError, socket.timeout):
            msg = f"PhishTank request timed out after {timeout_sec}s."
            logger.error(msg)
            raise FeedFetchError(msg, status_code=408)

        except urllib.error.URLError as e:
            msg = f"PhishTank Network Connection Error: {e.reason}"
            logger.error(msg)
            raise FeedFetchError(msg, status_code=None)

        except Exception as e:
            msg = f"Unexpected error fetching PhishTank feed: {e}"
            logger.error(msg)
            raise FeedFetchError(msg, status_code=None)

    def parse(self, raw_data: Any) -> List[Dict[str, Any]]:
        """Parses PhishTank JSON records."""
        if not isinstance(raw_data, list):
            return []
        return raw_data[:200]

    def normalize(self, item: Dict[str, Any]) -> Optional[NormalizedThreat]:
        """
        Normalizes a PhishTank record into NormalizedThreat schema,
        preserving genuine submission/verification timestamps and country metadata.
        """
        url_val = str(item.get("url", "")).strip()
        if not url_val:
            return None

        phish_id = str(item.get("phish_id", ""))
        target = item.get("target", "Unknown Brand")
        verified = item.get("verified", "no") == "yes"

        confidence = 90 if verified else 60
        risk_score = 88 if verified else 70

        first_seen_dt = parse_iso_timestamp(item.get("submission_time")) or datetime.now(timezone.utc)
        last_seen_dt = (
            parse_iso_timestamp(item.get("verification_time"))
            or first_seen_dt
        )

        # Extract country code if reported in PhishTank details list
        country_code: Optional[str] = None
        country_name: Optional[str] = None
        details = item.get("details")
        if isinstance(details, list) and details:
            first_det = details[0]
            if isinstance(first_det, dict):
                raw_cc = str(first_det.get("country") or "").strip().upper()
                if len(raw_cc) == 2 and raw_cc.isalpha():
                    country_code = raw_cc
                    country_name = raw_cc

        return NormalizedThreat(
            indicator=url_val,
            indicator_type=IndicatorType.URL,
            threat_type=ThreatType.PHISHING,
            severity=SeverityLevel.HIGH,
            risk_score=risk_score,
            confidence_score=confidence,
            country=country_name,
            country_code=country_code,
            description=f"Verified Phishing URL targeting {target}. PhishTank ID #{phish_id}.",
            external_id=phish_id,
            raw_reference=item.get("phish_detail_url", f"https://www.phishtank.com/phish_detail.php?phish_id={phish_id}"),
            first_seen=first_seen_dt,
            last_seen=last_seen_dt,
        )
