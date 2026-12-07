import json
import logging
import socket
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.ingestors.base import (
    BaseIngestor,
    FeedFetchError,
    FeedNotConfiguredError,
    FeedRateLimitError,
    NormalizedThreat,
)
from app.models.domain import IndicatorType, IndustryType, SeverityLevel, ThreatType

logger = logging.getLogger("threatview.ingestor.alienvault")

COUNTRY_NAME_TO_ISO = {
    "united states": "US",
    "united states of america": "US",
    "usa": "US",
    "united kingdom": "GB",
    "uk": "GB",
    "germany": "DE",
    "france": "FR",
    "netherlands": "NL",
    "russia": "RU",
    "russian federation": "RU",
    "china": "CN",
    "india": "IN",
    "japan": "JP",
    "brazil": "BR",
    "canada": "CA",
    "australia": "AU",
    "argentina": "AR",
    "south korea": "KR",
    "south africa": "ZA",
    "spain": "ES",
    "italy": "IT",
    "poland": "PL",
    "ukraine": "UA",
    "mexico": "MX",
    "turkey": "TR",
    "singapore": "SG",
}


def parse_iso_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parses ISO-8601 timestamps returned by threat feeds into timezone-aware UTC datetimes."""
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


SUPPORTED_OTX_TYPES = {
    "IPV4",
    "IPV6",
    "IP",
    "DOMAIN",
    "HOSTNAME",
    "URL",
    "URI",
    "FILEHASH-MD5",
    "FILEHASH-SHA1",
    "FILEHASH-SHA256",
    "FILEHASH-SHA512",
    "HASH",
    "EMAIL",
    "CVE",
}

NON_IOC_METADATA_TYPES = {
    "YARA",
    "FILEPATH",
    "MUTEX",
    "SIGMA",
    "OSQUERY",
    "JA3",
    "BITCOINADDRESS",
    "CIDR",
    "ASN",
    "FILEHASH-IMPHASH",
    "IMPHASH",
    "SSDEEP",
    "PEHASH",
    "CRYPTOCURRENCY",
}


class AlienVaultOTXIngestor(BaseIngestor):
    source_name = "AlienVault OTX"
    source_type = "API"

    def __init__(self):
        url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20"
        super().__init__(source_name=self.source_name, api_url=url)
        self.api_key = settings.ALIENVAULT_OTX_API_KEY

    def is_unsupported_metadata(self, item: Dict[str, Any]) -> bool:
        """
        Identifies non-IoC OTX metadata (YARA rules, file paths, mutexes, JA3, etc.)
        so it is counted separately from malformed/rejected IoC records and never
        coerced into IP/DOMAIN/URL/HASH fields.
        """
        type_str = str(item.get("type_str", "")).strip().upper()
        if not type_str:
            return False
        if type_str in NON_IOC_METADATA_TYPES:
            return True
        return type_str not in SUPPORTED_OTX_TYPES

    def is_configured(self) -> bool:
        key = (self.api_key or "").strip()
        if not key or key.upper() in {"YOUR_REAL_API_KEY", "REPLACE_ME", "CHANGEME"}:
            return False
        return True

    def fetch(self) -> Any:
        """
        Fetches pulses from AlienVault OTX REST API using ALIENVAULT_OTX_API_KEY.
        Raises FeedNotConfiguredError if API key is missing, FeedRateLimitError on 429,
        or FeedFetchError on HTTP/timeout/network failures.
        """
        if not self.is_configured():
            logger.warning("ALIENVAULT_OTX_API_KEY is not configured. Skipping live API fetch.")
            raise FeedNotConfiguredError("ALIENVAULT_OTX_API_KEY is not configured.")

        headers = {
            "X-OTX-API-KEY": self.api_key.strip(),
            "User-Agent": "ThreatView-Platform/1.0",
            "Accept": "application/json",
        }

        timeout_sec = max(5, int(settings.FEED_REQUEST_TIMEOUT_SECONDS))
        req = urllib.request.Request(self.api_url, headers=headers)

        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as response:
                self.last_api_status = response.status
                if response.status == 200:
                    body = response.read().decode("utf-8")
                    return json.loads(body)
                elif response.status == 429:
                    raise FeedRateLimitError("AlienVault OTX Rate Limit Exceeded (HTTP 429).", status_code=429)
                else:
                    raise FeedFetchError(
                        f"AlienVault OTX API returned HTTP {response.status}.",
                        status_code=response.status,
                    )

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
                    f"AlienVault OTX Rate Limit Exceeded (HTTP 429; retry after {retry_after}s)."
                    if retry_after
                    else "AlienVault OTX Rate Limit Exceeded (HTTP 429)."
                )
                logger.error(msg)
                raise FeedRateLimitError(msg, status_code=429, retry_after_seconds=retry_after)
            elif e.code in [401, 403]:
                msg = f"AlienVault OTX Authentication Failed (HTTP {e.code}): Invalid or unauthorized API Key."
            else:
                msg = f"AlienVault OTX HTTP Error {e.code}: {e.reason}"
            logger.error(msg)
            raise FeedFetchError(msg, status_code=e.code)

        except (TimeoutError, socket.timeout):
            msg = f"AlienVault OTX request timed out after {timeout_sec}s."
            logger.error(msg)
            raise FeedFetchError(msg, status_code=408)

        except urllib.error.URLError as e:
            msg = f"AlienVault OTX Connection Error: {e.reason}"
            logger.error(msg)
            raise FeedFetchError(msg, status_code=None)

        except Exception as e:
            msg = f"Unexpected error fetching AlienVault OTX feed: {e}"
            logger.error(msg)
            raise FeedFetchError(msg, status_code=None)

    def parse(self, raw_data: Any) -> List[Dict[str, Any]]:
        """Extracts indicator objects and pulse metadata from OTX pulses payload."""
        parsed_indicators: List[Dict[str, Any]] = []
        if not isinstance(raw_data, dict):
            return parsed_indicators

        pulses = raw_data.get("results", [])
        for pulse in pulses:
            pulse_id = pulse.get("id", "")
            pulse_name = pulse.get("name", "OTX Threat Pulse")
            pulse_description = pulse.get("description", "")
            pulse_tags = pulse.get("tags", [])
            pulse_created = pulse.get("created")
            pulse_modified = pulse.get("modified")
            targeted_countries = pulse.get("targeted_countries") or []
            industries = pulse.get("industries") or []
            indicators = pulse.get("indicators", [])

            for ind in indicators:
                parsed_indicators.append({
                    "indicator_value": ind.get("indicator", ""),
                    "type_str": ind.get("type", ""),
                    "pulse_id": pulse_id,
                    "pulse_name": pulse_name,
                    "pulse_description": pulse_description,
                    "tags": pulse_tags,
                    "targeted_countries": targeted_countries,
                    "industries": industries,
                    "created": ind.get("created") or pulse_created,
                    "modified": pulse_modified or ind.get("created"),
                })
                if len(parsed_indicators) >= 250:
                    return parsed_indicators

        return parsed_indicators

    def normalize(self, item: Dict[str, Any]) -> Optional[NormalizedThreat]:
        """Normalizes a raw OTX indicator into standardized NormalizedThreat."""
        indicator_val = str(item.get("indicator_value", "")).strip()
        if not indicator_val:
            return None

        type_str = str(item.get("type_str", "")).strip().upper()

        if type_str in ["IPV4", "IPV6", "IP"]:
            ind_type = IndicatorType.IP
        elif type_str in ["DOMAIN", "HOSTNAME"]:
            ind_type = IndicatorType.DOMAIN
        elif type_str in ["URL", "URI"]:
            ind_type = IndicatorType.URL
        elif type_str in ["FILEHASH-MD5", "FILEHASH-SHA1", "FILEHASH-SHA256", "FILEHASH-SHA512", "HASH"]:
            ind_type = IndicatorType.HASH
        elif type_str == "EMAIL":
            ind_type = IndicatorType.EMAIL
        elif type_str == "CVE":
            ind_type = IndicatorType.CVE
            indicator_val = indicator_val.upper()
        else:
            # Unknown or unsupported metadata types should not be coerced into IoC fields
            return None

        tags = [str(t).lower() for t in (item.get("tags") or [])]
        desc = str(item.get("pulse_description", "")).lower()
        pulse_name_l = str(item.get("pulse_name", "")).lower()
        combined_text = f"{pulse_name_l} {desc} {' '.join(tags)}"

        if "ransomware" in combined_text:
            th_type = ThreatType.RANSOMWARE
            severity = SeverityLevel.CRITICAL
            risk_score = 95
        elif "phish" in combined_text:
            th_type = ThreatType.PHISHING
            severity = SeverityLevel.HIGH
            risk_score = 85
        elif "botnet" in combined_text or "c2" in combined_text or "command and control" in combined_text:
            th_type = ThreatType.BOTNET
            severity = SeverityLevel.CRITICAL
            risk_score = 90
        elif "trojan" in combined_text:
            th_type = ThreatType.TROJAN
            severity = SeverityLevel.HIGH
            risk_score = 80
        elif "spyware" in combined_text or "stealer" in combined_text:
            th_type = ThreatType.SPYWARE
            severity = SeverityLevel.HIGH
            risk_score = 80
        elif ind_type == IndicatorType.CVE or "exploit" in combined_text or "cve" in combined_text or "vulnerability" in combined_text:
            th_type = ThreatType.EXPLOIT
            severity = SeverityLevel.HIGH
            risk_score = 82
        elif "malware" in combined_text:
            th_type = ThreatType.MALWARE
            severity = SeverityLevel.HIGH
            risk_score = 80
        else:
            th_type = ThreatType.SUSPICIOUS
            severity = SeverityLevel.MEDIUM
            risk_score = 65

        # Genuine country attribution only when provided by pulse metadata
        country_name: Optional[str] = None
        country_code: Optional[str] = None
        targeted = item.get("targeted_countries") or []
        if targeted and isinstance(targeted, list):
            first_c = str(targeted[0]).strip()
            if first_c:
                if len(first_c) == 2 and first_c.isalpha():
                    country_code = first_c.upper()
                    country_name = first_c.upper()
                else:
                    country_name = first_c
                    country_code = COUNTRY_NAME_TO_ISO.get(first_c.lower())

        # Genuine industry attribution only when provided by pulse metadata
        matched_industry: Optional[str] = None
        for raw_ind in item.get("industries") or []:
            low = str(raw_ind).lower()
            if "health" in low or "medic" in low:
                matched_industry = IndustryType.HEALTHCARE.value
                break
            elif "financ" in low or "bank" in low:
                matched_industry = IndustryType.FINANCE.value
                break
            elif "educat" in low or "academic" in low:
                matched_industry = IndustryType.EDUCATION.value
                break
            elif "retail" in low or "commerce" in low:
                matched_industry = IndustryType.RETAIL.value
                break
            elif "tech" in low or "software" in low or "telecomm" in low:
                matched_industry = IndustryType.TECHNOLOGY.value
                break

        first_seen_dt = parse_iso_timestamp(item.get("created")) or datetime.now(timezone.utc)
        last_seen_dt = parse_iso_timestamp(item.get("modified")) or first_seen_dt

        pulse_name = item.get("pulse_name", "OTX Threat")
        pulse_id = str(item.get("pulse_id", ""))
        return NormalizedThreat(
            indicator=indicator_val,
            indicator_type=ind_type,
            threat_type=th_type,
            severity=severity,
            risk_score=risk_score,
            confidence_score=85,
            country=country_name,
            country_code=country_code,
            industry=matched_industry,
            description=f"AlienVault OTX Pulse: {pulse_name}. {item.get('pulse_description', '')}"[:500],
            external_id=pulse_id,
            raw_reference=f"https://otx.alienvault.com/pulse/{pulse_id}" if pulse_id else None,
            first_seen=first_seen_dt,
            last_seen=last_seen_dt,
        )
