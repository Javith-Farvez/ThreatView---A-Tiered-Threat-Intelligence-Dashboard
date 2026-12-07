import re
import ipaddress
from urllib.parse import urlparse
from typing import Tuple, Optional
from app.models.domain import IndicatorType

# Regex patterns
DOMAIN_REGEX = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$'
)
EMAIL_REGEX = re.compile(
    r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
)
MD5_REGEX = re.compile(r'^[a-fA-F0-9]{32}$')
SHA1_REGEX = re.compile(r'^[a-fA-F0-9]{40}$')
SHA256_REGEX = re.compile(r'^[a-fA-F0-9]{64}$')
SHA512_REGEX = re.compile(r'^[a-fA-F0-9]{128}$')
CVE_REGEX = re.compile(r'^CVE-(?:1999|2\d{3})-\d{4,}$', re.IGNORECASE)


def clean_defanged_indicator(indicator: str) -> str:
    """
    Removes common defanging mechanisms used in security feeds.
    Examples:
    - 198[.]51[.]100[.]42 -> 198.51.100.42
    - hXXp://malware.com -> http://malware.com
    - hxxtp://phish.top -> http://phish.top
    """
    if not indicator:
        return ""
    
    cleaned = indicator.strip()
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    cleaned = cleaned.replace("[:]", ":").replace("(command)", "")
    
    # Fix defanged URL protocols
    if cleaned.lower().startswith("hxxp://"):
        cleaned = "http://" + cleaned[7:]
    elif cleaned.lower().startswith("hxxps://"):
        cleaned = "https://" + cleaned[8:]
    elif cleaned.lower().startswith("h**p://"):
        cleaned = "http://" + cleaned[7:]
    elif cleaned.lower().startswith("h**ps://"):
        cleaned = "https://" + cleaned[8:]

    return cleaned


def validate_ipv4(indicator: str) -> bool:
    try:
        obj = ipaddress.IPv4Address(indicator)
        return not (obj.is_loopback or obj.is_unspecified or obj.is_multicast)
    except ValueError:
        return False


def validate_ipv6(indicator: str) -> bool:
    try:
        obj = ipaddress.IPv6Address(indicator)
        return not (obj.is_loopback or obj.is_unspecified or obj.is_multicast)
    except ValueError:
        return False


def validate_domain(indicator: str) -> bool:
    if not indicator or len(indicator) > 253:
        return False
    return bool(DOMAIN_REGEX.match(indicator))


def validate_url(indicator: str) -> bool:
    if not indicator or len(indicator) > 2048:
        return False
    try:
        parsed = urlparse(indicator)
        return bool(parsed.scheme in ['http', 'https'] and parsed.netloc)
    except Exception:
        return False


def validate_md5(indicator: str) -> bool:
    return bool(MD5_REGEX.match(indicator))


def validate_sha1(indicator: str) -> bool:
    return bool(SHA1_REGEX.match(indicator))


def validate_sha256(indicator: str) -> bool:
    return bool(SHA256_REGEX.match(indicator))


def validate_sha512(indicator: str) -> bool:
    return bool(SHA512_REGEX.match(indicator))


def validate_cve(indicator: str) -> bool:
    if not indicator or len(indicator) > 32:
        return False
    return bool(CVE_REGEX.match(indicator))


def validate_email(indicator: str) -> bool:
    if not indicator or len(indicator) > 254:
        return False
    return bool(EMAIL_REGEX.match(indicator))


def detect_indicator_type(raw_indicator: str) -> Tuple[bool, Optional[IndicatorType]]:
    """
    Validates an indicator value and returns (is_valid, detected_indicator_type).
    Returns (False, None) if the indicator is malformed or invalid.
    """
    indicator = clean_defanged_indicator(raw_indicator)
    if not indicator:
        return False, None

    # 1. Check IP Addresses
    if validate_ipv4(indicator) or validate_ipv6(indicator):
        return True, IndicatorType.IP

    # 2. Check Hashes (MD5, SHA1, SHA256, SHA512)
    if (
        validate_md5(indicator)
        or validate_sha1(indicator)
        or validate_sha256(indicator)
        or validate_sha512(indicator)
    ):
        return True, IndicatorType.HASH

    # 3. Check CVE Identifiers
    if validate_cve(indicator):
        return True, IndicatorType.CVE

    # 4. Check Email Addresses
    if validate_email(indicator):
        return True, IndicatorType.EMAIL

    # 5. Check URLs
    if validate_url(indicator):
        return True, IndicatorType.URL

    # 6. Check Domain Names
    if validate_domain(indicator):
        return True, IndicatorType.DOMAIN

    # Malformed indicator
    return False, None


def extract_domain_from_url(url: str) -> Optional[str]:
    """
    Extracts the host domain name from a URL, stripping credentials, ports, and defanging.
    Returns None if the host is an IP address or malformed.
    """
    cleaned = clean_defanged_indicator(url)
    try:
        parsed = urlparse(cleaned)
        netloc = parsed.netloc or ""
        # Strip user:pass@ if present
        if "@" in netloc:
            netloc = netloc.split("@")[-1]
        # Strip port if present
        if ":" in netloc:
            netloc = netloc.split(":")[0]
        netloc = netloc.strip().lower()
        if netloc and validate_domain(netloc):
            return netloc
        return None
    except Exception:
        return None

