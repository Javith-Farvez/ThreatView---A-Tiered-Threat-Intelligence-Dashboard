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

    # 2. Check Hashes (MD5, SHA1, SHA256)
    if validate_md5(indicator) or validate_sha1(indicator) or validate_sha256(indicator):
        return True, IndicatorType.HASH

    # 3. Check Email Addresses
    if validate_email(indicator):
        return True, IndicatorType.EMAIL

    # 4. Check URLs
    if validate_url(indicator):
        return True, IndicatorType.URL

    # 5. Check Domain Names
    if validate_domain(indicator):
        return True, IndicatorType.DOMAIN

    # Malformed indicator
    return False, None
