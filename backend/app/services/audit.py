import logging
import re
from typing import Optional
from sqlalchemy.orm import Session
from app.models.domain import AuditLog

logger = logging.getLogger("threatview.audit")

SECRET_PATTERNS = [
    re.compile(r'(password\s*[:=]\s*)[^\s,;]+', re.IGNORECASE),
    re.compile(r'(secret\s*[:=]\s*)[^\s,;]+', re.IGNORECASE),
    re.compile(r'(api[_-]?key\s*[:=]\s*)[^\s,;]+', re.IGNORECASE),
    re.compile(r'(token\s*[:=]\s*)[^\s,;]+', re.IGNORECASE),
    re.compile(r'(authorization\s*[:=]\s*)[^\s,;]+', re.IGNORECASE),
    re.compile(r'(bearer\s+)[A-Za-z0-9\-._~+/]+=*', re.IGNORECASE),
]


def sanitize_audit_details(details: Optional[str]) -> Optional[str]:
    """
    Sanitizes log details ensuring zero plaintext passwords, tokens, API keys,
    or secret credentials are ever persisted.
    """
    if not details:
        return details
    sanitized = details
    for pattern in SECRET_PATTERNS:
        sanitized = pattern.sub(r'\1[REDACTED]', sanitized)
    if len(sanitized) > 1024:
        sanitized = sanitized[:1021] + "..."
    return sanitized


def create_audit_log(
    db: Session,
    action: str,
    user_id: Optional[int] = None,
    details: Optional[str] = None,
    ip_address: Optional[str] = None,
    status: str = "SUCCESS",
) -> AuditLog:
    """
    Creates and persists an audit log entry in the database.
    Ensures zero sensitive data (passwords, tokens) is logged.
    """
    safe_details = sanitize_audit_details(details)
    audit_entry = AuditLog(
        user_id=user_id,
        action=action,
        details=safe_details,
        ip_address=ip_address,
        status=status.upper(),
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(audit_entry)
    
    logger.info(f"AUDIT_LOG action={action} user_id={user_id} status={status} ip={ip_address}")
    return audit_entry
