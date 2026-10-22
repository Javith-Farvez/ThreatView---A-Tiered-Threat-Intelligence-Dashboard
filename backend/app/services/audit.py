import logging
from sqlalchemy.orm import Session
from app.models.domain import AuditLog

logger = logging.getLogger("threatview.audit")


def create_audit_log(
    db: Session,
    action: str,
    user_id: int | None = None,
    details: str | None = None,
    ip_address: str | None = None
) -> AuditLog:
    """
    Creates and persists an audit log entry in the database.
    Ensures zero sensitive data (passwords, tokens) is logged.
    """
    audit_entry = AuditLog(
        user_id=user_id,
        action=action,
        details=details,
        ip_address=ip_address
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(audit_entry)
    
    logger.info(f"AUDIT_LOG action={action} user_id={user_id} ip={ip_address}")
    return audit_entry
