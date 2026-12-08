from datetime import datetime, timezone
from enum import Enum
from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, Text, Index, UniqueConstraint
from sqlalchemy.orm import relationship
from app.database.session import Base


class UserRole(str, Enum):
    ADMIN = "ADMIN"
    USER = "USER"


class UserPlan(str, Enum):
    FREE = "FREE"
    PRO = "PRO"


class IndustryType(str, Enum):
    HEALTHCARE = "Healthcare"
    FINANCE = "Finance"
    EDUCATION = "Education"
    RETAIL = "Retail"
    TECHNOLOGY = "Technology"
    OTHER = "Other"


class IndicatorType(str, Enum):
    IP = "IP"
    DOMAIN = "DOMAIN"
    URL = "URL"
    HASH = "HASH"
    EMAIL = "EMAIL"
    CVE = "CVE"


class ThreatType(str, Enum):
    MALWARE = "MALWARE"
    RANSOMWARE = "RANSOMWARE"
    PHISHING = "PHISHING"
    BOTNET = "BOTNET"
    TROJAN = "TROJAN"
    SPYWARE = "SPYWARE"
    EXPLOIT = "EXPLOIT"
    SUSPICIOUS = "SUSPICIOUS"


class SeverityLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FeedHealthStatus(str, Enum):
    CONNECTED = "Connected"
    DEGRADED = "Degraded"
    RATE_LIMITED = "Rate Limited"
    FAILED = "Failed"
    NOT_CONFIGURED = "Not Configured"


class InvestigationStatus(str, Enum):
    OPEN = "Open"
    IN_PROGRESS = "In Progress"
    UNDER_REVIEW = "Under Review"
    RESOLVED = "Resolved"
    CLOSED = "Closed"


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(50), default=UserRole.USER.value, nullable=False, index=True)
    plan = Column(String(50), default=UserPlan.FREE.value, nullable=False, index=True)
    industry = Column(String(100), default=IndustryType.OTHER.value, nullable=False, index=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)

    alerts = relationship("Alert", back_populates="user", cascade="all, delete-orphan")
    brands = relationship("Brand", back_populates="user", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="user")
    watchlist_items = relationship("WatchlistItem", back_populates="user", cascade="all, delete-orphan")
    alert_rules = relationship("AlertRule", back_populates="user", cascade="all, delete-orphan")


class ThreatSource(Base):
    __tablename__ = "threat_sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, nullable=False)
    source_type = Column(String(100), default="API", nullable=False)
    api_url = Column(String(512), nullable=True)
    enabled = Column(Boolean, default=True, nullable=False)
    last_sync_at = Column(DateTime(timezone=True), nullable=True)
    last_success_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    last_api_status = Column(Integer, nullable=True)
    last_duration_ms = Column(Integer, nullable=True)
    failed_requests_count = Column(Integer, default=0, nullable=False)
    last_indicators_collected = Column(Integer, default=0, nullable=False)
    last_quality_status = Column(String(64), nullable=True)
    last_fetched_count = Column(Integer, default=0, nullable=False)
    last_inserted_count = Column(Integer, default=0, nullable=False)
    last_updated_count = Column(Integer, default=0, nullable=False)
    last_duplicate_count = Column(Integer, default=0, nullable=False)
    last_rejected_count = Column(Integer, default=0, nullable=False)
    last_unsupported_count = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    mappings = relationship("ThreatSourceMapping", back_populates="source", cascade="all, delete-orphan")
    sync_logs = relationship("FeedSyncLog", back_populates="source", cascade="all, delete-orphan")


class FeedSyncLog(Base):
    __tablename__ = "feed_sync_logs"

    id = Column(Integer, primary_key=True, index=True)
    source_id = Column(Integer, ForeignKey("threat_sources.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(50), nullable=False, index=True)  # Healthy, Degraded, Failed, Not Configured, Disabled
    api_status_code = Column(Integer, nullable=True)
    indicators_collected = Column(Integer, default=0, nullable=False)
    fetched_count = Column(Integer, default=0, nullable=False)
    created_count = Column(Integer, default=0, nullable=False)
    updated_count = Column(Integer, default=0, nullable=False)
    duplicate_count = Column(Integer, default=0, nullable=False)
    rejected_count = Column(Integer, default=0, nullable=False)
    unsupported_count = Column(Integer, default=0, nullable=False)
    quality_status = Column(String(64), nullable=True)
    duration_ms = Column(Integer, nullable=True)
    error_message = Column(Text, nullable=True)
    triggered_by = Column(String(100), default="scheduler", nullable=False)
    started_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    source = relationship("ThreatSource", back_populates="sync_logs")


class Threat(Base):
    __tablename__ = "threats"

    id = Column(Integer, primary_key=True, index=True)
    indicator = Column(String(2048), unique=True, index=True, nullable=False)
    indicator_type = Column(String(50), index=True, nullable=False, default=IndicatorType.IP.value)
    threat_type = Column(String(50), index=True, nullable=False, default=ThreatType.SUSPICIOUS.value)
    severity = Column(String(50), index=True, nullable=False, default=SeverityLevel.MEDIUM.value)
    risk_score = Column(Integer, index=True, default=50, nullable=False)
    confidence_score = Column(Integer, default=70, nullable=False)
    country = Column(String(100), nullable=True)
    country_code = Column(String(10), index=True, nullable=True)
    industry = Column(String(100), index=True, nullable=True)
    description = Column(Text, nullable=True)
    first_seen = Column(DateTime(timezone=True), index=True, default=lambda: datetime.now(timezone.utc), nullable=True)
    last_seen = Column(DateTime(timezone=True), index=True, default=lambda: datetime.now(timezone.utc), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), index=True, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)

    mappings = relationship("ThreatSourceMapping", back_populates="threat", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="threat")
    events = relationship("ThreatEvent", back_populates="threat", cascade="all, delete-orphan")


class ThreatEvent(Base):
    __tablename__ = "threat_events"

    id = Column(Integer, primary_key=True, index=True)
    threat_id = Column(Integer, ForeignKey("threats.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(60), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    source_name = Column(String(255), nullable=True)
    old_severity = Column(String(50), nullable=True)
    new_severity = Column(String(50), nullable=True)
    occurred_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    threat = relationship("Threat", back_populates="events")


class ThreatSourceMapping(Base):
    __tablename__ = "threat_source_mappings"

    id = Column(Integer, primary_key=True, index=True)
    threat_id = Column(Integer, ForeignKey("threats.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id = Column(Integer, ForeignKey("threat_sources.id", ondelete="CASCADE"), nullable=False, index=True)
    external_id = Column(String(255), nullable=True)
    raw_reference = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    threat = relationship("Threat", back_populates="mappings")
    source = relationship("ThreatSource", back_populates="mappings")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    threat_id = Column(Integer, ForeignKey("threats.id", ondelete="SET NULL"), nullable=True, index=True)
    rule_id = Column(Integer, ForeignKey("alert_rules.id", ondelete="SET NULL"), nullable=True, index=True)
    alert_type = Column(String(100), default="CRITICAL_THREAT", nullable=False, index=True)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(50), default="HIGH", nullable=False)
    is_read = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    user = relationship("User", back_populates="alerts")
    threat = relationship("Threat", back_populates="alerts")
    rule = relationship("AlertRule", back_populates="triggered_alerts")


class Brand(Base):
    __tablename__ = "brands"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    brand_name = Column(String(255), nullable=False)
    domain = Column(String(255), nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    user = relationship("User", back_populates="brands")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(100), nullable=False, index=True)
    details = Column(String(1024), nullable=True)
    ip_address = Column(String(50), nullable=True)
    status = Column(String(50), default="SUCCESS", nullable=False, index=True)  # SUCCESS, FAILURE, ERROR
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)

    user = relationship("User", back_populates="audit_logs")


class WatchlistItem(Base):
    __tablename__ = "watchlist_items"
    __table_args__ = (
        UniqueConstraint("user_id", "indicator", name="uq_watchlist_user_indicator"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    indicator = Column(String(2048), nullable=False, index=True)
    indicator_type = Column(String(50), nullable=False, index=True)
    note = Column(Text, nullable=True)
    threat_id = Column(Integer, ForeignKey("threats.id", ondelete="SET NULL"), nullable=True, index=True)
    last_known_severity = Column(String(50), nullable=True)
    last_known_status = Column(String(50), default="MONITORING", nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)

    user = relationship("User", back_populates="watchlist_items")
    threat = relationship("Threat")


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    condition_type = Column(String(60), nullable=False, index=True)
    severity = Column(String(50), nullable=True)
    threat_type = Column(String(50), nullable=True)
    min_sources = Column(Integer, default=2, nullable=False)
    notification_preference = Column(String(50), default="IN_APP_AND_EMAIL", nullable=False)
    enabled = Column(Boolean, default=True, nullable=False, index=True)
    last_triggered_at = Column(DateTime(timezone=True), nullable=True)
    trigger_count = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)

    user = relationship("User", back_populates="alert_rules")
    triggered_alerts = relationship("Alert", back_populates="rule")


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)
    case_number = Column(String(50), unique=True, nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(50), default=InvestigationStatus.OPEN.value, nullable=False, index=True)
    severity = Column(String(50), default=SeverityLevel.HIGH.value, nullable=False)
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    assigned_to_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)

    created_by = relationship("User", foreign_keys=[created_by_id])
    assigned_to = relationship("User", foreign_keys=[assigned_to_id])
    indicator_links = relationship("InvestigationIndicator", back_populates="investigation", cascade="all, delete-orphan")
    notes = relationship("InvestigationNote", back_populates="investigation", cascade="all, delete-orphan", order_by="InvestigationNote.created_at.desc()")
    activities = relationship("InvestigationActivity", back_populates="investigation", cascade="all, delete-orphan", order_by="InvestigationActivity.created_at.desc()")


class InvestigationIndicator(Base):
    __tablename__ = "investigation_indicators"
    __table_args__ = (
        UniqueConstraint("investigation_id", "threat_id", name="uq_investigation_threat"),
    )

    id = Column(Integer, primary_key=True, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    threat_id = Column(Integer, ForeignKey("threats.id", ondelete="CASCADE"), nullable=False, index=True)
    added_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    investigation = relationship("Investigation", back_populates="indicator_links")
    threat = relationship("Threat")
    added_by = relationship("User", foreign_keys=[added_by_id])


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id = Column(Integer, primary_key=True, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    author_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    investigation = relationship("Investigation", back_populates="notes")
    author = relationship("User", foreign_keys=[author_id])


class InvestigationActivity(Base):
    __tablename__ = "investigation_activities"

    id = Column(Integer, primary_key=True, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(100), nullable=False, index=True)
    details = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    investigation = relationship("Investigation", back_populates="activities")
    actor = relationship("User", foreign_keys=[actor_id])


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    id = Column(Integer, primary_key=True, index=True)
    jti = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    revoked_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class DistributedSyncLock(Base):
    __tablename__ = "distributed_sync_locks"

    lock_key = Column(String(100), primary_key=True)
    owner_id = Column(String(128), nullable=False)
    acquired_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)


class SchedulerHeartbeat(Base):
    __tablename__ = "scheduler_heartbeats"

    worker_id = Column(String(128), primary_key=True)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=False, index=True)
    interval_minutes = Column(Integer, nullable=False, default=60)
    status = Column(String(50), nullable=False, default="running")
