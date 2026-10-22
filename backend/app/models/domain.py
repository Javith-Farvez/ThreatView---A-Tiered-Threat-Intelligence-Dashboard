from datetime import datetime, timezone
from enum import Enum
from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, Text, Index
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
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    mappings = relationship("ThreatSourceMapping", back_populates="source", cascade="all, delete-orphan")


class Threat(Base):
    __tablename__ = "threats"

    id = Column(Integer, primary_key=True, index=True)
    indicator = Column(String(255), unique=True, index=True, nullable=False)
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
    alert_type = Column(String(100), default="CRITICAL_THREAT", nullable=False, index=True)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(50), default="HIGH", nullable=False)
    is_read = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    user = relationship("User", back_populates="alerts")
    threat = relationship("Threat", back_populates="alerts")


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
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)

    user = relationship("User", back_populates="audit_logs")
