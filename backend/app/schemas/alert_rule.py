from datetime import datetime
from typing import List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


ConditionTypeLiteral = Literal[
    "SEVERITY_MATCH",
    "THREAT_TYPE_MATCH",
    "MULTIPLE_SOURCES",
    "INDUSTRY_MATCH",
    "BRAND_IMPERSONATION",
]

NotificationPrefLiteral = Literal["IN_APP", "EMAIL", "IN_APP_AND_EMAIL"]


class AlertRuleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    description: Optional[str] = Field(None, max_length=1000)
    condition_type: ConditionTypeLiteral
    severity: Optional[str] = Field(None, max_length=50)
    threat_type: Optional[str] = Field(None, max_length=50)
    min_sources: int = Field(2, ge=2, le=20)
    notification_preference: NotificationPrefLiteral = "IN_APP_AND_EMAIL"
    enabled: bool = True


class AlertRuleUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=255)
    description: Optional[str] = Field(None, max_length=1000)
    condition_type: Optional[ConditionTypeLiteral] = None
    severity: Optional[str] = Field(None, max_length=50)
    threat_type: Optional[str] = Field(None, max_length=50)
    min_sources: Optional[int] = Field(None, ge=2, le=20)
    notification_preference: Optional[NotificationPrefLiteral] = None
    enabled: Optional[bool] = None


class AlertRuleOut(BaseModel):
    id: int
    user_id: int
    name: str
    description: Optional[str] = None
    condition_type: str
    severity: Optional[str] = None
    threat_type: Optional[str] = None
    min_sources: int
    notification_preference: str
    enabled: bool
    last_triggered_at: Optional[datetime] = None
    trigger_count: int
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AlertRuleListOut(BaseModel):
    items: List[AlertRuleOut]
    total: int
    skip: int
    limit: int


class AlertRuleHistoryItemOut(BaseModel):
    id: int
    rule_id: Optional[int] = None
    rule_name: Optional[str] = None
    threat_id: Optional[int] = None
    indicator: Optional[str] = None
    alert_type: str
    title: str
    message: str
    severity: str
    is_read: bool
    created_at: datetime


class AlertRuleHistoryPageOut(BaseModel):
    items: List[AlertRuleHistoryItemOut]
    total: int
    skip: int
    limit: int

