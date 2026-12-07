from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class ThreatSourceOut(BaseModel):
    id: int
    name: str
    source_type: str
    api_url: Optional[str] = None
    enabled: bool
    last_sync_at: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    last_error: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


class ThreatSourceMappingOut(BaseModel):
    id: int
    threat_id: int
    source_id: int
    external_id: Optional[str] = None
    raw_reference: Optional[str] = None
    created_at: datetime
    source: Optional[ThreatSourceOut] = None

    class Config:
        from_attributes = True


class ThreatOut(BaseModel):
    id: int
    indicator: str
    indicator_type: str
    threat_type: str
    severity: str
    risk_score: int
    confidence_score: int
    country: Optional[str] = None
    country_code: Optional[str] = None
    industry: Optional[str] = None
    description: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    is_active: bool
    created_at: datetime
    updated_at: datetime
    mappings: List[ThreatSourceMappingOut] = []

    class Config:
        from_attributes = True


class ThreatPaginatedResponse(BaseModel):
    items: List[ThreatOut]
    total: int
    skip: int
    limit: int
    pages: int


class IngestionReportOut(BaseModel):
    status: str
    results: List[dict]


class ThreatSearchResponseOut(BaseModel):
    found: bool
    query: str
    cleaned_query: str
    detected_type: Optional[str] = None
    is_valid_format: bool = True
    threat: Optional[ThreatOut] = None
    sources: List[str] = []
    message: str


class TimelineEventOut(BaseModel):
    event_type: str
    title: str
    timestamp: datetime
    description: str
    source_name: Optional[str] = None
    old_severity: Optional[str] = None
    new_severity: Optional[str] = None
    category: Optional[str] = None


class RelatedIntelligenceOut(BaseModel):
    same_threat_type: List[ThreatOut] = []
    same_country: List[ThreatOut] = []


class ThreatDetailResponseOut(BaseModel):
    threat: ThreatOut
    sources: List[str]
    threatview_risk_score: dict
    recommendation: str
    timeline: List[TimelineEventOut]
    related_intelligence: RelatedIntelligenceOut


