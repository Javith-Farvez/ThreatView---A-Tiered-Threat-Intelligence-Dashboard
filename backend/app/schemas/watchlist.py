from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field


class WatchlistCreate(BaseModel):
    indicator: str = Field(..., min_length=1, max_length=255)
    note: Optional[str] = Field(None, max_length=1000)


class WatchlistUpdate(BaseModel):
    note: Optional[str] = Field(None, max_length=1000)


class WatchlistItemOut(BaseModel):
    id: int
    user_id: int
    indicator: str
    indicator_type: str
    note: Optional[str] = None
    threat_id: Optional[int] = None
    threat_status: str  # "Active Threat" | "Inactive Threat" | "Monitoring"
    severity: Optional[str] = None
    risk_score: Optional[int] = None
    threat_type: Optional[str] = None
    last_seen: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class WatchlistPageOut(BaseModel):
    items: List[WatchlistItemOut]
    total: int
    active_threats_count: int
    monitoring_count: int
    skip: int
    limit: int

