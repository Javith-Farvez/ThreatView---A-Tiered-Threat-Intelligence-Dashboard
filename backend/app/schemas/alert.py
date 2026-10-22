from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field
from app.schemas.threat import ThreatOut


class AlertOut(BaseModel):
    id: int
    user_id: int
    threat_id: Optional[int] = None
    alert_type: str
    title: str
    message: str
    severity: str
    is_read: bool
    created_at: datetime
    threat: Optional[ThreatOut] = None

    class Config:
        from_attributes = True


class AlertsListOut(BaseModel):
    items: List[AlertOut]
    total: int
    unread_count: int
    skip: int
    limit: int
