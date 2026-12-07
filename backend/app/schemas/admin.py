from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict
from app.models.domain import UserPlan


class AdminDashboardOut(BaseModel):
    total_users: int
    free_users: int
    pro_users: int
    total_threats: int
    threats_today: int
    active_feeds: int
    failed_feeds: int
    last_successful_ingestion: Optional[datetime] = None


class AdminSourceDetailOut(BaseModel):
    id: int
    name: str
    source_type: str
    api_url: Optional[str] = None
    enabled: bool
    status: str
    last_sync: Optional[datetime] = None
    last_success: Optional[datetime] = None
    last_error: Optional[str] = None
    records: int = 0
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SourceStatusUpdate(BaseModel):
    enabled: bool


class UserPlanUpdate(BaseModel):
    plan: UserPlan


class UserStatusUpdate(BaseModel):
    is_active: bool
