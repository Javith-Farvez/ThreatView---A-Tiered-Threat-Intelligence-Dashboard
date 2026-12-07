from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict


class AuditLogItemOut(BaseModel):
    id: int
    user_id: Optional[int] = None
    user_name: Optional[str] = None
    user_email: Optional[str] = None
    user_role: Optional[str] = None
    action: str
    details: Optional[str] = None
    ip_address: Optional[str] = None
    status: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuditLogPageOut(BaseModel):
    items: List[AuditLogItemOut]
    total: int
    success_count: int
    failure_count: int
    unique_actions: List[str]
    skip: int
    limit: int

