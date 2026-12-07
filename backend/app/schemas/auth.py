from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from app.models.domain import UserRole, UserPlan, IndustryType


class UserRegister(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = Field(..., min_length=2, max_length=255, description="Full Name")
    email: EmailStr = Field(..., description="Valid Email Address")
    password: str = Field(..., min_length=8, max_length=128, description="Password (8-128 characters)")
    industry: IndustryType = Field(default=IndustryType.OTHER, description="Industry sector")
    role: Optional[str] = Field(default=None, description="Ignored/rejected if privileged; public registration always assigns USER")
    plan: Optional[str] = Field(default=None, description="Ignored/rejected if privileged; public registration always assigns FREE")


class UserLogin(BaseModel):
    email: EmailStr = Field(..., description="Registered Email Address")
    password: str = Field(..., min_length=1, max_length=128, description="Password")


class UserOut(BaseModel):
    id: int
    name: str
    email: EmailStr
    role: str
    plan: str
    industry: str
    is_active: bool
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class AuditLogOut(BaseModel):
    id: int
    user_id: int | None
    action: str
    details: str | None
    ip_address: str | None
    created_at: datetime

    class Config:
        from_attributes = True
