from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field


class BrandCreate(BaseModel):
    brand_name: str = Field(..., min_length=1, max_length=255, description="Registered brand or company name")
    domain: str = Field(..., min_length=3, max_length=255, description="Official domain (e.g., abchospital.com)")
    enabled: bool = Field(default=True, description="Enable or disable active brand monitoring")


class BrandUpdate(BaseModel):
    brand_name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    domain: Optional[str] = Field(default=None, min_length=3, max_length=255)
    enabled: Optional[bool] = Field(default=None)


class BrandOut(BaseModel):
    id: int
    user_id: int
    brand_name: str
    domain: str
    enabled: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
