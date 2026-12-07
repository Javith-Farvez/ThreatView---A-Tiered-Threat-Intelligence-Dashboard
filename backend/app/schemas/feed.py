from datetime import datetime
from typing import List, Optional, Literal
from pydantic import BaseModel, ConfigDict


FeedStatusLiteral = Literal["Connected", "Degraded", "Rate Limited", "Failed", "Not Configured"]


class FeedSyncLogOut(BaseModel):
    id: int
    source_id: int
    status: str
    api_status_code: Optional[int] = None
    indicators_collected: int = 0
    fetched_count: int = 0
    created_count: int = 0
    updated_count: int = 0
    duplicate_count: int = 0
    rejected_count: int = 0
    unsupported_count: int = 0
    quality_status: Optional[str] = None
    duration_ms: Optional[int] = None
    error_message: Optional[str] = None
    triggered_by: str
    started_at: datetime
    completed_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class FeedHealthItemOut(BaseModel):
    id: int
    name: str
    source_type: str
    api_url: Optional[str] = None
    enabled: bool
    is_configured: bool
    health_status: FeedStatusLiteral
    connection_status: str
    normalization_quality: Optional[str] = None
    last_sync_at: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    next_scheduled_sync: Optional[datetime] = None
    indicators_collected: int = 0
    last_indicators_collected: int = 0
    last_fetched_count: int = 0
    last_inserted_count: int = 0
    last_updated_count: int = 0
    last_duplicate_count: int = 0
    last_rejected_count: int = 0
    last_unsupported_count: int = 0
    failed_requests_count: int = 0
    last_error: Optional[str] = None
    last_api_status: Optional[int] = None
    last_duration_ms: Optional[int] = None
    recent_logs: List[FeedSyncLogOut] = []

    model_config = ConfigDict(from_attributes=True)


class FeedHealthSummaryOut(BaseModel):
    total_sources: int
    connected_count: int
    degraded_count: int
    rate_limited_count: int
    failed_count: int
    not_configured_count: int
    disabled_count: int
    total_indicators: int
    total_failed_requests: int
    last_sync_at: Optional[datetime] = None
    next_scheduled_sync: Optional[datetime] = None
    scheduler_running: bool
    sync_interval_minutes: int


class FeedHealthListResponse(BaseModel):
    summary: FeedHealthSummaryOut
    sources: List[FeedHealthItemOut]


class FeedSyncLogsPageOut(BaseModel):
    items: List[FeedSyncLogOut]
    total: int
    skip: int
    limit: int

