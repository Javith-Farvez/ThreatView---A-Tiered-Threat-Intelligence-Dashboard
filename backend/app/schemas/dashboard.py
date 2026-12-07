from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class DataFreshnessInfo(BaseModel):
    last_indicator_at: Optional[datetime] = None
    freshness_status: str = Field("STALE", description="LIVE (<10m), RECENT (<1h), NORMAL (<24h), STALE (>24h)")
    age_seconds: Optional[int] = None


class LastFeedSyncInfo(BaseModel):
    source_name: Optional[str] = None
    sync_at: Optional[datetime] = None
    duration_ms: Optional[int] = None
    indicators_collected: Optional[int] = None
    status: Optional[str] = None


class FeedHealthOverview(BaseModel):
    connected: int = 0
    degraded: int = 0
    rate_limited: int = 0
    failed: int = 0
    not_configured: int = 0
    total_sources: int = 0


class RecentActivityItem(BaseModel):
    id: int
    action: str
    user_name: Optional[str] = None
    details: Optional[str] = None
    status: str
    timestamp: datetime


class DashboardSummaryOut(BaseModel):
    total_threats: int = Field(..., description="Total threat indicators stored")
    critical_threats: int = Field(..., description="Count of CRITICAL severity threats")
    high_threats: int = Field(..., description="Count of HIGH severity threats")
    medium_threats: int = Field(0, description="Count of MEDIUM severity threats")
    low_threats: int = Field(0, description="Count of LOW severity threats")
    new_threats_today: int = Field(..., description="Threats ingested or updated in the last 24 hours")
    active_sources: int = Field(..., description="Count of enabled threat feed sources")
    last_sync: Optional[datetime] = Field(None, description="Timestamp of most recent feed synchronization")
    # Feature 8 Enhanced Dashboard Fields
    data_freshness: DataFreshnessInfo = Field(default_factory=DataFreshnessInfo)
    last_feed_sync: LastFeedSyncInfo = Field(default_factory=LastFeedSyncInfo)
    active_watchlist_count: int = 0
    open_investigations_count: int = 0
    unread_alerts_count: int = 0
    feed_health_summary: FeedHealthOverview = Field(default_factory=FeedHealthOverview)
    recent_security_activities: List[RecentActivityItem] = Field(default_factory=list)



class TrendItemOut(BaseModel):
    date: str = Field(..., description="Date formatted as YYYY-MM-DD")
    threat_type: str = Field(..., description="Threat category")
    count: int = Field(..., description="Daily threat count")


class DashboardTrendsOut(BaseModel):
    period_days: int = Field(..., description="Target historical period (7, 30, 90 days)")
    trends: List[TrendItemOut] = Field(..., description="Daily aggregation trends")


class CountryThreatCount(BaseModel):
    country: str = Field(..., description="Country name")
    country_code: str = Field(..., description="2-letter ISO country code")
    count: int = Field(..., description="Threat count")
    critical_count: int = Field(0, description="Actual CRITICAL threat count in this country")
    top_threat_type: Optional[str] = Field(None, description="Most prevalent threat category in this country")
    percentage: float = Field(..., description="Percentage of total threats")


class DashboardCountriesOut(BaseModel):
    total_tracked: int = Field(..., description="Total threats with country metadata")
    countries: List[CountryThreatCount] = Field(..., description="Country distribution list")


class ThreatTypeDistribution(BaseModel):
    category: str = Field(..., description="Threat category (Ransomware, Phishing, Malware, etc.)")
    count: int = Field(..., description="Total indicator count")
    percentage: float = Field(..., description="Percentage of total threat database")


class DashboardThreatTypesOut(BaseModel):
    total: int = Field(..., description="Total threats cataloged")
    distribution: List[ThreatTypeDistribution] = Field(..., description="Threat category breakdown")


class SourceHealthItem(BaseModel):
    source_id: int
    source: str
    status: str
    last_sync: Optional[datetime] = None
    last_success: Optional[datetime] = None
    records: int
    errors: Optional[str] = None


class DashboardSourceHealthOut(BaseModel):
    sources: List[SourceHealthItem]
