from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class DashboardSummaryOut(BaseModel):
    total_threats: int = Field(..., description="Total threat indicators stored")
    critical_threats: int = Field(..., description="Count of CRITICAL severity threats")
    high_threats: int = Field(..., description="Count of HIGH severity threats")
    new_threats_today: int = Field(..., description="Threats ingested or updated in the last 24 hours")
    active_sources: int = Field(..., description="Count of enabled threat feed sources")
    last_sync: Optional[datetime] = Field(None, description="Timestamp of most recent feed synchronization")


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
    records: int
    errors: Optional[str] = None


class DashboardSourceHealthOut(BaseModel):
    sources: List[SourceHealthItem]
