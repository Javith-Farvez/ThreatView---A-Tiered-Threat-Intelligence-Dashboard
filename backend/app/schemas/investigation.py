from datetime import datetime
from typing import List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


InvestigationStatusLiteral = Literal[
    "Open",
    "In Progress",
    "Under Review",
    "Resolved",
    "Closed",
]

SeverityLiteral = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class AnalystSummaryOut(BaseModel):
    id: int
    name: str
    email: str
    role: str

    model_config = ConfigDict(from_attributes=True)


class LinkedThreatOut(BaseModel):
    id: int
    indicator: str
    indicator_type: str
    threat_type: str
    severity: str
    risk_score: int
    linked_at: datetime


class InvestigationNoteOut(BaseModel):
    id: int
    investigation_id: int
    author_id: Optional[int] = None
    author_name: Optional[str] = None
    content: str
    created_at: datetime


class InvestigationActivityOut(BaseModel):
    id: int
    investigation_id: int
    actor_id: Optional[int] = None
    actor_name: Optional[str] = None
    action: str
    details: str
    created_at: datetime


class InvestigationSummaryOut(BaseModel):
    id: int
    case_number: str
    title: str
    description: Optional[str] = None
    status: str
    severity: str
    created_by_id: Optional[int] = None
    created_by_name: Optional[str] = None
    assigned_to_id: Optional[int] = None
    assigned_analyst_name: Optional[str] = None
    linked_indicators_count: int = 0
    notes_count: int = 0
    created_at: datetime
    updated_at: datetime


class InvestigationDetailOut(InvestigationSummaryOut):
    linked_indicators: List[LinkedThreatOut] = []
    notes: List[InvestigationNoteOut] = []
    activities: List[InvestigationActivityOut] = []


class InvestigationListOut(BaseModel):
    items: List[InvestigationSummaryOut]
    total: int
    open_count: int
    in_progress_count: int
    under_review_count: int
    resolved_count: int
    closed_count: int
    skip: int
    limit: int


class InvestigationCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    description: Optional[str] = Field(None, max_length=5000)
    severity: SeverityLiteral = "HIGH"
    assigned_to_id: Optional[int] = None
    threat_ids: List[int] = Field(default_factory=list)


class InvestigationUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=3, max_length=255)
    description: Optional[str] = Field(None, max_length=5000)
    status: Optional[InvestigationStatusLiteral] = None
    severity: Optional[SeverityLiteral] = None
    assigned_to_id: Optional[int] = None
    unassign: bool = False


class LinkIndicatorsPayload(BaseModel):
    threat_ids: List[int] = Field(..., min_length=1)


class InvestigationNoteCreate(BaseModel):
    content: str = Field(..., min_length=1, max_length=5000)

