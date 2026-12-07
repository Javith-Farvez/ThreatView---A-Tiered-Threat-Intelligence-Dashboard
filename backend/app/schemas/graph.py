from typing import List, Literal, Optional
from pydantic import BaseModel, ConfigDict


NodeTypeLiteral = Literal["IP", "DOMAIN", "URL", "HASH", "EMAIL", "CVE", "CAMPAIGN"]


class GraphNode(BaseModel):
    id: str  # e.g. "ioc:12" or "campaign:LockBit"
    threat_id: Optional[int] = None
    label: str
    node_type: NodeTypeLiteral
    severity: Optional[str] = None
    risk_score: Optional[int] = None
    threat_type: Optional[str] = None
    is_center: bool = False
    evidence_summary: Optional[str] = None


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relationship: str  # e.g. "CO_OCCURRING_INCIDENT", "CAMPAIGN_INDICATOR", "HOSTED_ON_DOMAIN", "RESOLVED_DOMAIN"
    evidence: str
    source_feed: str
    first_observed: Optional[str] = None


class IoCRelationshipGraphOut(BaseModel):
    center_threat_id: int
    nodes: List[GraphNode]
    edges: List[GraphEdge]
    total_nodes: int
    total_edges: int
    evidence_disclaimer: str = (
        "Strict Evidence Enforcement: Relationships displayed are strictly derived from actual "
        "database records (threat feed source pulses, URL host resolution, co-investigation cases, "
        "and documented campaign associations). Zero hypothetical or invented edges."
    )

    model_config = ConfigDict(from_attributes=True)

