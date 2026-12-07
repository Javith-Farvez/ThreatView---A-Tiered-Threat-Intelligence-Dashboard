import re
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse
from sqlalchemy.orm import Session, joinedload

from app.models.domain import (
    Investigation,
    InvestigationIndicator,
    Threat,
    ThreatSourceMapping,
)
from app.normalization.validators import extract_domain_from_url
from app.schemas.graph import GraphEdge, GraphNode, IoCRelationshipGraphOut

# Known campaign keywords documented in real threat feed pulses / descriptions
CAMPAIGN_PATTERNS = [
    (re.compile(r'\b(lockbit(?:\s*3\.0)?)\b', re.IGNORECASE), "LockBit Ransomware Campaign"),
    (re.compile(r'\b(cobalt\s*strike)\b', re.IGNORECASE), "Cobalt Strike C2 Campaign"),
    (re.compile(r'\b(blackcat|alphv)\b', re.IGNORECASE), "ALPHV/BlackCat Campaign"),
    (re.compile(r'\b(qakbot|qbot)\b', re.IGNORECASE), "Qakbot Distribution Campaign"),
    (re.compile(r'\b(emotet)\b', re.IGNORECASE), "Emotet Botnet Campaign"),
    (re.compile(r'\b(icedid)\b', re.IGNORECASE), "IcedID Banking Trojan Campaign"),
    (re.compile(r'\b(redline)\b', re.IGNORECASE), "RedLine Stealer Campaign"),
]


def _detect_documented_campaign(threat: Threat) -> Optional[str]:
    """
    Extracts a campaign association ONLY if documented in the threat's actual
    description or feed mapping external reference. Never invents campaigns.
    """
    texts = [threat.description or ""]
    for m in threat.mappings or []:
        if m.raw_reference:
            texts.append(m.raw_reference)
        if m.external_id:
            texts.append(m.external_id)

    combined = " ".join(texts)
    for pattern, name in CAMPAIGN_PATTERNS:
        if pattern.search(combined):
            return name
    return None


def build_ioc_relationship_graph(db: Session, threat: Threat) -> IoCRelationshipGraphOut:
    """
    Builds an interactive relationship graph strictly derived from actual database records.
    Never invents relationships.
    Evidence sources:
    1. Threat indicator itself (center node)
    2. URL -> Domain containment (host extracted via RFC URL parsing)
    3. Documented Threat Campaign (only when evidenced in source descriptions/references)
    4. Threat Feed Shared External Pulse/ID (multi-indicator pulse correlation)
    5. Incident Investigation Co-occurrence (indicators linked to the same active SOC case)
    """
    nodes: Dict[str, GraphNode] = {}
    edges: List[GraphEdge] = []
    seen_edges: Set[str] = set()

    center_node_id = f"ioc:{threat.id}"
    nodes[center_node_id] = GraphNode(
        id=center_node_id,
        threat_id=threat.id,
        label=threat.indicator,
        node_type=threat.indicator_type,  # type: ignore[arg-type]
        severity=threat.severity,
        risk_score=threat.risk_score,
        threat_type=threat.threat_type,
        is_center=True,
        evidence_summary="Primary Investigated Indicator",
    )

    primary_source = (
        threat.mappings[0].source.name
        if threat.mappings and threat.mappings[0].source
        else "Threat Intelligence Feed"
    )

    # -------------------------------------------------------------
    # 1. URL -> Domain relationship (RFC Host containment)
    # -------------------------------------------------------------
    if threat.indicator_type == "URL":
        extracted_domain = extract_domain_from_url(threat.indicator)
        if extracted_domain:
            domain_threat = (
                db.query(Threat)
                .filter(Threat.indicator == extracted_domain.lower())
                .first()
            )
            target_id = f"ioc:{domain_threat.id}" if domain_threat else f"dom:{extracted_domain.lower()}"
            if target_id not in nodes:
                nodes[target_id] = GraphNode(
                    id=target_id,
                    threat_id=domain_threat.id if domain_threat else None,
                    label=extracted_domain.lower(),
                    node_type="DOMAIN",
                    severity=domain_threat.severity if domain_threat else threat.severity,
                    risk_score=domain_threat.risk_score if domain_threat else threat.risk_score,
                    threat_type=domain_threat.threat_type if domain_threat else "SUSPICIOUS",
                    is_center=False,
                    evidence_summary=f"Host domain parsed directly from URL '{threat.indicator}'.",
                )
            edge_key = f"{center_node_id}->{target_id}"
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                edges.append(
                    GraphEdge(
                        id=f"edge:{len(edges)+1}",
                        source=center_node_id,
                        target=target_id,
                        relationship="HOSTED_ON_DOMAIN",
                        evidence=f"URL host resolved to domain '{extracted_domain.lower()}'.",
                        source_feed=primary_source,
                    )
                )

    # If the center threat is a DOMAIN, check if any URLs in the database resolve to it
    if threat.indicator_type == "DOMAIN":
        child_urls = (
            db.query(Threat)
            .filter(
                Threat.indicator_type == "URL",
                Threat.indicator.ilike(f"%{threat.indicator}%"),
                Threat.id != threat.id,
            )
            .limit(4)
            .all()
        )
        for u in child_urls:
            dom = extract_domain_from_url(u.indicator)
            if dom and dom.lower() == threat.indicator.lower():
                node_id = f"ioc:{u.id}"
                if node_id not in nodes:
                    nodes[node_id] = GraphNode(
                        id=node_id,
                        threat_id=u.id,
                        label=u.indicator,
                        node_type="URL",
                        severity=u.severity,
                        risk_score=u.risk_score,
                        threat_type=u.threat_type,
                        is_center=False,
                        evidence_summary=f"URL hosts on domain '{threat.indicator}'.",
                    )
                edge_key = f"{center_node_id}->{node_id}"
                if edge_key not in seen_edges:
                    seen_edges.add(edge_key)
                    edges.append(
                        GraphEdge(
                            id=f"edge:{len(edges)+1}",
                            source=center_node_id,
                            target=node_id,
                            relationship="HOSTS_MALICIOUS_URL",
                            evidence=f"Active malicious URL hosted on '{threat.indicator}'.",
                            source_feed=primary_source,
                        )
                    )

    # -------------------------------------------------------------
    # 2. Documented Threat Campaign (evidence-backed only)
    # -------------------------------------------------------------
    campaign_name = _detect_documented_campaign(threat)
    if campaign_name:
        camp_id = f"campaign:{campaign_name.replace(' ', '_')}"
        if camp_id not in nodes:
            nodes[camp_id] = GraphNode(
                id=camp_id,
                label=campaign_name,
                node_type="CAMPAIGN",
                severity="CRITICAL",
                risk_score=95,
                threat_type="CAMPAIGN",
                is_center=False,
                evidence_summary="Campaign association documented in source feed threat pulse description.",
            )
        edge_key = f"{center_node_id}->{camp_id}"
        if edge_key not in seen_edges:
            seen_edges.add(edge_key)
            edges.append(
                GraphEdge(
                    id=f"edge:{len(edges)+1}",
                    source=center_node_id,
                    target=camp_id,
                    relationship="ATTRIBUTED_CAMPAIGN",
                    evidence=f"Explicitly documented in {primary_source} threat pulse records.",
                    source_feed=primary_source,
                )
            )

        # Correlate other indicators documented under the same campaign
        co_campaign_threats = (
            db.query(Threat)
            .filter(Threat.id != threat.id)
            .order_by(Threat.last_seen.desc())
            .limit(10)
            .all()
        )
        for other in co_campaign_threats:
            if _detect_documented_campaign(other) == campaign_name:
                o_node_id = f"ioc:{other.id}"
                if o_node_id not in nodes:
                    nodes[o_node_id] = GraphNode(
                        id=o_node_id,
                        threat_id=other.id,
                        label=other.indicator,
                        node_type=other.indicator_type,  # type: ignore[arg-type]
                        severity=other.severity,
                        risk_score=other.risk_score,
                        threat_type=other.threat_type,
                        is_center=False,
                        evidence_summary=f"Co-attributed to {campaign_name} in feed documentation.",
                    )
                e_key = f"{camp_id}->{o_node_id}"
                if e_key not in seen_edges:
                    seen_edges.add(e_key)
                    edges.append(
                        GraphEdge(
                            id=f"edge:{len(edges)+1}",
                            source=camp_id,
                            target=o_node_id,
                            relationship="CAMPAIGN_INDICATOR",
                            evidence=f"Corroborated as infrastructure in {campaign_name}.",
                            source_feed=primary_source,
                        )
                    )

    # -------------------------------------------------------------
    # 3. Feed Source Shared Pulse External ID
    # -------------------------------------------------------------
    for mapping in threat.mappings or []:
        if mapping.external_id and mapping.external_id.strip():
            ext_id = mapping.external_id.strip()
            co_mapped = (
                db.query(ThreatSourceMapping)
                .options(joinedload(ThreatSourceMapping.threat), joinedload(ThreatSourceMapping.source))
                .filter(
                    ThreatSourceMapping.source_id == mapping.source_id,
                    ThreatSourceMapping.external_id == ext_id,
                    ThreatSourceMapping.threat_id != threat.id,
                )
                .limit(5)
                .all()
            )
            for cm in co_mapped:
                if cm.threat:
                    t_other = cm.threat
                    o_id = f"ioc:{t_other.id}"
                    if o_id not in nodes:
                        nodes[o_id] = GraphNode(
                            id=o_id,
                            threat_id=t_other.id,
                            label=t_other.indicator,
                            node_type=t_other.indicator_type,  # type: ignore[arg-type]
                            severity=t_other.severity,
                            risk_score=t_other.risk_score,
                            threat_type=t_other.threat_type,
                            is_center=False,
                            evidence_summary=f"Reported together in pulse #{ext_id} by {mapping.source.name if mapping.source else 'feed'}.",
                        )
                    edge_key = f"{center_node_id}->{o_id}"
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        edges.append(
                            GraphEdge(
                                id=f"edge:{len(edges)+1}",
                                source=center_node_id,
                                target=o_id,
                                relationship="SHARED_FEED_PULSE",
                                evidence=f"Both indicators published in pulse #{ext_id} by {mapping.source.name if mapping.source else 'feed'}.",
                                source_feed=mapping.source.name if mapping.source else primary_source,
                            )
                        )

    # -------------------------------------------------------------
    # 4. Co-investigation Case Relationships
    # -------------------------------------------------------------
    linked_investigations = (
        db.query(Investigation)
        .join(InvestigationIndicator, InvestigationIndicator.investigation_id == Investigation.id)
        .filter(InvestigationIndicator.threat_id == threat.id)
        .all()
    )
    for inv in linked_investigations:
        co_indicators = (
            db.query(InvestigationIndicator)
            .options(joinedload(InvestigationIndicator.threat))
            .filter(
                InvestigationIndicator.investigation_id == inv.id,
                InvestigationIndicator.threat_id != threat.id,
            )
            .all()
        )
        for ci in co_indicators:
            if ci.threat:
                t_inv = ci.threat
                node_id = f"ioc:{t_inv.id}"
                if node_id not in nodes:
                    nodes[node_id] = GraphNode(
                        id=node_id,
                        threat_id=t_inv.id,
                        label=t_inv.indicator,
                        node_type=t_inv.indicator_type,  # type: ignore[arg-type]
                        severity=t_inv.severity,
                        risk_score=t_inv.risk_score,
                        threat_type=t_inv.threat_type,
                        is_center=False,
                        evidence_summary=f"Co-linked in SOC case {inv.case_number} ('{inv.title}').",
                    )
                edge_key = f"{center_node_id}->{node_id}"
                if edge_key not in seen_edges:
                    seen_edges.add(edge_key)
                    edges.append(
                        GraphEdge(
                            id=f"edge:{len(edges)+1}",
                            source=center_node_id,
                            target=node_id,
                            relationship="CO_OCCURRING_INCIDENT",
                            evidence=f"Jointly investigated in {inv.case_number} ('{inv.title}').",
                            source_feed="SOC Investigation Correlation",
                        )
                    )

    return IoCRelationshipGraphOut(
        center_threat_id=threat.id,
        nodes=list(nodes.values()),
        edges=edges,
        total_nodes=len(nodes),
        total_edges=len(edges),
    )

