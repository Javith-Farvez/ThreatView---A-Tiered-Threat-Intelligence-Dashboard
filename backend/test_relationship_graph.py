"""
THREATVIEW - IOC RELATIONSHIP GRAPH TEST SUITE
Tests backend APIs, graph node generation, edge resolution, and strict evidence enforcement:
- Authentication requirement (401 without token)
- 404 for nonexistent indicator
- Center node generation and disclaimer verification
- URL -> Domain containment resolution (HOSTED_ON_DOMAIN)
- Domain -> URL reverse lookup (HOSTS_MALICIOUS_URL)
- Evidence-backed Campaign detection (ATTRIBUTED_CAMPAIGN, CAMPAIGN_INDICATOR)
- Zero invented campaigns rule
- Feed source shared pulse correlation (SHARED_FEED_PULSE)
- SOC Investigation co-occurrence linking (CO_OCCURRING_INCIDENT)
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from datetime import datetime, timezone
from fastapi.testclient import TestClient
from app.main import app
from app.database.session import SessionLocal
from app.models.domain import (
    User,
    UserRole,
    UserPlan,
    IndustryType,
    Threat,
    ThreatSource,
    ThreatSourceMapping,
    Investigation,
    InvestigationIndicator,
)
from app.core.security import create_access_token, hash_password

client = TestClient(app)
passed = 0
failed = 0


def record_pass(name: str):
    global passed
    passed += 1
    print(f"  [PASS] {name}")


def record_fail(name: str, reason: str):
    global failed
    failed += 1
    print(f"  [FAIL] {name} - {reason}")


def run_tests():
    print("=================================================================")
    print("THREATVIEW - IOC RELATIONSHIP GRAPH VERIFICATION")
    print("=================================================================")

    ts = int(time.time())
    with SessionLocal() as db:
        analyst = User(
            name="SOC Graph Analyst",
            email=f"graph_analyst_{ts}@threatview.io",
            password_hash=hash_password("AnalystPass123!"),
            role=UserRole.USER.value,
            plan=UserPlan.PRO.value,
            industry=IndustryType.TECHNOLOGY.value,
            is_active=True,
        )
        db.add(analyst)
        db.commit()
        db.refresh(analyst)

        feed = ThreatSource(
            name=f"AlienVault OTX {ts}",
            source_type="API",
            api_url="https://otx.alienvault.com",
            enabled=True,
        )
        db.add(feed)
        db.commit()
        db.refresh(feed)

        analyst_id = analyst.id
        feed_id = feed.id

    token = create_access_token(analyst_id)
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Unauthenticated request
    r = client.get("/api/threats/1/graph")
    if r.status_code == 401:
        record_pass("Authentication required (401 without token)")
    else:
        record_fail("Authentication required", f"Status: {r.status_code}")

    # 2. Nonexistent threat
    r = client.get("/api/threats/9999999/graph", headers=headers)
    if r.status_code == 404:
        record_pass("Nonexistent threat returns 404")
    else:
        record_fail("Nonexistent threat 404", f"Status: {r.status_code}")

    # 3. Center node & Strict Evidence disclaimer
    with SessionLocal() as db:
        t_center = Threat(
            indicator=f"198.51.100.{ts % 250}",
            indicator_type="IP",
            threat_type="BOTNET",
            severity="HIGH",
            risk_score=78,
            confidence_score=85,
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            description="Active C2 botnet node",
        )
        db.add(t_center)
        db.commit()
        db.refresh(t_center)
        center_id = t_center.id

    r = client.get(f"/api/threats/{center_id}/graph", headers=headers)
    if r.status_code == 200:
        data = r.json()
        if (
            data.get("center_threat_id") == center_id
            and "Strict Evidence Enforcement" in data.get("evidence_disclaimer", "")
            and any(n["is_center"] is True for n in data.get("nodes", []))
        ):
            record_pass("Center node returned with strict evidence disclaimer")
        else:
            record_fail("Center node & disclaimer", f"Response data mismatch: {data}")
    else:
        record_fail("Center node & disclaimer", f"Status: {r.status_code}")

    # 4. URL -> Domain containment resolution
    with SessionLocal() as db:
        unique_dom = f"c2-stealth-{ts}.org"
        dom_threat = Threat(
            indicator=unique_dom,
            indicator_type="DOMAIN",
            threat_type="C2",
            severity="CRITICAL",
            risk_score=90,
            confidence_score=90,
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        url_threat = Threat(
            indicator=f"https://{unique_dom}/payload/beacon.exe",
            indicator_type="URL",
            threat_type="C2",
            severity="CRITICAL",
            risk_score=92,
            confidence_score=95,
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        db.add_all([dom_threat, url_threat])
        db.commit()
        db.refresh(url_threat)
        db.refresh(dom_threat)
        url_id = url_threat.id
        dom_id = dom_threat.id

    r = client.get(f"/api/threats/{url_id}/graph", headers=headers)
    if r.status_code == 200:
        data = r.json()
        has_dom_node = any(n["label"] == unique_dom for n in data.get("nodes", []))
        has_edge = any(
            e["relationship"] == "HOSTED_ON_DOMAIN" and e["target"] == f"ioc:{dom_id}"
            for e in data.get("edges", [])
        )
        if has_dom_node and has_edge:
            record_pass("URL -> Host Domain relationship correctly derived")
        else:
            record_fail("URL -> Domain", f"Nodes or edges missing domain link: {data}")
    else:
        record_fail("URL -> Domain", f"Status: {r.status_code}")

    # 5. Reverse Domain -> URL relationship
    r = client.get(f"/api/threats/{dom_id}/graph", headers=headers)
    if r.status_code == 200:
        data = r.json()
        has_url_edge = any(
            e["relationship"] == "HOSTS_MALICIOUS_URL" and e["target"] == f"ioc:{url_id}"
            for e in data.get("edges", [])
        )
        if has_url_edge:
            record_pass("Domain -> Hosted URL reverse relationship correctly linked")
        else:
            record_fail("Domain -> URL reverse", f"Edge missing: {data.get('edges')}")
    else:
        record_fail("Domain -> URL reverse", f"Status: {r.status_code}")

    # 6. Campaign documented evidence & co-attribution
    with SessionLocal() as db:
        t_camp1 = Threat(
            indicator=f"198.51.101.{ts % 200}",
            indicator_type="IP",
            threat_type="RANSOMWARE",
            severity="CRITICAL",
            risk_score=96,
            confidence_score=90,
            description="Exfiltrator staging node linked to LockBit 3.0 ransomware affiliate",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        t_camp2 = Threat(
            indicator=f"lockbit-leak-portal-{ts}.onion",
            indicator_type="DOMAIN",
            threat_type="RANSOMWARE",
            severity="CRITICAL",
            risk_score=95,
            confidence_score=90,
            description="Negotiation and payment host for LockBit ransomware operations",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        db.add_all([t_camp1, t_camp2])
        db.commit()
        db.refresh(t_camp1)
        db.refresh(t_camp2)
        camp1_id = t_camp1.id
        camp2_id = t_camp2.id

    r = client.get(f"/api/threats/{camp1_id}/graph", headers=headers)
    if r.status_code == 200:
        data = r.json()
        camp_node = next((n for n in data.get("nodes", []) if n["node_type"] == "CAMPAIGN"), None)
        attr_edge = next((e for e in data.get("edges", []) if e["relationship"] == "ATTRIBUTED_CAMPAIGN"), None)
        co_edge = next((e for e in data.get("edges", []) if e["relationship"] == "CAMPAIGN_INDICATOR"), None)
        if camp_node and "LockBit" in camp_node["label"] and attr_edge and co_edge:
            record_pass("Documented campaign node and multi-IoC correlation verified")
        else:
            record_fail("Campaign attribution", f"Missing campaign node/edges: {data}")
    else:
        record_fail("Campaign attribution", f"Status: {r.status_code}")

    # 7. Zero invented campaign rule
    with SessionLocal() as db:
        t_clean = Threat(
            indicator=f"192.0.2.{ts % 200}",
            indicator_type="IP",
            threat_type="SCANNER",
            severity="LOW",
            risk_score=15,
            confidence_score=50,
            description="Automated port scanning probe without campaign links.",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        db.add(t_clean)
        db.commit()
        db.refresh(t_clean)
        clean_id = t_clean.id

    r = client.get(f"/api/threats/{clean_id}/graph", headers=headers)
    if r.status_code == 200:
        data = r.json()
        camp_nodes = [n for n in data.get("nodes", []) if n["node_type"] == "CAMPAIGN"]
        if len(camp_nodes) == 0:
            record_pass("Zero invented campaigns when not documented in feed pulse")
        else:
            record_fail("Zero invented campaigns", f"Unexpected campaign nodes: {camp_nodes}")
    else:
        record_fail("Zero invented campaigns", f"Status: {r.status_code}")

    # 8. Shared feed pulse external ID correlation
    with SessionLocal() as db:
        pulse_ext_id = f"pulse-apt-{ts}"
        t_pulse1 = Threat(
            indicator=f"stager-{ts}.bin",
            indicator_type="HASH",
            threat_type="TROJAN",
            severity="HIGH",
            risk_score=85,
            confidence_score=90,
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        t_pulse2 = Threat(
            indicator=f"203.0.113.{(ts + 1) % 250}",
            indicator_type="IP",
            threat_type="C2",
            severity="HIGH",
            risk_score=88,
            confidence_score=90,
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        db.add_all([t_pulse1, t_pulse2])
        db.commit()
        db.refresh(t_pulse1)
        db.refresh(t_pulse2)

        m1 = ThreatSourceMapping(threat_id=t_pulse1.id, source_id=feed_id, external_id=pulse_ext_id)
        m2 = ThreatSourceMapping(threat_id=t_pulse2.id, source_id=feed_id, external_id=pulse_ext_id)
        db.add_all([m1, m2])
        db.commit()
        pulse1_id = t_pulse1.id
        pulse2_id = t_pulse2.id

    r = client.get(f"/api/threats/{pulse1_id}/graph", headers=headers)
    if r.status_code == 200:
        data = r.json()
        pulse_edge = next((e for e in data.get("edges", []) if e["relationship"] == "SHARED_FEED_PULSE"), None)
        if pulse_edge and pulse_ext_id in pulse_edge["evidence"] and pulse_edge["target"] == f"ioc:{pulse2_id}":
            record_pass("Shared threat feed pulse external ID correlation linked")
        else:
            record_fail("Shared feed pulse", f"Pulse edge missing: {data.get('edges')}")
    else:
        record_fail("Shared feed pulse", f"Status: {r.status_code}")

    # 9. Co-occurring SOC Investigation case relationship
    with SessionLocal() as db:
        case_no = f"INC-2026-{ts % 10000:04d}"
        t_inv1 = Threat(
            indicator=f"spearphish-{ts}@exec-corp.cc",
            indicator_type="EMAIL",
            threat_type="PHISHING",
            severity="HIGH",
            risk_score=79,
            confidence_score=85,
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        t_inv2 = Threat(
            indicator=f"credential-harvester-{ts}.xyz",
            indicator_type="DOMAIN",
            threat_type="PHISHING",
            severity="CRITICAL",
            risk_score=91,
            confidence_score=90,
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
        )
        db.add_all([t_inv1, t_inv2])
        db.commit()
        db.refresh(t_inv1)
        db.refresh(t_inv2)

        inv = Investigation(
            case_number=case_no,
            title=f"Spearphishing Incident {case_no}",
            description="Investigating targeted financial sector attack.",
            status="In Progress",
            created_by_id=analyst_id,
            assigned_to_id=analyst_id,
        )
        db.add(inv)
        db.commit()
        db.refresh(inv)

        l1 = InvestigationIndicator(investigation_id=inv.id, threat_id=t_inv1.id)
        l2 = InvestigationIndicator(investigation_id=inv.id, threat_id=t_inv2.id)
        db.add_all([l1, l2])
        db.commit()
        inv1_id = t_inv1.id
        inv2_id = t_inv2.id

    r = client.get(f"/api/threats/{inv1_id}/graph", headers=headers)
    if r.status_code == 200:
        data = r.json()
        co_edge = next((e for e in data.get("edges", []) if e["relationship"] == "CO_OCCURRING_INCIDENT"), None)
        if co_edge and case_no in co_edge["evidence"] and co_edge["target"] == f"ioc:{inv2_id}":
            record_pass("Co-investigation case relationship correctly connected with evidence")
        else:
            record_fail("Co-investigation", f"Investigation edge missing: {data.get('edges')}")
    else:
        record_fail("Co-investigation", f"Status: {r.status_code}")

    # Summary
    print("\n-----------------------------------------------------------------")
    print(f"IOC RELATIONSHIP GRAPH TEST SUMMARY: Passed {passed}, Failed {failed}")
    print("-----------------------------------------------------------------")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()
