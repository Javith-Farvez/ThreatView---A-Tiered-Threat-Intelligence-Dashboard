from collections import defaultdict
from datetime import datetime, timezone
import logging
from typing import Dict, List, Set, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.models.domain import User, Threat, Alert, AlertRule, ThreatSourceMapping, Brand, WatchlistItem
from app.services.email import send_alert_email

logger = logging.getLogger("threatview.alert_engine")


def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def extract_clean_domain(indicator: str) -> str:
    domain = indicator.strip().lower()
    if domain.startswith("https://"):
        domain = domain[8:]
    elif domain.startswith("http://"):
        domain = domain[7:]
    domain = domain.split("/")[0].split(":")[0]
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def is_brand_impersonation(indicator: str, official_domain: str, brand_name: str) -> bool:
    candidate = extract_clean_domain(indicator)
    official = extract_clean_domain(official_domain)

    # 1. CRITICAL: False positive prevention - exact official domain is NOT impersonation
    if candidate == official or candidate == f"www.{official}":
        return False

    official_parts = official.split(".")
    official_sld = official_parts[0] if len(official_parts) > 1 else official
    clean_brand_name = "".join(ch for ch in brand_name.lower() if ch.isalnum())

    candidate_parts = candidate.split(".")
    candidate_sld = candidate_parts[0] if len(candidate_parts) > 1 else candidate

    # 2. Check keyword containment
    if len(official_sld) >= 3 and official_sld in candidate:
        return True
    if len(clean_brand_name) >= 3 and clean_brand_name in candidate:
        return True

    # 3. Check typosquatting / Levenshtein distance on SLD
    if len(official_sld) >= 4 and len(candidate_sld) >= 4:
        distance = levenshtein_distance(candidate_sld, official_sld)
        if 1 <= distance <= 2 and abs(len(candidate_sld) - len(official_sld)) <= 2:
            return True

    return False


def evaluate_threat_alert_rules(db: Session, threat: Threat, auto_commit: bool = True) -> int:
    """
    Evaluates rule engine for a newly ingested or updated threat indicator.
    Uses batch queries per indicator and single commit at the end for high ingestion throughput.
    Pipeline Flow:
    New Threat -> Evaluate Rules -> Check Duplicate -> Create Alert -> Send Email -> Record Event.
    """
    if not threat:
        return 0

    active_users = db.query(User).filter(User.is_active == True).all()
    if not active_users:
        return 0

    sources_count = (
        db.query(func.count(ThreatSourceMapping.id))
        .filter(ThreatSourceMapping.threat_id == threat.id)
        .scalar() or 1
    )

    # Batch-preload active brands, matching watchlists, custom rules, and existing alerts for this threat
    brands_by_user: Dict[int, List[Brand]] = defaultdict(list)
    for b in db.query(Brand).filter(Brand.enabled == True).all():
        brands_by_user[b.user_id].append(b)

    watchlist_by_user: Dict[int, WatchlistItem] = {}
    for w in (
        db.query(WatchlistItem)
        .filter(func.lower(WatchlistItem.indicator) == threat.indicator.lower())
        .all()
    ):
        watchlist_by_user[w.user_id] = w

    custom_rules_by_user: Dict[int, List[AlertRule]] = defaultdict(list)
    for cr in db.query(AlertRule).filter(AlertRule.enabled == True).all():
        custom_rules_by_user[cr.user_id].append(cr)

    existing_alert_types: Set[Tuple[int, str]] = set()
    existing_custom_rules: Set[Tuple[int, int]] = set()
    for uid, a_type, r_id in (
        db.query(Alert.user_id, Alert.alert_type, Alert.rule_id)
        .filter(Alert.threat_id == threat.id)
        .all()
    ):
        if a_type:
            existing_alert_types.add((uid, a_type))
        if r_id is not None:
            existing_custom_rules.add((uid, r_id))

    alerts_created = 0
    pending_emails: List[dict] = []
    threat_type_upper = (threat.threat_type or "").upper()
    threat_sev_upper = (threat.severity or "HIGH").upper()

    for user in active_users:
        rules_to_create = []

        # Rule 1: CRITICAL_THREAT
        if threat.severity == "CRITICAL" or threat.risk_score >= 80:
            rules_to_create.append({
                "alert_type": "CRITICAL_THREAT",
                "title": f"Critical Threat Alert: {threat.indicator}",
                "message": f"A critical severity threat indicator ({threat.indicator}) was detected in monitored security feeds.",
                "severity": "CRITICAL"
            })

        # Rule 2: INDUSTRY_THREAT
        if user.industry and user.industry.lower() != "other" and threat.industry and user.industry.lower() == threat.industry.lower():
            rules_to_create.append({
                "alert_type": "INDUSTRY_THREAT",
                "title": f"{user.industry} Sector Threat Alert",
                "message": f"Threat indicator ({threat.indicator}) targeting the {user.industry} sector was detected in active feeds.",
                "severity": "HIGH"
            })

        # Rule 3: MULTIPLE_SOURCES
        if sources_count > 1:
            rules_to_create.append({
                "alert_type": "MULTIPLE_SOURCES",
                "title": "Multi-Feed Correlated Threat Alert",
                "message": f"Threat indicator ({threat.indicator}) was correlated across {sources_count} threat intelligence sources.",
                "severity": "HIGH"
            })

        # Rule 4: NEW_RANSOMWARE
        if "RANSOMWARE" in threat_type_upper:
            rules_to_create.append({
                "alert_type": "NEW_RANSOMWARE",
                "title": f"Ransomware Threat Alert: {threat.indicator}",
                "message": f"New Ransomware threat indicator ({threat.indicator}) detected in intelligence feeds.",
                "severity": "CRITICAL"
            })

        # Rule 5: NEW_PHISHING
        if "PHISH" in threat_type_upper:
            rules_to_create.append({
                "alert_type": "NEW_PHISHING",
                "title": "Phishing Campaign Threat Alert",
                "message": f"New Phishing threat indicator ({threat.indicator}) detected in intelligence feeds.",
                "severity": "HIGH"
            })

        # Rule 6: BRAND_MONITORING (BRAND_IMPERSONATION)
        user_brands = brands_by_user.get(user.id, [])
        for brand in user_brands:
            if is_brand_impersonation(threat.indicator, brand.domain, brand.brand_name):
                rules_to_create.append({
                    "alert_type": "BRAND_IMPERSONATION",
                    "title": f"Potential Brand Impersonation: {brand.brand_name}",
                    "message": f"Potential brand impersonation detected targeting {brand.brand_name} ({brand.domain}). Suspect indicator: {threat.indicator}",
                    "severity": "HIGH"
                })

        # Rule 7: WATCHLIST_MATCH / WATCHLIST_UPDATE
        watched = watchlist_by_user.get(user.id)
        if watched:
            was_monitoring = watched.last_known_status == "MONITORING" or watched.threat_id is None
            severity_changed = (
                watched.last_known_severity is not None
                and watched.last_known_severity != threat.severity
            )
            watched.threat_id = threat.id
            watched.last_known_severity = threat.severity
            watched.last_known_status = "ACTIVE_THREAT" if threat.is_active else "INACTIVE"

            if was_monitoring:
                rules_to_create.append({
                    "alert_type": "WATCHLIST_MATCH",
                    "title": f"Watchlist Indicator Detected: {threat.indicator}",
                    "message": f"Watched {watched.indicator_type} indicator ({threat.indicator}) was detected in threat feeds with {threat.severity} severity (Risk {threat.risk_score}/100).",
                    "severity": threat.severity or "HIGH",
                })
            elif severity_changed:
                rules_to_create.append({
                    "alert_type": "WATCHLIST_UPDATE",
                    "title": f"Watchlist Indicator Updated: {threat.indicator}",
                    "message": f"Watched indicator ({threat.indicator}) updated to {threat.severity} severity (Risk {threat.risk_score}/100).",
                    "severity": threat.severity or "HIGH",
                })

        for rule in rules_to_create:
            if (user.id, rule["alert_type"]) in existing_alert_types:
                continue
            existing_alert_types.add((user.id, rule["alert_type"]))

            new_alert = Alert(
                user_id=user.id,
                threat_id=threat.id,
                alert_type=rule["alert_type"],
                title=rule["title"],
                message=rule["message"],
                severity=rule["severity"],
                is_read=False
            )
            db.add(new_alert)
            alerts_created += 1
            pending_emails.append({
                "to_email": user.email,
                "recipient_name": user.name,
                "alert_title": rule["title"],
                "alert_message": rule["message"],
                "severity": rule["severity"],
                "indicator": threat.indicator,
            })

        # Rule 8: User-defined Custom Alert Rules
        for crule in custom_rules_by_user.get(user.id, []):
            matched = False
            cond = (crule.condition_type or "").upper()
            req_sev = crule.severity.upper() if crule.severity and crule.severity.upper() != "ANY" else None
            req_type = crule.threat_type.upper() if crule.threat_type and crule.threat_type.upper() != "ANY" else None

            sev_ok = (req_sev is None) or (threat_sev_upper == req_sev)
            type_ok = (req_type is None) or (req_type in threat_type_upper)

            if cond == "SEVERITY_MATCH":
                matched = sev_ok and type_ok
            elif cond == "THREAT_TYPE_MATCH":
                matched = type_ok and sev_ok
            elif cond == "MULTIPLE_SOURCES":
                matched = (sources_count >= (crule.min_sources or 2)) and sev_ok and type_ok
            elif cond == "INDUSTRY_MATCH":
                matched = (
                    bool(user.industry)
                    and user.industry.lower() != "other"
                    and bool(threat.industry)
                    and user.industry.lower() == threat.industry.lower()
                    and sev_ok
                    and type_ok
                )
            elif cond == "BRAND_IMPERSONATION":
                matched = any(
                    is_brand_impersonation(threat.indicator, b.domain, b.brand_name)
                    for b in user_brands
                )

            if not matched or (user.id, crule.id) in existing_custom_rules:
                continue
            existing_custom_rules.add((user.id, crule.id))

            title = f"[{crule.name}] {threat.indicator}"
            new_alert = Alert(
                user_id=user.id,
                threat_id=threat.id,
                rule_id=crule.id,
                alert_type=f"CUSTOM_RULE_{cond}",
                title=title,
                message=(
                    f"Custom alert rule '{crule.name}' triggered for {threat.indicator_type} "
                    f"({threat.indicator}) — {threat.threat_type}, severity {threat_sev_upper}."
                ),
                severity=threat_sev_upper,
                is_read=False,
            )
            db.add(new_alert)
            crule.trigger_count = (crule.trigger_count or 0) + 1
            crule.last_triggered_at = datetime.now(timezone.utc)
            alerts_created += 1

            pref = (crule.notification_preference or "IN_APP_AND_EMAIL").upper()
            if pref in ("EMAIL", "IN_APP_AND_EMAIL"):
                pending_emails.append({
                    "to_email": user.email,
                    "recipient_name": user.name,
                    "alert_title": title,
                    "alert_message": new_alert.message,
                    "severity": threat_sev_upper,
                    "indicator": threat.indicator,
                })

    if alerts_created > 0 or watchlist_by_user:
        if auto_commit:
            db.commit()
        else:
            db.flush()

    for em in pending_emails:
        send_alert_email(**em)

    return alerts_created
