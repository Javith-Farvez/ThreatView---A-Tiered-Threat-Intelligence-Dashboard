import logging
from typing import List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.models.domain import User, Threat, Alert, ThreatSourceMapping, Brand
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

    # Extract base SLD of official domain (e.g. 'abchospital' from 'abchospital.com')
    official_parts = official.split(".")
    official_sld = official_parts[0] if len(official_parts) > 1 else official

    # Clean brand name string (e.g. 'ABC Hospital' -> 'abchospital')
    clean_brand_name = "".join(ch for ch in brand_name.lower() if ch.isalnum())

    # Candidate SLD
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


def evaluate_threat_alert_rules(db: Session, threat: Threat) -> int:
    """
    Evaluates rule engine for a newly ingested or updated threat indicator.
    Evaluates rules across all active users:
    1. CRITICAL_THREAT
    2. INDUSTRY_THREAT (new_threat.industry == user.industry)
    3. MULTIPLE_SOURCES (sources_count > 1)
    4. NEW_RANSOMWARE
    5. NEW_PHISHING
    6. BRAND_MONITORING (BRAND_IMPERSONATION)

    Pipeline Flow:
    New Threat -> Evaluate Rules -> Check Duplicate -> Create Alert -> Send Email -> Record Event.
    Returns the total number of new alerts generated.
    """
    if not threat:
        return 0

    active_users = db.query(User).filter(User.is_active == True).all()
    if not active_users:
        return 0

    # Count mapped sources
    sources_count = (
        db.query(func.count(ThreatSourceMapping.id))
        .filter(ThreatSourceMapping.threat_id == threat.id)
        .scalar() or 1
    )

    alerts_created = 0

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
        if "RANSOMWARE" in threat.threat_type.upper():
            rules_to_create.append({
                "alert_type": "NEW_RANSOMWARE",
                "title": f"Ransomware Threat Alert: {threat.indicator}",
                "message": f"New Ransomware threat indicator ({threat.indicator}) detected in intelligence feeds.",
                "severity": "CRITICAL"
            })

        # Rule 5: NEW_PHISHING
        if "PHISH" in threat.threat_type.upper():
            rules_to_create.append({
                "alert_type": "NEW_PHISHING",
                "title": f"Phishing Campaign Threat Alert",
                "message": f"New Phishing threat indicator ({threat.indicator}) detected in intelligence feeds.",
                "severity": "HIGH"
            })

        # Rule 6: BRAND_MONITORING (BRAND_IMPERSONATION)
        user_brands = db.query(Brand).filter(Brand.user_id == user.id, Brand.enabled == True).all()
        for brand in user_brands:
            if is_brand_impersonation(threat.indicator, brand.domain, brand.brand_name):
                rules_to_create.append({
                    "alert_type": "BRAND_IMPERSONATION",
                    "title": f"Potential Brand Impersonation: {brand.brand_name}",
                    "message": f"Potential brand impersonation detected targeting {brand.brand_name} ({brand.domain}). Suspect indicator: {threat.indicator}",
                    "severity": "HIGH"
                })

        for rule in rules_to_create:
            # Prevent Duplicate Alerts for same user_id, threat_id, and alert_type
            existing = (
                db.query(Alert)
                .filter(
                    Alert.user_id == user.id,
                    Alert.threat_id == threat.id,
                    Alert.alert_type == rule["alert_type"]
                )
                .first()
            )

            if existing:
                logger.debug(f"Prevented duplicate alert ({rule['alert_type']}) for user {user.id} and threat {threat.id}")
                continue

            # Create Alert in Database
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
            db.commit()
            db.refresh(new_alert)
            alerts_created += 1

            # Dispatch Email Notification
            send_alert_email(
                to_email=user.email,
                recipient_name=user.name,
                alert_title=rule["title"],
                alert_message=rule["message"],
                severity=rule["severity"],
                indicator=threat.indicator
            )

            logger.info(f"Generated alert #{new_alert.id} ({rule['alert_type']}) for user {user.email}")

    return alerts_created
