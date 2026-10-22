from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


class ScoreBreakdown(BaseModel):
    multiple_sources: int = Field(default=0, description="Points for multiple source feeds (+25)")
    recent_activity: int = Field(default=0, description="Points for activity within past 7 days (+20)")
    known_malware: int = Field(default=0, description="Points for known malware/ransomware/trojan/botnet (+20)")
    known_phishing: int = Field(default=0, description="Points for active phishing campaign (+20)")
    high_confidence: int = Field(default=0, description="Points for high feed confidence score (+15)")


class ThreatViewRiskScoreResult(BaseModel):
    score: int = Field(..., ge=0, le=100, description="Calculated ThreatView Risk Score (0-100)")
    severity: str = Field(..., description="Severity rating: LOW, MEDIUM, HIGH, CRITICAL")
    recommendation: str = Field(..., description="Rule-based actionable recommendation")
    breakdown: ScoreBreakdown
    model_name: str = "ThreatView Internal Scoring Model v1.0"
    disclaimer: str = "This score is computed using ThreatView's internal scoring model based on feed correlation."


def compute_threatview_risk_score(
    threat_type: str,
    confidence_score: int = 80,
    last_seen: Optional[datetime] = None,
    sources_count: int = 1
) -> ThreatViewRiskScoreResult:
    """
    Computes a transparent rule-based ThreatView Risk Score (0-100).
    
    Rules:
    - Multiple sources (>1 feed source): +25
    - Recent activity (last_seen within past 7 days): +20
    - Known malware / ransomware / trojan / botnet / spyware / exploit: +20
    - Known phishing: +20
    - High confidence (confidence_score >= 80): +15
    Max Cap: 100 points
    """
    multiple_sources_pts = 25 if sources_count > 1 else 0

    # Check recent activity within 7 days
    recent_activity_pts = 0
    if last_seen:
        # Normalize timezone
        now_utc = datetime.now(timezone.utc)
        if last_seen.tzinfo is None:
            last_seen_utc = last_seen.replace(tzinfo=timezone.utc)
        else:
            last_seen_utc = last_seen
        
        if (now_utc - last_seen_utc) <= timedelta(days=7):
            recent_activity_pts = 20
    else:
        # Default to recent if timestamp absent
        recent_activity_pts = 20

    t_upper = str(threat_type or "").upper()
    known_malware_pts = 0
    known_phishing_pts = 0

    if any(k in t_upper for k in ["RANSOMWARE", "MALWARE", "TROJAN", "BOTNET", "SPYWARE", "EXPLOIT", "C2"]):
        known_malware_pts = 20
    
    if "PHISH" in t_upper:
        known_phishing_pts = 20

    high_confidence_pts = 15 if (confidence_score or 0) >= 80 else 0

    raw_total = (
        multiple_sources_pts +
        recent_activity_pts +
        known_malware_pts +
        known_phishing_pts +
        high_confidence_pts
    )

    final_score = min(100, max(0, raw_total))

    # Determine Severity Rating based on score ranges:
    # 0-29 LOW, 30-59 MEDIUM, 60-79 HIGH, 80-100 CRITICAL
    if final_score >= 80:
        sev = "CRITICAL"
        rec = "Prioritize investigation and consider blocking after validating internal telemetry."
    elif final_score >= 60:
        sev = "HIGH"
        rec = "Investigate associated systems and consider blocking after validation."
    elif final_score >= 30:
        sev = "MEDIUM"
        rec = "Investigate this indicator against internal logs."
    else:
        sev = "LOW"
        rec = "Continue monitoring."

    return ThreatViewRiskScoreResult(
        score=final_score,
        severity=sev,
        recommendation=rec,
        breakdown=ScoreBreakdown(
            multiple_sources=multiple_sources_pts,
            recent_activity=recent_activity_pts,
            known_malware=known_malware_pts,
            known_phishing=known_phishing_pts,
            high_confidence=high_confidence_pts
        )
    )
