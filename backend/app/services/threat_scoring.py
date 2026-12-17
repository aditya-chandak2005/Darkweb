from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models import Alert, Intelligence, Threat
from backend.app.models.enums import AlertStatus, Severity
from backend.app.schemas.threat import ThreatScoreFactors


def calculate_risk_score(
    base_risk: int,
    confidence_factor: int,
    severity_boost: int = 0,
    sector_vulnerability: int = 0,
    temporal_degradation: float = 1.0,
) -> int:
    """Compute a risk score based on several factors."""
    weighted_base = (base_risk * 0.7) + (confidence_factor * 0.3)
    raw_score = weighted_base + severity_boost + sector_vulnerability
    final_score = raw_score * temporal_degradation
    return max(0, min(100, int(final_score)))


def determine_severity(risk_score: int) -> Severity:
    """Map a risk score to a Severity enum level."""
    if risk_score >= 80:
        return Severity.CRITICAL
    if risk_score >= 60:
        return Severity.HIGH
    if risk_score >= 40:
        return Severity.MEDIUM
    return Severity.LOW


def fetch_intelligence_for_scoring(
    db: Session, intelligence_id: int
) -> Optional[Intelligence]:
    """Retrieve an intelligence record for scoring."""
    return db.get(Intelligence, intelligence_id)


def process_threat_assessment(
    db: Session,
    intelligence_id: int,
    factors: ThreatScoreFactors,
    generate_alert_flag: bool = False,
) -> tuple[Threat, Optional[Alert]]:
    """Perform scoring for a single intelligence record and optionally generate an alert."""
    intel = fetch_intelligence_for_scoring(db, intelligence_id)
    if not intel:
        raise ValueError("Intelligence record {0} not found".format(intelligence_id))

    risk_score = calculate_risk_score(
        base_risk=factors.base_risk,
        confidence_factor=factors.confidence_factor,
        severity_boost=factors.severity_boost,
        sector_vulnerability=factors.sector_vulnerability,
        temporal_degradation=factors.temporal_degradation,
    )

    severity = determine_severity(risk_score)

    threat = Threat(
        intelligence_id=intelligence_id,
        threat_category=intel.category or "Unknown",
        severity=severity.value,
        risk_score=risk_score,
        confidence=factors.confidence_factor,
        analysis_summary="Automated assessment based on {0} base risk".format(
            factors.base_risk
        ),
    )

    db.add(threat)
    db.flush()

    alert = None
    if generate_alert_flag and risk_score >= 50:
        alert = Alert(
            threat_id=threat.id,
            title="High Risk Threat: {0}".format(intel.title or "Unnamed"),
            description="Automated alert generated for threat with risk score {0}".format(
                risk_score
            ),
            severity=severity.value,
            risk_score=risk_score,
            status=AlertStatus.NEW.value,
        )
        db.add(alert)

    db.commit()
    if alert:
        db.refresh(alert)
    db.refresh(threat)

    return threat, alert


def batch_process_threats(
    db: Session,
    limit: int = 20,
    min_risk_score: int = 50,
) -> dict[str, Any]:
    """Process a batch of unscored intelligence records."""
    query = (
        select(Intelligence).outerjoin(Threat).where(Threat.id.is_(None)).limit(limit)
    )
    unscored_intel = db.scalars(query).all()

    processed_count = 0
    alerts_generated = 0

    for intel in unscored_intel:
        factors = ThreatScoreFactors(
            base_risk=70,  # Assumption for batch
            confidence_factor=80,
        )
        try:
            _, alert = process_threat_assessment(
                db=db,
                intelligence_id=intel.id,
                factors=factors,
                generate_alert_flag=True,
            )
            processed_count += 1
            if alert:
                alerts_generated += 1
        except Exception:
            continue

    return {
        "processed": processed_count,
        "alerts_generated": alerts_generated,
        "timestamp": datetime.utcnow().isoformat(),
    }
