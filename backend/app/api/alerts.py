"""Endpoints for threat assessment and alert management.

API v1 provides endpoints for:
- Threat scoring and assessment
- Alert generation and management
- IOC-based scanning and detection
- Notification delivery (requires API key authentication)

Authentication:
- Public endpoints: No authentication required
- Notification endpoints: Require valid API key in X-API-Key header
- Configure API_KEY in environment variables for protected access
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.models import Alert, Threat
from backend.app.models.enums import AlertStatus, Severity
from backend.app.schemas import AlertRead, AlertUpdate
from backend.app.services.threat_scoring import (
    ThreatScoreFactors,
    batch_process_threats,
    process_threat_assessment,
)
from backend.app.services.alerting import (
    check_intelligence_for_iocs,
)
from backend.app.services.automation import generate_alerts_from_analyzed_records
from backend.app.core.auth import require_api_key

router = APIRouter(prefix="/api/v1/alerts", tags=["Threat Assessment & Alerting"])


@router.post("/threats/{intelligence_id}/score", response_model=AlertRead)
def score_intelligence_and_generate_alert(
    intelligence_id: int,
    factors: ThreatScoreFactors,
    db: Session = Depends(get_db),
):
    """Score an intelligence record and generate an alert for high-risk items."""
    try:
        threat, alert = process_threat_assessment(
            db=db,
            intelligence_id=intelligence_id,
            factors=factors,
            generate_alert_flag=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return alert


@router.post("/batch-score", response_model=dict)
def score_batch_and_generate_alerts(
    limit: int = Query(default=20, ge=1, le=100),
    min_risk_score: int = Query(default=50, ge=0, le=100),
    db: Session = Depends(get_db),
):
    """Batch score multiple intelligence records and generate alerts."""
    result = batch_process_threats(db, limit=limit, min_risk_score=min_risk_score)
    return result


@router.get("/", response_model=list[AlertRead])
def list_alerts(
    status: Optional[str] = Query(default=None, description="Filter by alert status"),
    severity: Optional[str] = Query(
        default=None, description="Filter by severity level"
    ),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """List alerts with optional filtering by status and severity."""
    query = select(Alert)

    if status is not None:
        try:
            AlertStatus(status)
            query = query.where(Alert.status == status)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid status: {status}")

    if severity is not None:
        try:
            Severity(severity)
            query = query.where(Alert.severity == severity)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}")

    return db.scalars(query.order_by(Alert.created_at.desc()).limit(limit)).all()


@router.get("/stats", response_model=dict)
def get_alert_statistics(db: Session = Depends(get_db)):
    """Return aggregate statistics on alerts by status and severity."""
    stats = db.execute(
        select(Alert.status, Alert.severity, func.count()).group_by(
            Alert.status, Alert.severity
        )
    ).all()

    result = {
        "by_status": {},
        "by_severity": {},
        "total": 0,
    }

    for stat_status, severity, count in stats:
        result["by_status"][stat_status] = (
            result["by_status"].get(stat_status, 0) + count
        )
        result["by_severity"][severity] = result["by_severity"].get(severity, 0) + count
        result["total"] += count

    return result


@router.get("/{alert_id}", response_model=AlertRead)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    """Retrieve a specific alert by ID."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return alert


@router.patch("/{alert_id}", response_model=AlertRead)
def update_alert(
    alert_id: int,
    payload: AlertUpdate,
    db: Session = Depends(get_db),
):
    """Update an existing alert."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    update_data = payload.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(alert, field, value)

    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


@router.delete("/{alert_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_alert(alert_id: int, db: Session = Depends(get_db)):
    """Delete an alert record."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    db.delete(alert)
    db.commit()
    return None


@router.get("/threats/{threat_id}/alerts", response_model=list[AlertRead])
def list_alerts_for_threat(
    threat_id: int,
    db: Session = Depends(get_db),
):
    """List all alerts associated with a specific threat."""
    threat = db.get(Threat, threat_id)
    if threat is None:
        raise HTTPException(status_code=404, detail=f"Threat {threat_id} not found")
    return threat.alerts


@router.post("/ioc-scan/{intelligence_id}", response_model=AlertRead)
def scan_intelligence_for_iocs(
    intelligence_id: int,
    risk_threshold: int = Query(default=50, ge=0, le=100),
    db: Session = Depends(get_db),
):
    """Scan a specific intelligence record for IOC-based alerts.

    This endpoint performs IOC detection on an intelligence record and
    generates an alert if suspicious indicators are found above the risk threshold.
    """
    alert = check_intelligence_for_iocs(db, intelligence_id, risk_threshold)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"No IOC-based alert generated for intelligence {intelligence_id} "
            f"(risk below threshold or no suspicious IOCs found)",
        )
    return alert


@router.post("/ioc-scan", response_model=dict)
def scan_and_generate_ioc_alerts(
    limit: int = Query(default=50, ge=1, le=100),
    risk_threshold: int = Query(default=50, ge=0, le=100),
    db: Session = Depends(get_db),
):
    """Scan analyzed intelligence records for IOC-based alerts.

    This endpoint scans recently analyzed intelligence records for suspicious
    IOCs and generates alerts for any that exceed the risk threshold.
    """
    return generate_alerts_from_analyzed_records(
        db, limit=limit, risk_threshold=risk_threshold
    )


# =============================================================================
# Notification Endpoints (Requires API Key Authentication)
# =============================================================================


@router.get("/notifications/config", dependencies=[Depends(require_api_key())])
def get_notification_config():
    """Get current notification configuration.

    Requires API key authentication.
    Returns which channels are configured and their status.
    """
    from backend.app.services.notification import get_notification_config as _get_config

    config = _get_config()
    return {
        "smtp_configured": config.smtp_configured,
        "slack_configured": config.slack_configured,
        "webhook_configured": config.webhook_configured,
        "channels": {
            "email": config.smtp_configured,
            "slack": config.slack_configured,
            "webhook": config.webhook_configured,
        },
    }


@router.post(
    "/{alert_id}/notify", response_model=dict, dependencies=[Depends(require_api_key())]
)
async def notify_alert(
    alert_id: int,
    channels: list[str] = Query(
        default=["email"],
        description="Notification channels: 'email', 'slack', 'webhook'",
    ),
    recipients: Optional[list[str]] = Query(
        default=None, description="Email recipients"
    ),
    slack_channel: Optional[str] = Query(
        default=None, description="Slack channel override"
    ),
    db: Session = Depends(get_db),
):
    """Send notification for an alert via configured channels.

    Requires API key authentication (X-API-Key header).

    Args:
        alert_id: ID of the alert to notify about
        channels: List of channels to use: "email", "slack", "webhook"
        recipients: Email recipients (for email channel)
        slack_channel: Slack channel override

    Returns:
        Dict with results for each channel
    """
    from backend.app.services.notification import notify_alert as _notify_alert

    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    if alert.status == AlertStatus.RESOLVED.value:
        raise HTTPException(
            status_code=400,
            detail=f"Alert {alert_id} is already resolved (status: {alert.status})",
        )

    results = await _notify_alert(
        alert,
        channels=channels,
        recipients=recipients or [],
        slack_channel=slack_channel,
    )
    return results
