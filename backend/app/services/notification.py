"""Alert notification system for email, Slack, and webhook delivery.

Supports three notification channels:
- Email SMTP: For critical alerts requiring detailed notification
- Slack webhook: For real-time team notifications
- Generic webhook: For integration with SIEM/SOAR platforms

Configuration is loaded from environment variables:
- SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM
- SLACK_WEBHOOK_URL
- WEBHOOK_URL
"""

from __future__ import annotations

import logging
import os
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

from backend.app.models import Alert

logger = logging.getLogger(__name__)


class NotificationConfig:
    """Configuration for notification channels."""

    def __init__(
        self,
        smtp_host: Optional[str] = None,
        smtp_port: int = 587,
        smtp_username: Optional[str] = None,
        smtp_password: Optional[str] = None,
        smtp_from: Optional[str] = None,
        slack_webhook_url: Optional[str] = None,
        webhook_url: Optional[str] = None,
    ):
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.smtp_username = smtp_username
        self.smtp_password = smtp_password
        self.smtp_from = smtp_from
        self.slack_webhook_url = slack_webhook_url
        self.webhook_url = webhook_url

    def to_dict(self) -> dict:
        """Serialize configuration for storage."""
        return {
            "smtp_host": self.smtp_host,
            "smtp_port": self.smtp_port,
            "smtp_username": self.smtp_username,
            "smtp_password": self.smtp_password,
            "smtp_from": self.smtp_from,
            "slack_webhook_url": self.slack_webhook_url,
            "webhook_url": self.webhook_url,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "NotificationConfig":
        """Create config from dictionary."""
        return cls(**data)

    @property
    def smtp_configured(self) -> bool:
        """Check if SMTP is properly configured for sending emails."""
        return all(
            [
                self.smtp_host,
                self.smtp_from,
                self.smtp_username,
                self.smtp_password,
            ]
        )

    @property
    def slack_configured(self) -> bool:
        return bool(self.slack_webhook_url)

    @property
    def webhook_configured(self) -> bool:
        return bool(self.webhook_url)


# Global notification config - set via environment or manually
_notification_config: Optional[NotificationConfig] = None


def _load_config_from_env() -> NotificationConfig:
    """Load notification configuration from environment variables.

    Prefers raw os.environ values; falls back to application settings
    (which also read the .env file) for anything unset. If the settings
    module cannot be loaded, raw env vars alone are used.
    """
    fallback = None
    try:
        from backend.app.core.config import get_settings

        fallback = get_settings()
    except Exception:  # pragma: no cover - settings import should always work
        logger.debug("Settings unavailable for notification config fallback")

    def _value(env_key: str, setting_value: object) -> Optional[str]:
        env_value = os.getenv(env_key)
        if env_value is not None and env_value != "":
            return env_value
        return str(setting_value) if setting_value else None

    return NotificationConfig(
        smtp_host=_value("SMTP_HOST", getattr(fallback, "smtp_host", None)),
        smtp_port=int(_value("SMTP_PORT", getattr(fallback, "smtp_port", 587)) or 587),
        smtp_username=_value("SMTP_USERNAME", getattr(fallback, "smtp_username", None)),
        smtp_password=_value("SMTP_PASSWORD", getattr(fallback, "smtp_password", None)),
        smtp_from=_value("SMTP_FROM", getattr(fallback, "smtp_from", None)),
        slack_webhook_url=_value(
            "SLACK_WEBHOOK_URL", getattr(fallback, "slack_webhook_url", None)
        ),
        webhook_url=_value("WEBHOOK_URL", getattr(fallback, "webhook_url", None)),
    )


def get_notification_config() -> NotificationConfig:
    """Get or create notification configuration from environment."""
    global _notification_config
    if _notification_config is None:
        _notification_config = _load_config_from_env()
    return _notification_config


def set_notification_config(config: NotificationConfig) -> None:
    """Set notification configuration."""
    global _notification_config
    _notification_config = config


def format_alert_message(alert: Alert, include_details: bool = True) -> dict:
    """Format an alert for delivery."""
    return {
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "alert_id": alert.id,
        "threat_id": alert.threat_id,
        "status": alert.status,
    }


async def send_email(
    alert: Alert,
    recipients: list[str],
    subject_template: str = "[{severity}] {title}",
    body_template: str = """
New Alert: {title}

Severity: {severity}
Risk Score: {risk_score}

{description}

Alert ID: {alert_id}
    """,
) -> bool:
    """Send alert notification via email.

    Returns True if sent successfully, False otherwise.
    """
    config = get_notification_config()
    if not config.smtp_configured:
        logger.warning("SMTP not configured, skipping email notification")
        return False

    if not all([config.smtp_username, config.smtp_password]):
        logger.warning("SMTP credentials not configured, skipping email notification")
        return False

    try:
        msg = MIMEMultipart()
        msg["From"] = config.smtp_from
        msg["To"] = ", ".join(recipients)

        formatted = format_alert_message(alert)
        subject = subject_template.format(**formatted)
        msg["Subject"] = subject

        body = MIMEText(body_template.format(**formatted))
        msg.attach(body)

        with smtplib.SMTP(config.smtp_host, config.smtp_port) as server:
            server.starttls()
            server.login(config.smtp_username, config.smtp_password)
            server.send_message(msg)

        logger.info(f"Email notification sent for alert {alert.id}")
        return True

    except Exception as e:
        logger.error(f"Failed to send email notification: {e}")
        return False


async def send_slack_message(
    alert: Alert,
    channel: Optional[str] = None,
    username: str = "DARKWEB Alert Bot",
) -> bool:
    """Send alert notification to Slack via webhook.

    Returns True if sent successfully, False otherwise.
    """
    import httpx

    config = get_notification_config()
    if not config.slack_configured:
        logger.warning("Slack webhook not configured, skipping Slack notification")
        return False

    try:
        formatted = format_alert_message(alert)

        # Create Slack message payload
        color_map = {
            "CRITICAL": "#ff0000",
            "HIGH": "#ff6600",
            "MEDIUM": "#ffcc00",
            "LOW": "#36a64f",
        }

        payload = {
            "username": username,
            "icon_emoji": ":rotating_light:",
            "attachments": [
                {
                    "color": color_map.get(alert.severity.upper(), "#36a64f"),
                    "title": formatted["title"],
                    "text": formatted["description"],
                    "fields": [
                        {
                            "title": "Severity",
                            "value": formatted["severity"],
                            "short": True,
                        },
                        {
                            "title": "Risk Score",
                            "value": str(formatted["risk_score"]),
                            "short": True,
                        },
                        {
                            "title": "Alert ID",
                            "value": str(formatted["alert_id"]),
                            "short": True,
                        },
                    ],
                    "footer": "DARKWEB Threat Intelligence Platform",
                }
            ],
        }

        if channel:
            payload["channel"] = channel

        async with httpx.AsyncClient() as client:
            response = await client.post(
                config.slack_webhook_url,
                json=payload,
                timeout=10.0,
            )
            response.raise_for_status()

        logger.info(f"Slack notification sent for alert {alert.id}")
        return True

    except Exception as e:
        logger.error(f"Failed to send Slack notification: {e}")
        return False


async def send_webhook(
    alert: Alert,
    webhook_url: Optional[str] = None,
) -> bool:
    """Send alert notification via generic webhook.

    Returns True if sent successfully, False otherwise.
    """
    import httpx

    config = get_notification_config()
    target_url = webhook_url or config.webhook_url

    if not target_url:
        logger.warning("Webhook URL not configured, skipping webhook notification")
        return False

    try:
        formatted = format_alert_message(alert)

        payload = {
            "event": "new_alert",
            "data": formatted,
            "timestamp": formatted.get("alert_id"),
        }

        async with httpx.AsyncClient() as client:
            response = await client.post(
                target_url,
                json=payload,
                timeout=10.0,
            )
            response.raise_for_status()

        logger.info(f"Webhook notification sent for alert {alert.id}")
        return True

    except Exception as e:
        logger.error(f"Failed to send webhook notification: {e}")
        return False


async def notify_alert(
    alert: Alert,
    channels: Optional[list[str]] = None,
    recipients: Optional[list[str]] = None,
    slack_channel: Optional[str] = None,
    webhook_url: Optional[str] = None,
) -> dict:
    """Send alert notification via specified channels.

    Args:
        alert: The alert to notify about
        channels: List of channels to use: "email", "slack", "webhook"
        recipients: Email recipients (for email channel)
        slack_channel: Slack channel override
        webhook_url: Webhook URL override

    Returns:
        Dict with results for each channel
    """
    if channels is None:
        channels = []

    results = {
        "email": False,
        "slack": False,
        "webhook": False,
    }

    # Email notification
    if "email" in channels and recipients:
        results["email"] = await send_email(alert, recipients)

    # Slack notification
    if "slack" in channels:
        results["slack"] = await send_slack_message(alert, slack_channel)

    # Webhook notification
    if "webhook" in channels:
        results["webhook"] = await send_webhook(alert, webhook_url)

    return results


def check_intelligence_for_notifications(db_session, alert_id: int) -> list[Alert]:
    """Check if there are alerts pending notification."""
    from sqlalchemy import select
    from backend.app.models import Alert

    alerts = (
        db_session.execute(
            select(Alert).where(Alert.id == alert_id, Alert.status == "NEW")
        )
        .scalars()
        .all()
    )

    return alerts
