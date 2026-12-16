"""Tests for the notification service (email, Slack, webhook delivery)."""
from __future__ import annotations

import asyncio
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from backend.app.models import Alert, Intelligence, Threat
from backend.app.models.enums import AlertStatus, Severity, EntityType, ProcessingStatus
from backend.app.services.notification import (
    NotificationConfig,
    format_alert_message,
    send_email,
    send_slack_message,
    send_webhook,
    notify_alert,
    get_notification_config,
    set_notification_config,
)


@pytest.fixture()
def alert_instance():
    """Create a sample alert for testing."""
    return Alert(
        id=1,
        threat_id=1,
        title="Suspicious IOC Detected: IP_ADDRESS",
        description="Found 1 suspicious indicator(s) from intelligence record. Risk score: 85",
        severity=Severity.CRITICAL.value,
        risk_score=85,
        status=AlertStatus.NEW.value,
    )


class TestNotificationConfig:
    """Tests for NotificationConfig class."""

    def test_empty_config_has_no_channels_configured(self):
        """Verify that an empty config has no channels active."""
        config = NotificationConfig()
        assert not config.smtp_configured
        assert not config.slack_configured
        assert not config.webhook_configured

    def test_smtp_configured_when_credentials_present(self):
        """Verify SMTP is considered configured when all credentials are set."""
        config = NotificationConfig(
            smtp_host="smtp.example.com",
            smtp_from="alerts@example.com",
            smtp_username="user",
            smtp_password="pass",
        )
        assert config.smtp_configured

    def test_slack_configured_when_webhook_present(self):
        """Verify Slack is configured when webhook URL is set."""
        config = NotificationConfig(slack_webhook_url="https://hooks.slack.com/test")
        assert config.slack_configured

    def test_webhook_configured_when_url_present(self):
        """Verify webhook is configured when URL is set."""
        config = NotificationConfig(webhook_url="https://example.com/webhook")
        assert config.webhook_configured

    def test_smtp_configured_requires_username_password(self):
        """Verify SMTP requires username and password."""
        config = NotificationConfig(
            smtp_host="smtp.example.com",
            smtp_from="alerts@example.com",
            smtp_username="user",
        )
        assert not config.smtp_configured  # Missing password

    def test_smtp_configured_true_when_all_credentials_present(self):
        """Verify SMTP is configured when all credentials are present."""
        config = NotificationConfig(
            smtp_host="smtp.example.com",
            smtp_from="alerts@example.com",
            smtp_username="user",
            smtp_password="pass",
        )
        assert config.smtp_configured


class TestFormatAlertMessage:
    """Tests for alert message formatting."""

    def test_format_alert_message_returns_correct_dict(self, alert_instance):
        """Verify alert is formatted correctly for delivery."""
        result = format_alert_message(alert_instance)

        assert result["title"] == "Suspicious IOC Detected: IP_ADDRESS"
        assert result["severity"] == Severity.CRITICAL.value
        assert result["risk_score"] == 85
        assert result["alert_id"] == 1
        assert result["threat_id"] == 1
        assert result["status"] == AlertStatus.NEW.value


class TestSendEmail:
    """Tests for email notification."""

    @pytest.mark.anyio
    async def test_send_email_returns_false_when_not_configured(self, alert_instance):
        """Verify sends gracefully when not configured."""
        config = NotificationConfig()
        set_notification_config(config)

        result = await send_email(alert_instance, ["test@example.com"])
        assert result is False

    @pytest.mark.anyio
    async def test_send_email_sends_successfully_when_configured(self, alert_instance):
        """Verify email is sent when configured with proper credentials."""
        config = NotificationConfig(
            smtp_host="smtp.example.com",
            smtp_port=587,
            smtp_username="user",
            smtp_password="pass",
            smtp_from="from@example.com",
        )
        set_notification_config(config)

        with patch("smtplib.SMTP") as mock_smtp:
            mock_server = MagicMock()
            mock_smtp.return_value.__enter__.return_value = mock_server

            result = await send_email(alert_instance, ["to@example.com"])
            assert result is True
            mock_server.send_message.assert_called_once()


class TestSendSlackMessage:
    """Tests for Slack notification."""

    @pytest.mark.anyio
    async def test_send_slack_returns_false_when_not_configured(self, alert_instance):
        """Verify sends gracefully when Slack not configured."""
        config = NotificationConfig()
        set_notification_config(config)

        result = await send_slack_message(alert_instance)
        assert result is False

    @pytest.mark.anyio
    async def test_send_slack_sends_successfully_when_configured(self, alert_instance):
        """Verify Slack message is sent when configured."""
        config = NotificationConfig(
            slack_webhook_url="https://hooks.slack.com/services/test",
        )
        set_notification_config(config)

        with patch("httpx.AsyncClient") as mock_http:
            mock_response = MagicMock()
            mock_response.raise_for_status = MagicMock()
            mock_client = MagicMock()
            mock_client.post = AsyncMock(return_value=mock_response)
            mock_http.return_value.__aenter__.return_value = mock_client

            result = await send_slack_message(alert_instance)
            assert result is True


class TestSendWebhook:
    """Tests for webhook notification."""

    @pytest.mark.anyio
    async def test_send_webhook_returns_false_when_not_configured(self, alert_instance):
        """Verify sends gracefully when webhook not configured."""
        config = NotificationConfig()
        set_notification_config(config)

        result = await send_webhook(alert_instance)
        assert result is False

    @pytest.mark.anyio
    async def test_send_webhook_sends_successfully_when_configured(self, alert_instance):
        """Verify webhook is sent when configured."""
        config = NotificationConfig(
            webhook_url="https://example.com/webhook",
        )
        set_notification_config(config)

        with patch("httpx.AsyncClient") as mock_http:
            mock_response = MagicMock()
            mock_response.raise_for_status = MagicMock()
            mock_client = MagicMock()
            mock_client.post = AsyncMock(return_value=mock_response)
            mock_http.return_value.__aenter__.return_value = mock_client

            result = await send_webhook(alert_instance)
            assert result is True


class TestNotifyAlert:
    """Tests for unified notification dispatch."""

    @pytest.mark.anyio
    async def test_notify_all_channels(self, alert_instance):
        """Verify notifications are dispatched to all specified channels."""
        config = NotificationConfig(
            smtp_host="smtp.example.com",
            smtp_from="alerts@example.com",
            smtp_username="user",
            smtp_password="pass",
            slack_webhook_url="https://hooks.slack.com/test",
            webhook_url="https://example.com/webhook",
        )
        set_notification_config(config)

        with patch("smtplib.SMTP"):
            with patch("httpx.AsyncClient") as mock_http:
                mock_response = MagicMock()
                mock_response.raise_for_status = MagicMock()
                mock_client = MagicMock()
                mock_client.post = AsyncMock(return_value=mock_response)
                mock_http.return_value.__aenter__.return_value = mock_client

                results = await notify_alert(
                    alert_instance,
                    channels=["email", "slack", "webhook"],
                    recipients=["test@example.com"],
                )

                assert results["email"] is True
                assert results["slack"] is True
                assert results["webhook"] is True

    @pytest.mark.anyio
    async def test_notify_no_channels_specified(self, alert_instance):
        """Verify empty channels result in no notifications."""
        results = await notify_alert(
            alert_instance, channels=[], recipients=[],
        )
        assert results["email"] is False
        assert results["slack"] is False
        assert results["webhook"] is False