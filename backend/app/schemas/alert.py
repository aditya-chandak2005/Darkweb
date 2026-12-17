from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, HttpUrl, model_validator


class AlertRead(BaseModel):
    """Alert data returned from persistence."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    threat_id: int
    title: str
    description: str
    severity: str
    risk_score: int
    status: str
    assigned_department: Optional[str] = None
    created_at: datetime
    acknowledged_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None


class AlertUpdate(BaseModel):
    """Validation schema for updating an existing alert."""

    model_config = ConfigDict(str_strip_whitespace=True)

    title: str | None = Field(default=None, max_length=500)
    description: str | None = None
    severity: str | None = None
    risk_score: int | None = Field(default=None, ge=0, le=100)
    status: str | None = None
    assigned_department: str | None = Field(default=None, max_length=150)


class NotificationRequest(BaseModel):
    """Request body for sending an alert notification.

    Channels are selected explicitly; email additionally requires recipients.
    """

    model_config = ConfigDict(str_strip_whitespace=True)

    channels: list[Literal["email", "slack", "webhook"]] = Field(
        default_factory=list,
        description="Notification channels to use",
    )
    recipients: list[EmailStr] = Field(
        default_factory=list,
        description="Email recipients (required for the email channel)",
    )
    slack_channel: str | None = Field(
        default=None,
        max_length=100,
        description="Optional Slack channel override",
    )
    webhook_url: HttpUrl | None = Field(
        default=None,
        description="Optional webhook URL override",
    )

    @model_validator(mode="after")
    def validate_channel_requirements(self) -> "NotificationRequest":
        """Email channel requires at least one recipient."""
        if "email" in self.channels and not self.recipients:
            raise ValueError(
                "recipients are required when the 'email' channel is selected"
            )
        return self


class NotificationChannelStatus(BaseModel):
    """Configured/active state of a single notification channel."""

    name: Literal["email", "slack", "webhook"]
    configured: bool


class NotificationConfigStatus(BaseModel):
    """Status of all notification channels and global notification toggle."""

    notifications_enabled: bool
    channels: list[NotificationChannelStatus]


class NotificationResponse(BaseModel):
    """Per-channel delivery results for a notification request."""

    alert_id: int
    channels_requested: list[str]
    results: dict[str, bool]
    all_delivered: bool


__all__ = [
    "AlertRead",
    "AlertUpdate",
    "NotificationRequest",
    "NotificationResponse",
    "NotificationChannelStatus",
    "NotificationConfigStatus",
]
