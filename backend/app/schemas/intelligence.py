"""Validated API-facing intelligence payloads."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.models.enums import ProcessingStatus, Severity


class IntelligenceCreate(BaseModel):
    """Input accepted by a future ingestion API after source authorization."""

    model_config = ConfigDict(str_strip_whitespace=True)

    source_id: int = Field(gt=0)
    external_id: str | None = Field(default=None, max_length=255)
    title: str = Field(min_length=1, max_length=500)
    original_content: str = Field(min_length=1)
    normalized_content: str | None = None
    content_fingerprint: str = Field(pattern=r"^[A-Fa-f0-9]{64}$")
    threat_type: str | None = Field(default=None, max_length=100)
    severity: Severity = Severity.LOW
    risk_score: int = Field(default=0, ge=0, le=100)
    processing_status: ProcessingStatus = ProcessingStatus.NEW
    collected_at: datetime | None = None
    analyzed_at: datetime | None = None

    @field_validator("content_fingerprint")
    @classmethod
    def normalise_fingerprint(cls, value: str) -> str:
        return value.lower()

    @field_validator("collected_at", "analyzed_at")
    @classmethod
    def normalise_timestamp(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        # SQLite strips timezone metadata from DateTime values. The application
        # stores these timestamps in UTC, so restore UTC when reading them back.
        if value.tzinfo is None or value.utcoffset() is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class IntelligenceRead(IntelligenceCreate):
    """Intelligence data returned from persistence."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    collected_at: datetime
    created_at: datetime
    updated_at: datetime
