"""Validated API-facing source payloads."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.models.enums import SourceType


class SourceCreate(BaseModel):
    """Validated input for registering an authorized intelligence source."""

    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=150)
    source_type: SourceType
    description: str | None = None
    source_identifier: str = Field(min_length=1, max_length=255)
    reliability_score: int = Field(default=50, ge=0, le=100)
    is_active: bool = True
    last_collected_at: datetime | None = None

    @field_validator("last_collected_at")
    @classmethod
    def normalise_collection_time(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("last_collected_at must include a timezone.")
        return value.astimezone(timezone.utc)


class SourceRead(SourceCreate):
    """Source data returned from persistence."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime
