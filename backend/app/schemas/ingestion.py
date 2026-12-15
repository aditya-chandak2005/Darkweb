"""Request and response schemas for the first ingestion workflow."""

from pydantic import BaseModel, ConfigDict, Field

from backend.app.models.enums import Severity
from backend.app.schemas.intelligence import IntelligenceRead


class IngestionRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    source_id: int = Field(gt=0)
    title: str = Field(min_length=1, max_length=500)
    content: str = Field(min_length=1, max_length=200_000)
    external_id: str | None = Field(default=None, max_length=255)
    threat_type: str | None = Field(default=None, max_length=100)
    severity: Severity = Severity.LOW


class IngestionResult(BaseModel):
    duplicate: bool
    message: str
    intelligence: IntelligenceRead
