"""API response schemas for explainable intelligence analysis."""

from datetime import datetime
from pydantic import BaseModel


class ExtractedEntityRead(BaseModel):
    id: int
    entity_type: str
    entity_value: str
    normalized_value: str
    confidence: int


class IntelligenceAnalysisRead(BaseModel):
    intelligence_id: int
    processing_status: str
    analyzed_at: datetime
    indicators_found: int
    entities: list[ExtractedEntityRead]
    analysis_method: str
    limitations: list[str]


class BatchAnalysisRead(BaseModel):
    records_considered: int
    records_analyzed: int
    records_failed: int
    results: list[dict]


class IntelligenceVersionRead(BaseModel):
    """Version history and lineage for an intelligence record."""

    id: int
    version: int
    title: str
    original_content: str | None = None
    normalized_content: str | None = None
    threat_type: str | None = None
    severity: str | None = None
    risk_score: int
    processing_status: str
    collected_at: datetime
    analyzed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    previous_version_id: int | None = None
    next_version_id: int | None = None

    model_config = {"from_attributes": True}


class IntelligenceVersionHistory(BaseModel):
    """Complete version history with chronological ordering."""

    current_version_id: int
    current_version: IntelligenceVersionRead
    previous_versions: list[IntelligenceVersionRead]
    version_count: int
