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
