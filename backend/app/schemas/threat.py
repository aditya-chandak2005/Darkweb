from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class ThreatRead(BaseModel):
    """Threat assessment data returned from persistence."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    intelligence_id: int
    threat_category: str
    severity: str
    risk_score: int
    confidence: int
    target_sector: Optional[str] = None
    target_name: Optional[str] = None
    analysis_summary: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class ThreatScoreFactors(BaseModel):
    """Factors considered when computing threat risk scores."""

    model_config = ConfigDict(str_strip_whitespace=True)

    base_risk: int = Field(
        ge=0, le=100, description="Base risk level from intelligence source"
    )
    confidence_factor: int = Field(
        ge=0, le=100, description="Confidence in threat assessment"
    )
    severity_boost: int = Field(
        default=0, ge=0, description="Additional risk multiplier for severity"
    )
    sector_vulnerability: int = Field(
        default=0, ge=0, le=50, description="Vulnerability factor for target sector"
    )
    temporal_degradation: float = Field(
        default=1.0, ge=0.0, description="Risk decay over time (0.0-1.0)"
    )


__all__ = ["ThreatRead", "ThreatScoreFactors"]
