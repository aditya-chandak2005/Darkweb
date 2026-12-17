"""Schemas for the official CERT-In public advisory index collector."""

from datetime import datetime
from pydantic import BaseModel, ConfigDict


class CertInCollectionResult(BaseModel):
    source_id: int
    year: int
    records_received: int
    records_inserted: int
    records_duplicated: int
    records_updated: int
    records_skipped: int
    collected_at: datetime
    source_url: str


class CertInCollectorStatus(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    source_identifier: str
    is_active: bool
    last_collected_at: datetime | None
