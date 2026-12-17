"""Schemas for authorized feed collection operations."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class CisaKevCollectionResult(BaseModel):
    source_id: int
    catalog_version: str
    catalog_released_at: datetime
    catalog_count: int
    records_received: int
    records_inserted: int
    records_duplicated: int
    records_updated: int
    records_skipped: int
    collected_at: datetime
    source_url: str


class CollectorStatus(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    source_identifier: str
    is_active: bool
    last_collected_at: datetime | None
