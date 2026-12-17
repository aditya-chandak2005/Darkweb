"""Request and response schemas for NVD CVE enrichment and synchronization."""

from datetime import datetime
from pydantic import BaseModel, Field


class NvdLookupRequest(BaseModel):
    cve_id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,19}$")


class NvdCollectionResult(BaseModel):
    source_id: int
    cve_id: str
    description: str
    cvss_version: str | None
    cvss_score: float | None
    cvss_severity: str | None
    records_inserted: int
    records_duplicated: int
    records_updated: int
    collected_at: datetime
    source_url: str


class NvdSyncResult(BaseModel):
    source_id: int
    window_start: datetime
    window_end: datetime
    pages_fetched: int
    records_received: int
    records_inserted: int
    records_duplicated: int
    records_updated: int
    records_skipped: int
    collected_at: datetime
    next_sync_from: datetime
    source_url: str
