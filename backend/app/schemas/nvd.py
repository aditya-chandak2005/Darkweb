"""Request and response schemas for NVD CVE enrichment."""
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
    collected_at: datetime
    source_url: str
