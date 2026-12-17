"""Response schemas for collector automation and execution history."""

from datetime import datetime
from pydantic import BaseModel, ConfigDict


class CollectionRunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_key: str
    source_id: int | None
    trigger: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    duration_ms: int | None
    records_received: int
    records_inserted: int
    records_duplicated: int
    records_skipped: int
    error_message: str | None


class CollectorScheduleRead(BaseModel):
    source_key: str
    enabled: bool
    interval_minutes: int | None
    next_run_at: datetime | None


class AutomationStatusRead(BaseModel):
    scheduler_running: bool
    schedules: list[CollectorScheduleRead]
