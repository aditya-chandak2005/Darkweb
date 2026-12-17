"""Persistent checkpoints for incremental collectors."""

from datetime import datetime
from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column
from backend.app.database.connection import Base
from backend.app.models.common import utcnow


class CollectorState(Base):
    __tablename__ = "collector_states"

    source_key: Mapped[str] = mapped_column(String(40), primary_key=True)
    last_successful_sync_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )
