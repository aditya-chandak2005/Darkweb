"""Normalized intelligence records and their relationships."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, Enum, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.connection import Base
from backend.app.models.associations import intelligence_entities
from backend.app.models.common import utcnow
from backend.app.models.enums import ProcessingStatus, Severity

if TYPE_CHECKING:
    from backend.app.models.entity import Entity
    from backend.app.models.source import Source
    from backend.app.models.threat import Threat


class Intelligence(Base):
    __tablename__ = "intelligence"
    __table_args__ = (
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="ck_intelligence_risk_score"),
        UniqueConstraint("source_id", "external_id", name="uq_intelligence_source_external_id"),
        Index(
            "uq_intelligence_source_content_fingerprint",
            "source_id",
            "content_fingerprint",
            unique=True,
        ),
        Index("ix_intelligence_content_fingerprint", "content_fingerprint"),
        Index("ix_intelligence_processing_status", "processing_status"),
        Index("ix_intelligence_severity", "severity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(
        ForeignKey("sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    external_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    original_content: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_content: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    threat_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, name="severity", native_enum=False, create_constraint=True, validate_strings=True),
        default=Severity.LOW,
        server_default=Severity.LOW.value,
        nullable=False,
    )
    risk_score: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    processing_status: Mapped[ProcessingStatus] = mapped_column(
        Enum(ProcessingStatus, name="processing_status", native_enum=False, create_constraint=True, validate_strings=True),
        default=ProcessingStatus.NEW,
        server_default=ProcessingStatus.NEW.value,
        nullable=False,
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=func.now(), nullable=False
    )
    analyzed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, server_default=func.now(), nullable=False
    )

    source: Mapped[Source] = relationship(back_populates="intelligence_items")
    entities: Mapped[list[Entity]] = relationship(
        secondary=intelligence_entities,
        back_populates="intelligence_items",
    )
    threat: Mapped[Threat | None] = relationship(back_populates="intelligence", uselist=False)
