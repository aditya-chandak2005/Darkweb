"""Analyst or automated threat assessments derived from intelligence."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.connection import Base
from backend.app.models.common import utcnow
from backend.app.models.enums import Severity

if TYPE_CHECKING:
    from backend.app.models.alert import Alert
    from backend.app.models.intelligence import Intelligence


class Threat(Base):
    __tablename__ = "threats"
    __table_args__ = (
        CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100", name="ck_threats_risk_score"
        ),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 100", name="ck_threats_confidence"
        ),
        UniqueConstraint("intelligence_id", name="uq_threats_intelligence_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    intelligence_id: Mapped[int] = mapped_column(
        ForeignKey("intelligence.id", ondelete="RESTRICT"), nullable=False
    )
    threat_category: Mapped[str] = mapped_column(String(100), nullable=False)
    severity: Mapped[Severity] = mapped_column(
        Enum(
            Severity,
            name="threat_severity",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
        ),
        nullable=False,
    )
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    target_sector: Mapped[str | None] = mapped_column(String(100), nullable=True)
    target_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    analysis_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        onupdate=utcnow,
        server_default=func.now(),
        nullable=False,
    )

    intelligence: Mapped[Intelligence] = relationship(back_populates="threat")
    alerts: Mapped[list[Alert]] = relationship(back_populates="threat")
