"""Alert records generated from threat assessments."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.connection import Base
from backend.app.models.common import utcnow
from backend.app.models.enums import AlertStatus, Severity

if TYPE_CHECKING:
    from backend.app.models.threat import Threat


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100", name="ck_alerts_risk_score"
        ),
        Index("ix_alerts_status", "status"),
        Index("ix_alerts_severity", "severity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    threat_id: Mapped[int] = mapped_column(
        ForeignKey("threats.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)

    # Convenience property for accessing intelligence_id through threat
    @property
    def intelligence_id(self) -> int | None:
        """Get the intelligence record ID through the threat relationship."""
        return self.threat.intelligence_id if self.threat else None

    severity: Mapped[Severity] = mapped_column(
        Enum(
            Severity,
            name="alert_severity",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
        ),
        nullable=False,
    )
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[AlertStatus] = mapped_column(
        Enum(
            AlertStatus,
            name="alert_status",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
        ),
        default=AlertStatus.NEW,
        server_default=AlertStatus.NEW.value,
        nullable=False,
    )
    assigned_department: Mapped[str | None] = mapped_column(String(150), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        server_default=func.now(),
        nullable=False,
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    threat: Mapped[Threat] = relationship(back_populates="alerts")
