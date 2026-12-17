"""Extracted observables and named entities."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.connection import Base
from backend.app.models.common import utcnow
from backend.app.models.enums import EntityType

if TYPE_CHECKING:
    from backend.app.models.intelligence import Intelligence


class Entity(Base):
    __tablename__ = "entities"
    __table_args__ = (
        CheckConstraint(
            "confidence >= 0 AND confidence <= 100", name="ck_entities_confidence"
        ),
        UniqueConstraint(
            "entity_type", "normalized_value", name="uq_entities_type_normalized_value"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    entity_type: Mapped[EntityType] = mapped_column(
        Enum(
            EntityType,
            name="entity_type",
            native_enum=False,
            create_constraint=True,
            validate_strings=True,
        ),
        nullable=False,
    )
    entity_value: Mapped[str] = mapped_column(String(500), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(500), nullable=False)
    confidence: Mapped[int] = mapped_column(
        Integer, default=50, server_default="50", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        server_default=func.now(),
        nullable=False,
    )

    intelligence_items: Mapped[list[Intelligence]] = relationship(
        secondary="intelligence_entities",
        back_populates="entities",
    )
