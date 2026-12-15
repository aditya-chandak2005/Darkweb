"""Association tables for intelligence relationships."""

from sqlalchemy import Column, ForeignKey, Index, Integer, Table

from backend.app.database.connection import Base


intelligence_entities = Table(
    "intelligence_entities",
    Base.metadata,
    Column(
        "intelligence_id",
        Integer,
        ForeignKey("intelligence.id", ondelete="RESTRICT"),
        primary_key=True,
    ),
    Column(
        "entity_id",
        Integer,
        ForeignKey("entities.id", ondelete="RESTRICT"),
        primary_key=True,
    ),
    Index("ix_intelligence_entities_entity_id", "entity_id"),
)
