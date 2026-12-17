"""Import all SQLAlchemy models so Alembic receives complete metadata."""

from backend.app.models.alert import Alert
from backend.app.models.collection_run import CollectionRun
from backend.app.models.collector_state import CollectorState
from backend.app.models.entity import Entity
from backend.app.models.intelligence import Intelligence
from backend.app.models.source import Source
from backend.app.models.threat import Threat

__all__ = [
    "Alert",
    "CollectionRun",
    "CollectorState",
    "Entity",
    "Intelligence",
    "Source",
    "Threat",
]
