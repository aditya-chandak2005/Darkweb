"""Database-model and migration tests using only temporary SQLite databases."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import sqlite3

from alembic import command
from alembic.config import Config
from pydantic import ValidationError
import pytest
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.database.connection import Base, create_database_engine
from backend.app.models import Alert, Entity, Intelligence, Source, Threat
from backend.app.models.enums import (
    AlertStatus,
    EntityType,
    ProcessingStatus,
    Severity,
    SourceType,
)
from backend.app.schemas.intelligence import IntelligenceCreate
from backend.app.schemas.source import SourceCreate


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _sqlite_url(database_path: Path) -> str:
    return f"sqlite:///{database_path.as_posix()}"


def _fingerprint(content: str) -> str:
    return sha256(content.encode("utf-8")).hexdigest()


@pytest.fixture()
def session(tmp_path: Path):
    engine = create_database_engine(_sqlite_url(tmp_path / "models.db"))
    Base.metadata.create_all(engine)
    with Session(engine) as database_session:
        yield database_session
    engine.dispose()


def test_connection_and_cti_relationships(session: Session) -> None:
    assert session.execute(text("SELECT 1")).scalar_one() == 1

    source = Source(
        name="SIH demonstration feed",
        source_type=SourceType.SIMULATED,
        source_identifier="simulated:demo-feed",
        reliability_score=85,
    )
    intelligence = Intelligence(
        source=source,
        title="Potential credential sale",
        original_content="Synthetic evidence mentioning example.org",
        normalized_content="Synthetic evidence mentioning example.org",
        content_fingerprint=_fingerprint("Synthetic evidence mentioning example.org"),
        severity=Severity.HIGH,
        risk_score=78,
        processing_status=ProcessingStatus.ANALYZED,
    )
    entity = Entity(
        entity_type=EntityType.DOMAIN,
        entity_value="Example.ORG",
        normalized_value="example.org",
        confidence=91,
    )
    intelligence.entities.append(entity)
    threat = Threat(
        intelligence=intelligence,
        threat_category="Credential exposure",
        severity=Severity.HIGH,
        risk_score=78,
        confidence=82,
        target_sector="Technology",
        target_name="Example Organization",
        analysis_summary="The mention is an unverified target reference, not proof of compromise.",
    )
    alert = Alert(
        threat=threat,
        title="Review potential credential exposure",
        description="Synthetic SIH demonstration alert.",
        severity=Severity.HIGH,
        risk_score=78,
        status=AlertStatus.NEW,
    )
    session.add(alert)
    session.commit()

    stored = session.scalar(
        select(Intelligence).where(Intelligence.id == intelligence.id)
    )
    assert stored is not None
    assert stored.source == source
    assert stored.entities == [entity]
    assert stored.threat == threat
    assert threat.alerts == [alert]


def test_source_scoped_fingerprint_is_unique(session: Session) -> None:
    source = Source(
        name="Primary synthetic source",
        source_type=SourceType.SIMULATED,
        source_identifier="simulated:duplicates",
        reliability_score=70,
    )
    second_source = Source(
        name="Independent synthetic source",
        source_type=SourceType.SIMULATED,
        source_identifier="simulated:independent-duplicates",
        reliability_score=70,
    )
    content = "Repeated synthetic report"
    fingerprint = _fingerprint(content)
    session.add(
        Intelligence(
            source=source,
            title="First copy",
            original_content=content,
            normalized_content=content,
            content_fingerprint=fingerprint,
        )
    )
    session.commit()

    session.add(
        Intelligence(
            source=source,
            title="Duplicate from the same source",
            original_content=content,
            normalized_content=content,
            content_fingerprint=fingerprint,
        )
    )
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()

    session.add(
        Intelligence(
            source=second_source,
            title="Matching evidence from an independent source",
            original_content=content,
            normalized_content=content,
            content_fingerprint=fingerprint,
        )
    )
    session.commit()
    assert session.scalars(
        select(Intelligence).where(Intelligence.content_fingerprint == fingerprint)
    ).all()


def test_foreign_keys_are_enforced(session: Session) -> None:
    session.add(
        Intelligence(
            source_id=99999,
            title="Invalid relationship",
            original_content="Synthetic content",
            content_fingerprint=_fingerprint("Synthetic content"),
        )
    )
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_input_schemas_validate_fingerprint_scores_and_timestamps() -> None:
    fingerprint = "A" * 64
    source = SourceCreate(
        name="  Validated feed  ",
        source_type=SourceType.SIMULATED,
        source_identifier="simulated:validated",
        reliability_score=90,
        last_collected_at="2026-12-15T10:00:00+05:30",
    )
    intelligence = IntelligenceCreate(
        source_id=1,
        title="Synthetic report",
        original_content="Synthetic content",
        content_fingerprint=fingerprint,
        collected_at="2026-12-15T10:00:00+05:30",
    )
    assert source.name == "Validated feed"
    assert (
        source.last_collected_at is not None
        and source.last_collected_at.utcoffset().total_seconds() == 0
    )
    assert intelligence.content_fingerprint == fingerprint.lower()
    assert (
        intelligence.collected_at is not None
        and intelligence.collected_at.utcoffset().total_seconds() == 0
    )

    with pytest.raises(ValidationError):
        IntelligenceCreate(
            source_id=0,
            title="Invalid report",
            original_content="Synthetic content",
            content_fingerprint="not-a-fingerprint",
            risk_score=101,
        )


def test_migration_preserves_a_legacy_intelligence_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "legacy.db"
    connection = sqlite3.connect(database_path)
    connection.executescript(
        """
        CREATE TABLE intelligence (
            id INTEGER NOT NULL PRIMARY KEY,
            source VARCHAR(100) NOT NULL,
            title VARCHAR(500) NOT NULL,
            content TEXT NOT NULL,
            threat_type VARCHAR(100),
            severity VARCHAR(20) NOT NULL,
            risk_score INTEGER NOT NULL,
            status VARCHAR(30) NOT NULL,
            created_at DATETIME NOT NULL
        );
        CREATE INDEX ix_intelligence_id ON intelligence (id);
        """
    )
    connection.execute(
        """
        INSERT INTO intelligence
            (id, source, title, content, threat_type, severity, risk_score, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            7,
            "Legacy simulated feed",
            "Legacy evidence",
            "Legacy report content",
            "PHISHING",
            "HIGH",
            88,
            "ANALYZED",
            "2026-01-01 00:00:00",
        ),
    )
    connection.commit()
    connection.close()

    monkeypatch.setenv("DARKWEB_DATABASE_URL", _sqlite_url(database_path))
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    command.upgrade(config, "head")

    migration_engine = create_engine(_sqlite_url(database_path))
    schema = inspect(migration_engine)
    assert {
        "sources",
        "intelligence",
        "entities",
        "intelligence_entities",
        "threats",
        "alerts",
        "collection_runs",
        "collector_states",
    }.issubset(set(schema.get_table_names()))
    fingerprint_index = next(
        index
        for index in schema.get_indexes("intelligence")
        if index["name"] == "uq_intelligence_source_content_fingerprint"
    )
    assert bool(fingerprint_index["unique"])
    with Session(migration_engine) as migrated_session:
        record = migrated_session.scalar(
            select(Intelligence).where(Intelligence.id == 7)
        )
        assert record is not None
        assert record.source.name == "Legacy simulated feed"
        assert record.title == "Legacy evidence"
        assert record.original_content == "Legacy report content"
        assert record.processing_status == ProcessingStatus.ANALYZED
        assert record.content_fingerprint == _fingerprint("Legacy report content")
        # Verify migration ran to head
        revision = migrated_session.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()
        assert revision is not None
        assert revision.startswith("20261217"), (
            f"Expected head migration, got {revision}"
        )
    migration_engine.dispose()
