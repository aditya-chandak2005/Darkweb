"""Tests for source-aware ingestion and duplicate handling."""

from hashlib import sha256

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from backend.app.database.connection import Base
from backend.app.models import Intelligence, Source
from backend.app.models.enums import SourceType
from backend.app.schemas.ingestion import IngestionRequest
from backend.app.services.ingestion import (
    SourceInactiveError,
    SourceNotFoundError,
    fingerprint_content,
    ingest_intelligence,
    normalize_content,
)


@pytest.fixture()
def session(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'ingestion.db').as_posix()}")
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    with Session(engine) as db:
        yield db
    engine.dispose()


def make_source(session, *, active=True):
    source = Source(
        name="Synthetic demonstration feed",
        source_type=SourceType.SIMULATED,
        source_identifier="simulated:ingestion-test",
        reliability_score=90,
        is_active=active,
    )
    session.add(source)
    session.commit()
    session.refresh(source)
    return source


def test_normalization_and_fingerprint_are_deterministic():
    normalized = normalize_content("  Suspicious   report\nfrom   example.org  ")
    assert normalized == "Suspicious report from example.org"
    assert fingerprint_content(normalized) == sha256(normalized.encode()).hexdigest()


def test_ingestion_persists_and_deduplicates_same_source(session):
    source = make_source(session)
    payload = IngestionRequest(
        source_id=source.id,
        title="Synthetic threat report",
        content="  Suspicious   report\nfrom example.org ",
        threat_type="PHISHING",
    )

    first, first_duplicate = ingest_intelligence(session, payload)
    second, second_duplicate = ingest_intelligence(session, payload)

    assert first_duplicate is False
    assert second_duplicate is True
    assert first.id == second.id
    assert first.original_content == payload.content
    assert first.normalized_content == "Suspicious report from example.org"
    assert first.content_fingerprint == fingerprint_content(first.normalized_content)
    assert len(session.scalars(select(Intelligence)).all()) == 1


def test_same_content_from_different_sources_is_not_suppressed(session):
    first_source = make_source(session)
    second_source = Source(
        name="Independent synthetic feed",
        source_type=SourceType.SIMULATED,
        source_identifier="simulated:independent-feed",
    )
    session.add(second_source)
    session.commit()
    payload_one = IngestionRequest(
        source_id=first_source.id, title="Report A", content="Same evidence"
    )
    payload_two = IngestionRequest(
        source_id=second_source.id, title="Report B", content="Same evidence"
    )

    first, duplicate_one = ingest_intelligence(session, payload_one)
    second, duplicate_two = ingest_intelligence(session, payload_two)

    assert not duplicate_one and not duplicate_two
    assert first.id != second.id
    assert first.content_fingerprint == second.content_fingerprint


def test_unknown_or_inactive_source_is_rejected(session):
    with pytest.raises(SourceNotFoundError):
        ingest_intelligence(
            session,
            IngestionRequest(
                source_id=1234, title="Report", content="Synthetic evidence"
            ),
        )

    inactive = make_source(session, active=False)
    with pytest.raises(SourceInactiveError):
        ingest_intelligence(
            session,
            IngestionRequest(
                source_id=inactive.id, title="Report", content="Synthetic evidence"
            ),
        )
