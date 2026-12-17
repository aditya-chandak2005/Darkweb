"""Tests for deterministic IOC extraction and analysis persistence."""

import pytest
from sqlalchemy import create_engine, select, event
from sqlalchemy.orm import Session

from backend.app.database.connection import Base
from backend.app.models import Entity, Intelligence, Source
from backend.app.models.enums import ProcessingStatus, SourceType
from backend.app.schemas.ingestion import IngestionRequest
from backend.app.services.analysis import (
    IntelligenceNotFoundError,
    analyze_intelligence,
    analyze_pending_intelligence,
    extract_indicators,
)
from backend.app.services.ingestion import ingest_intelligence


@pytest.fixture()
def session(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'analysis.db').as_posix()}")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    with Session(engine) as db:
        yield db
    engine.dispose()


def _ingest(session, content):
    source = session.scalar(
        select(Source).where(Source.source_identifier == "test:analysis")
    )
    if source is None:
        source = Source(
            name="Analysis test feed",
            source_type=SourceType.SIMULATED,
            source_identifier="test:analysis",
        )
        session.add(source)
        session.commit()
        session.refresh(source)
    return ingest_intelligence(
        session,
        IngestionRequest(
            source_id=source.id,
            title="Synthetic IOC report",
            content=content,
        ),
    )[0]


def test_extracts_ip_domain_url_and_email():
    found = extract_indicators(
        "Contact security@example.org; C2 at 203.0.113.10; "
        "visit https://malicious.example.com/login"
    )
    types = {item["entity_type"].value for item in found}
    assert {"IP_ADDRESS", "DOMAIN", "URL", "EMAIL"}.issubset(types)


def test_rejects_invalid_ipv4_and_deduplicates_case_insensitively():
    found = extract_indicators("999.999.999.999 example.COM EXAMPLE.com")
    assert all(item["entity_type"].value != "IP_ADDRESS" for item in found)
    domains = [item for item in found if item["entity_type"].value == "DOMAIN"]
    assert len(domains) == 1
    assert domains[0]["normalized_value"] == "example.com"


def test_analysis_persists_entities_and_is_idempotent(session):
    record = _ingest(session, "Suspicious host 203.0.113.25 and user admin@example.org")
    first = analyze_intelligence(session, record.id)
    second = analyze_intelligence(session, record.id)
    assert first["indicators_found"] == 2
    assert second["indicators_found"] == 2
    assert len(session.scalars(select(Entity)).all()) == 2
    refreshed = session.get(Intelligence, record.id)
    assert refreshed.processing_status == ProcessingStatus.ANALYZED
    assert len(refreshed.entities) == 2
    assert refreshed.analyzed_at is not None


def test_batch_analysis_processes_only_new_records(session):
    _ingest(session, "Report with domain example.net")
    _ingest(session, "Report with IP 198.51.100.20")
    result = analyze_pending_intelligence(session, limit=10)
    assert result["records_considered"] == 2
    assert result["records_analyzed"] == 2
    assert result["records_failed"] == 0


def test_missing_intelligence_record_is_reported(session):
    with pytest.raises(IntelligenceNotFoundError):
        analyze_intelligence(session, 99999)
