"""Tests for the CERT-In public advisory index adapter."""

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session

from backend.app.database.connection import Base
from backend.app.models import Intelligence, Source
from backend.app.services.cert_in import (
    CERT_IN_SOURCE_IDENTIFIER,
    CertInFeedError,
    collect_cert_in_advisories,
    parse_cert_in_advisories,
)


@pytest.fixture()
def session(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'cert-in.db').as_posix()}")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    with Session(engine) as db:
        yield db
    engine.dispose()


def sample_html():
    return """
    <html><body>
      <a href="/s2cMainServlet?VLCODE=CIAD-2026-0001&amp;pageid=PUBVLNOTES02">
        CERT-In Advisory CIAD-2026-0001 - Example vulnerability
      </a>
      <a href="https://evil.example/?id=CIAD-2026-0002">Ignore external link</a>
      <a href="/s2cMainServlet?VLCODE=CIAD-2025-0001">Wrong year</a>
    </body></html>
    """


def test_parser_keeps_only_official_advisories_for_requested_year():
    records = parse_cert_in_advisories(sample_html(), 2026)
    assert len(records) == 1
    assert records[0]["advisory_id"] == "CIAD-2026-0001"
    assert records[0]["url"].startswith("https://www.cert-in.org.in/")


def test_cert_in_advisories_are_ingested(session):
    result = collect_cert_in_advisories(session, year=2026, html=sample_html())
    assert result.records_received == 1
    assert result.records_inserted == 1
    source = session.scalar(
        select(Source).where(Source.source_identifier == CERT_IN_SOURCE_IDENTIFIER)
    )
    item = session.scalar(select(Intelligence))
    assert source is not None
    assert source.last_collected_at is not None
    assert item.external_id == "CIAD-2026-0001"
    assert item.threat_type == "CERTIN_ADVISORY"
    assert "source_page" in item.original_content


def test_repeated_collection_deduplicates_advisory(session):
    first = collect_cert_in_advisories(session, year=2026, html=sample_html())
    second = collect_cert_in_advisories(session, year=2026, html=sample_html())
    assert first.records_inserted == 1
    assert second.records_inserted == 0
    assert second.records_duplicated == 1


def test_empty_or_changed_page_is_rejected(session):
    with pytest.raises(CertInFeedError, match="No CERT-In advisory"):
        collect_cert_in_advisories(session, year=2026, html="<html></html>")
