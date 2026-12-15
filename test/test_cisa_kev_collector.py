"""Tests for the CISA KEV public-feed adapter."""
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from backend.app.database.connection import Base
from backend.app.models import Intelligence, Source
from backend.app.services.cisa_kev import (
    CISA_SOURCE_IDENTIFIER,
    CisaKevFeedError,
    collect_cisa_kev,
)


@pytest.fixture()
def session(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'cisa-kev.db').as_posix()}")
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


def sample_record(cve="CVE-2025-12345"):
    return {
        "cveID": cve,
        "vendorProject": "Example Vendor",
        "product": "Example Product",
        "vulnerabilityName": "Example remote code execution",
        "dateAdded": "2025-01-10",
        "shortDescription": "A vulnerability used in real-world exploitation.",
        "requiredAction": "Apply vendor security updates.",
        "dueDate": "2025-02-01",
        "knownRansomwareCampaignUse": "Unknown",
        "cwes": ["CWE-94"],
    }


def sample_catalog(records=None):
    records = records if records is not None else [sample_record()]
    return {
        "catalogVersion": "2026.12.15",
        "dateReleased": "2026-12-15T12:00:00Z",
        "count": len(records),
        "vulnerabilities": records,
    }


def test_cisa_catalog_is_ingested_and_source_is_registered(session):
    result = collect_cisa_kev(session, sample_catalog())

    assert result.records_received == 1
    assert result.records_inserted == 1
    assert result.records_duplicated == 0
    assert result.records_skipped == 0
    source = session.scalar(select(Source).where(Source.source_identifier == CISA_SOURCE_IDENTIFIER))
    intelligence = session.scalar(select(Intelligence))
    assert source is not None
    assert source.last_collected_at is not None
    assert intelligence.external_id == "CVE-2025-12345"
    assert intelligence.threat_type == "VULNERABILITY_KEV"
    assert "Example Vendor" in intelligence.original_content


def test_second_collection_deduplicates_existing_cves(session):
    first = collect_cisa_kev(session, sample_catalog())
    second = collect_cisa_kev(session, sample_catalog())

    assert first.records_inserted == 1
    assert second.records_inserted == 0
    assert second.records_duplicated == 1
    assert len(session.scalars(select(Intelligence)).all()) == 1


def test_invalid_records_are_skipped_without_losing_valid_records(session):
    invalid = sample_record("not-a-cve")
    catalog = sample_catalog([sample_record(), invalid])

    result = collect_cisa_kev(session, catalog)

    assert result.records_inserted == 1
    assert result.records_skipped == 1


def test_catalog_count_mismatch_is_rejected(session):
    catalog = sample_catalog()
    catalog["count"] = 99

    with pytest.raises(CisaKevFeedError, match="count"):
        collect_cisa_kev(session, catalog)


def test_inactive_cisa_source_is_not_collected(session):
    from backend.app.models.enums import SourceType

    source = Source(
        name="CISA Known Exploited Vulnerabilities",
        source_type=SourceType.PUBLIC_FEED,
        source_identifier=CISA_SOURCE_IDENTIFIER,
        is_active=False,
    )
    session.add(source)
    session.commit()

    with pytest.raises(CisaKevFeedError, match="inactive"):
        collect_cisa_kev(session, sample_catalog())
