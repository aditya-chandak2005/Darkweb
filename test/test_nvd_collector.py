"""Tests for the NVD CVE API adapter."""

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy import event

from backend.app.database.connection import Base
from backend.app.models import Intelligence
from backend.app.services.nvd import (
    NvdApiError,
    collect_nvd_cve,
)


@pytest.fixture()
def session(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'nvd.db').as_posix()}")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    with Session(engine) as db:
        yield db
    engine.dispose()


def sample_nvd(cve_id="CVE-2024-12345"):
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "descriptions": [
                        {"lang": "en", "value": "Example vulnerability description."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                        ]
                    },
                    "weaknesses": [],
                    "references": [],
                }
            }
        ]
    }


def test_nvd_record_is_stored_with_cvss_details(session):
    result = collect_nvd_cve(session, "CVE-2024-12345", sample_nvd())
    assert result.cvss_version == "3.1"
    assert result.cvss_score == 9.8
    assert result.cvss_severity == "CRITICAL"
    assert result.records_inserted == 1
    record = session.scalar(select(Intelligence))
    assert record.external_id == "CVE-2024-12345"
    assert "Example vulnerability description" in record.original_content
    assert record.severity.value == "CRITICAL"


def test_repeated_nvd_lookup_is_deduplicated(session):
    collect_nvd_cve(session, "CVE-2024-12345", sample_nvd())
    result = collect_nvd_cve(session, "CVE-2024-12345", sample_nvd())
    assert result.records_inserted == 0
    assert result.records_duplicated == 1
    assert len(session.scalars(select(Intelligence)).all()) == 1


def test_missing_cve_is_reported(session):
    with pytest.raises(NvdApiError, match="no record"):
        collect_nvd_cve(session, "CVE-2024-12345", {"vulnerabilities": []})


def test_invalid_cve_identifier_is_rejected(session):
    with pytest.raises(NvdApiError, match="valid CVE"):
        collect_nvd_cve(session, "not-a-cve", {"vulnerabilities": []})
