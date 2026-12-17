"""Tests for incremental NVD modified-CVE synchronization."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy import event

from backend.app.database.connection import Base
from backend.app.models import CollectorState, Intelligence
from backend.app.services.nvd_sync import (
    NvdSyncError,
    build_nvd_sync_url,
    sync_nvd_modified_cves,
)


@pytest.fixture()
def session(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'nvd-sync.db').as_posix()}")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    with Session(engine) as db:
        yield db
    engine.dispose()


def _record(cve_id):
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": "Incremental test CVE"}],
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": 8.8, "baseSeverity": "HIGH"}}
                ]
            },
        }
    }


def test_sync_ingests_modified_cves_and_saves_checkpoint(session):
    now = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    calls = []

    def fake_page(start, end, start_index, page_size):
        calls.append((start, end, start_index, page_size))
        return {
            "totalResults": 2,
            "vulnerabilities": [
                {"cve": _record("CVE-2024-10001")["cve"]},
                {"cve": _record("CVE-2024-10002")["cve"]},
            ],
        }

    result = sync_nvd_modified_cves(
        session,
        now=now,
        page_size=10,
        fetch_page=fake_page,
        sleep=lambda _: None,
    )

    assert result.records_received == 2
    assert result.records_inserted == 2
    assert result.records_duplicated == 0
    assert result.pages_fetched == 1
    assert len(session.scalars(select(Intelligence)).all()) == 2
    state = session.get(CollectorState, "nvd")
    assert state.last_successful_sync_at.replace(
        tzinfo=timezone.utc
    ) == now - timedelta(minutes=2)
    assert calls[0][2] == 0


def test_sync_paginates_and_uses_previous_checkpoint_with_overlap(session):
    previous = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
    session.add(CollectorState(source_key="nvd", last_successful_sync_at=previous))
    session.commit()
    now = previous + timedelta(hours=1)
    calls = []

    def fake_page(start, end, start_index, page_size):
        calls.append(start_index)
        if start_index == 0:
            return {
                "totalResults": 2,
                "vulnerabilities": [{"cve": _record("CVE-2024-20001")["cve"]}],
            }
        return {
            "totalResults": 2,
            "vulnerabilities": [{"cve": _record("CVE-2024-20002")["cve"]}],
        }

    result = sync_nvd_modified_cves(
        session,
        now=now,
        page_size=1,
        fetch_page=fake_page,
        sleep=lambda _: None,
    )

    assert calls == [0, 1]
    assert result.pages_fetched == 2
    assert result.window_start == previous - timedelta(minutes=2)
    assert result.records_inserted == 2


def test_sync_does_not_advance_checkpoint_when_page_fails(session):
    now = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    calls = 0

    def failing_page(start, end, start_index, page_size):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {
                "totalResults": 2,
                "vulnerabilities": [{"cve": _record("CVE-2024-30001")["cve"]}],
            }
        raise NvdSyncError("simulated page failure")

    with pytest.raises(NvdSyncError, match="simulated page failure"):
        sync_nvd_modified_cves(
            session,
            now=now,
            page_size=1,
            fetch_page=failing_page,
            sleep=lambda _: None,
        )

    assert session.get(CollectorState, "nvd") is None


def test_nvd_sync_window_cannot_exceed_120_days():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(NvdSyncError, match="120 days"):
        build_nvd_sync_url(start, start + timedelta(days=121), 0)
