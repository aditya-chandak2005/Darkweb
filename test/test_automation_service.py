"""Tests for persistent collector automation and execution history."""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models import CollectionRun
import backend.app.services.automation as automation


@pytest.fixture()
def test_session_factory(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(automation, "SessionLocal", factory)
    yield factory
    engine.dispose()


def test_successful_collector_run_is_persisted(test_session_factory, monkeypatch):
    def fake_collect(db):
        return SimpleNamespace(
            source_id=7,
            records_received=15,
            records_inserted=7,
            records_duplicated=5,
            records_updated=3,
            records_skipped=0,
        )

    monkeypatch.setattr(automation, "collect_cisa_kev", fake_collect)
    result = automation.execute_collector("cisa-kev", trigger="MANUAL")

    assert result["status"] == "SUCCESS"
    assert result["records_updated"] == 3
    with test_session_factory() as db:
        run = db.scalar(select(CollectionRun))
        assert run.source_id == 7
        assert run.trigger == "MANUAL"
        assert run.status == "SUCCESS"
        assert run.records_received == 15
        assert run.records_inserted == 7
        assert run.records_duplicated == 5
        assert run.records_updated == 3
        assert run.records_skipped == 0
        assert run.finished_at is not None
        assert run.duration_ms is not None


def test_failed_collector_is_recorded_without_raising(test_session_factory, monkeypatch):
    def fail_collect(db):
        raise RuntimeError("simulated upstream outage")

    monkeypatch.setattr(automation, "collect_cisa_kev", fail_collect)
    result = automation.execute_collector("cisa-kev")

    assert result["status"] == "FAILED"
    with test_session_factory() as db:
        run = db.scalar(select(CollectionRun))
        assert run.status == "FAILED"
        assert "simulated upstream outage" in run.error_message
        assert run.finished_at is not None


def test_unknown_collector_is_rejected():
    with pytest.raises(ValueError, match="Unsupported automated collector"):
        automation.execute_collector("unknown")


def test_schedule_intervals_are_configurable_and_bounded(monkeypatch):
    monkeypatch.setenv("DARKWEB_CISA_INTERVAL_MINUTES", "45")
    monkeypatch.setenv("DARKWEB_CERTIN_INTERVAL_MINUTES", "90")
    assert automation.get_schedule_config() == {"cisa-kev": 45, "cert-in": 90, "nvd": 720}

    monkeypatch.setenv("DARKWEB_CISA_INTERVAL_MINUTES", "2")
    with pytest.raises(ValueError, match="greater than or equal to 5"):
        automation.get_schedule_config()
