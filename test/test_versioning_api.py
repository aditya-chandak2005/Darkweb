"""API tests for intelligence versioning endpoints.

Uses FastAPI TestClient with an in-memory SQLite database and dependency
override so tests never touch the real database.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.api.routes import router as cti_router
from backend.app.database.connection import Base, get_db
from backend.app.models import Intelligence, Source
from backend.app.models.enums import Severity


@pytest.fixture()
def client():
    """Create a TestClient backed by an isolated in-memory database."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def override_get_db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app = FastAPI()
    app.include_router(cti_router)
    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    engine.dispose()


def _create_source(db_session) -> Source:
    source = Source(
        name="Test Feed",
        source_type="SIMULATED",
        source_identifier="test:versioning-api",
    )
    db_session.add(source)
    db_session.commit()
    return source


def _create_intelligence(db_session, source: Source, **overrides) -> Intelligence:
    defaults = {
        "title": "Original threat report",
        "original_content": "Malicious activity detected at 185.220.101.5",
        "normalized_content": "malicious activity detected",
        "content_fingerprint": "fp" + "0" * 62,
        "threat_type": "NETWORK_ACTIVITY",
        "severity": Severity.MEDIUM,
        "risk_score": 50,
    }
    defaults.update(overrides)
    intel = Intelligence(source_id=source.id, **defaults)
    db_session.add(intel)
    db_session.commit()
    return intel


class TestCreateVersionEndpoint:
    """POST /intelligence/{id}/version."""

    def test_create_new_version_increments_and_archives(self, client):
        # Arrange: seed a record directly through a session from the app's override
        db = next(client.app.dependency_overrides[get_db]())
        source = _create_source(db)
        intel = _create_intelligence(db, source)

        # Act
        response = client.post(
            f"/api/v1/intelligence/{intel.id}/version",
            params={"title": "Updated report", "severity": "HIGH"},
        )

        # Assert
        assert response.status_code == 201
        body = response.json()
        assert body["version"] == 2
        assert body["title"] == "Updated report"
        assert body["severity"] == "HIGH"
        assert body["previous_version_id"] == intel.id
        # Untouched fields carry over
        assert body["original_content"] == intel.original_content
        assert body["threat_type"] == "NETWORK_ACTIVITY"

        # Current version is archived
        db.refresh(intel)
        assert intel.processing_status.value == "ARCHIVED"

    def test_create_version_for_missing_record_returns_404(self, client):
        response = client.post("/api/v1/intelligence/99999/version", params={})
        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()

    def test_version_chain_built_via_endpoint(self, client):
        db = next(client.app.dependency_overrides[get_db]())
        source = _create_source(db)
        intel = _create_intelligence(db, source)

        # Create two successive versions through the API with different content each time
        first = client.post(
            f"/api/v1/intelligence/{intel.id}/version",
            params={
                "title": "Second version",
                "normalized_content": "updated threat analysis with new indicators",
            },
        )
        assert first.status_code == 201
        second = client.post(
            f"/api/v1/intelligence/{first.json()['id']}/version",
            params={
                "title": "Third version",
                "normalized_content": "final assessment with confirmed attribution",
            },
        )
        assert second.status_code == 201

        # History reflects the full chain
        history = client.get(f"/api/v1/intelligence/{second.json()['id']}/versions")
        assert history.status_code == 200
        history_body = history.json()
        assert history_body["version_count"] == 3
        assert history_body["current_version"]["title"] == "Third version"
        assert [v["version"] for v in history_body["previous_versions"]] == [1, 2]


class TestDiffEndpoint:
    """GET /intelligence/{id}/diff."""

    def test_diff_with_no_previous_version(self, client):
        db = next(client.app.dependency_overrides[get_db]())
        source = _create_source(db)
        intel = _create_intelligence(db, source)

        response = client.get(f"/api/v1/intelligence/{intel.id}/diff")

        assert response.status_code == 200
        body = response.json()
        assert body["previous_version_exists"] is False
        assert body["has_changes"] if "has_changes" in body else True
        assert body["changes"] == {}

    def test_diff_detects_changed_fields(self, client):
        db = next(client.app.dependency_overrides[get_db]())
        source = _create_source(db)
        intel = _create_intelligence(db, source, title="Original title")

        created = client.post(
            f"/api/v1/intelligence/{intel.id}/version",
            params={"title": "Changed title", "severity": "CRITICAL"},
        )
        assert created.status_code == 201
        new_id = created.json()["id"]

        response = client.get(f"/api/v1/intelligence/{new_id}/diff")

        assert response.status_code == 200
        body = response.json()
        assert body["previous_version_exists"] is True
        assert body["has_changes"] is True
        assert set(body["changed_fields"]) == {"title", "severity"}
        assert body["changes"]["title"]["from"] == "Original title"
        assert body["changes"]["title"]["to"] == "Changed title"
        # str(Severity.MEDIUM) == "Severity.MEDIUM"
        assert body["changes"]["severity"]["from"] == "Severity.MEDIUM"
        assert body["changes"]["severity"]["to"] == "Severity.CRITICAL"

    def test_diff_for_missing_record_returns_404(self, client):
        response = client.get("/api/v1/intelligence/99999/diff")
        assert response.status_code == 404


class TestVersionedDiffEndpoint:
    """GET /intelligence/{id}/diff/{version}."""

    def test_specific_version_diff(self, client):
        db = next(client.app.dependency_overrides[get_db]())
        source = _create_source(db)
        intel = _create_intelligence(db, source, title="V1 title")

        created = client.post(
            f"/api/v1/intelligence/{intel.id}/version",
            params={
                "title": "V2 title",
                "normalized_content": "updated threat intelligence content",
            },
        )
        assert created.status_code == 201
        v2_id = created.json()["id"]

        response = client.get(f"/api/v1/intelligence/{v2_id}/diff/2")

        assert response.status_code == 200
        body = response.json()
        assert body["target_version"] == 2
        assert body["previous_version"] == 1
        assert body["has_changes"] is True
        assert body["changes"]["title"]["from"] == "V1 title"
        assert body["changes"]["title"]["to"] == "V2 title"

    def test_first_version_diff_reports_no_previous(self, client):
        db = next(client.app.dependency_overrides[get_db]())
        source = _create_source(db)
        intel = _create_intelligence(db, source)

        response = client.get(f"/api/v1/intelligence/{intel.id}/diff/1")

        assert response.status_code == 200
        body = response.json()
        assert body["previous_version_exists"] is False

    def test_diff_for_unknown_version_returns_404(self, client):
        db = next(client.app.dependency_overrides[get_db]())
        source = _create_source(db)
        intel = _create_intelligence(db, source)

        response = client.get(f"/api/v1/intelligence/{intel.id}/diff/99")

        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()
