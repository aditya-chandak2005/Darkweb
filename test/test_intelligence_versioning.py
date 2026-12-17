"""Tests for intelligence versioning endpoints and version history functionality."""
from __future__ import annotations

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models import Intelligence, Source
from backend.app.models.enums import ProcessingStatus, Severity
from backend.app.services.analysis import get_intelligence_version_history


@pytest.fixture()
def test_db():
    """Create a test database session."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    engine.dispose()


class TestIntelligenceVersioning:
    """Tests for intelligence record versioning."""

    def test_version_field_defaults_to_one(self, test_db):
        """Verify version defaults to 1 for new records."""
        db = test_db()
        source = Source(
            name="Test Feed",
            source_type="SIMULATED",
            source_identifier="test:version",
        )
        db.add(source)
        db.commit()

        intel = Intelligence(
            source_id=source.id,
            title="Test Record",
            original_content="Test content",
            normalized_content="test content",
            content_fingerprint="abc123" + "0" * 58,
        )
        db.add(intel)
        db.commit()

        assert intel.version == 1

    def test_previous_version_id_null_by_default(self, test_db):
        """Verify previous_version_id is null for first version."""
        db = test_db()
        source = Source(
            name="Test Feed",
            source_type="SIMULATED",
            source_identifier="test:prev-version",
        )
        db.add(source)
        db.commit()

        intel = Intelligence(
            source_id=source.id,
            title="Test Record",
            original_content="Test content",
            content_fingerprint="def456" + "0" * 58,
        )
        db.add(intel)
        db.flush()

        assert intel.previous_version_id is None

    def test_version_history_single_record(self, test_db):
        """Get version history for a record with no previous versions."""
        db = test_db()
        source = Source(
            name="Test Feed",
            source_type="SIMULATED",
            source_identifier="test:history-single",
        )
        db.add(source)
        db.commit()

        intel = Intelligence(
            source_id=source.id,
            title="Single Version Record",
            original_content="Original content",
            normalized_content="original content",
            content_fingerprint="789ghi" + "0" * 58,
            threat_type="TEST",
            severity=Severity.HIGH,
            risk_score=75,
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.commit()

        history = get_intelligence_version_history(db, intel.id)

        assert history["current_version_id"] == intel.id
        assert history["version_count"] == 1
        assert len(history["previous_versions"]) == 0
        assert history["current_version"]["title"] == "Single Version Record"
        assert history["current_version"]["version"] == 1

    def test_version_history_chain(self, test_db):
        """Get version history for a chain of intelligence records."""
        db = test_db()
        source = Source(
            name="Test Feed",
            source_type="SIMULATED",
            source_identifier="test:history-chain",
        )
        db.add(source)
        db.commit()

        # Create first version
        v1 = Intelligence(
            source_id=source.id,
            title="Version 1 - Original Report",
            original_content="Original threat report content",
            normalized_content="original threat report content",
            content_fingerprint="v1aaa" + "0" * 58,
            threat_type="NETWORK_ACTIVITY",
            severity=Severity.MEDIUM,
            risk_score=60,
        )
        db.add(v1)
        db.flush()
        v1_id = v1.id

        # Create second version linked to first
        v2 = Intelligence(
            source_id=source.id,
            title="Version 2 - Updated Analysis",
            original_content="Updated threat analysis with new data",
            normalized_content="updated threat analysis with new data",
            content_fingerprint="v2bbb" + "0" * 58,
            threat_type="NETWORK_ACTIVITY",
            severity=Severity.HIGH,
            risk_score=80,
            version=2,
            previous_version_id=v1_id,
        )
        db.add(v2)
        db.flush()
        v2_id = v2.id

        # Create third version linked to second
        v3 = Intelligence(
            source_id=source.id,
            title="Version 3 - Final Assessment",
            original_content="Final assessment - threat confirmed",
            normalized_content="final assessment - threat confirmed",
            content_fingerprint="v3ccc" + "0" * 58,
            threat_type="CRYPTO_ACTIVITY",
            severity=Severity.CRITICAL,
            risk_score=95,
            version=3,
            previous_version_id=v2_id,
        )
        db.add(v3)
        db.flush()
        v3_id = v3.id

        # Get history for latest version
        history = get_intelligence_version_history(db, v3_id)

        assert history["current_version_id"] == v3_id
        assert history["version_count"] == 3
        assert len(history["previous_versions"]) == 2

        # Verify chronological ordering (oldest first)
        assert history["previous_versions"][0]["version"] == 1
        assert history["previous_versions"][1]["version"] == 2
        assert history["current_version"]["version"] == 3

        # Verify content changes
        assert "Version 1" in history["previous_versions"][0]["title"]
        assert "Version 2" in history["previous_versions"][1]["title"]
        assert "Version 3" in history["current_version"]["title"]

    def test_version_history_record_not_found(self, test_db):
        """Verify proper error when record doesn't exist."""
        from backend.app.services.analysis import IntelligenceNotFoundError

        db = test_db()
        with pytest.raises(IntelligenceNotFoundError) as exc_info:
            get_intelligence_version_history(db, 99999)

        assert "not found" in str(exc_info.value)

    def test_version_history_preserves_severity(self, test_db):
        """Verify severity enum is properly serialized in history."""
        db = test_db()
        source = Source(
            name="Test Feed",
            source_type="SIMULATED",
            source_identifier="test:history-severity",
        )
        db.add(source)
        db.commit()

        intel = Intelligence(
            source_id=source.id,
            title="Severity Test",
            original_content="Content",
            content_fingerprint="sev123" + "0" * 58,
            severity=Severity.CRITICAL,
        )
        db.add(intel)
        db.commit()

        history = get_intelligence_version_history(db, intel.id)

        # Severity should be the string value, not the enum
        assert history["current_version"]["severity"] == "CRITICAL"
        assert history["current_version"]["risk_score"] == 0

    def test_version_history_with_analyzed_status(self, test_db):
        """Verify version history includes analyzed status correctly."""
        db = test_db()
        source = Source(
            name="Test Feed",
            source_type="SIMULATED",
            source_identifier="test:history-analyzed",
        )
        db.add(source)
        db.commit()

        from datetime import datetime, timezone

        analyzed_time = datetime(2026, 12, 17, 10, 30, 0, tzinfo=timezone.utc)

        intel = Intelligence(
            source_id=source.id,
            title="Analyzed Record",
            original_content="Content for analysis",
            content_fingerprint="ana123" + "0" * 58,
            processing_status=ProcessingStatus.ANALYZED,
            analyzed_at=analyzed_time,
        )
        db.add(intel)
        db.commit()

        history = get_intelligence_version_history(db, intel.id)

        assert history["current_version"]["processing_status"] == "ANALYZED"
        assert history["current_version"]["analyzed_at"] == analyzed_time