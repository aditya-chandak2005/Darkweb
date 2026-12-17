"""Tests for IOC-based automated alert generation."""

from __future__ import annotations

from hashlib import sha256

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models import Intelligence, Threat, Entity, Source
from backend.app.models.enums import EntityType, ProcessingStatus, Severity
from backend.app.services.alerting import (
    check_intelligence_for_iocs,
    scan_analyzed_intelligence_for_iocs,
    auto_generate_alerts_from_entities,
    _is_suspicious_ip,
    _is_suspicious_tld,
)  # noqa: F401


def _fingerprint(content: str) -> str:
    return sha256(content.encode("utf-8")).hexdigest()


@pytest.fixture()
def test_session_factory(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    engine.dispose()


class TestSuspiciousIPDetection:
    """Tests for suspicious IP address detection logic."""

    def test_blind_duck_tor_exit_nodes_are_suspicious(self):
        """BlindDuck Tor exit node ranges should be flagged as suspicious."""
        suspicious_ips = [
            "185.220.101.1",
            "207.210.36.1",
            "144.208.1.1",
            "23.129.64.1",
            "23.129.65.1",
            "23.129.66.1",
        ]
        for ip in suspicious_ips:
            assert _is_suspicious_ip(ip), f"{ip} should be detected as suspicious"

    def test_ukrainian_russian_ranges_are_suspicious(self):
        """Ukrainian and Russian IP ranges are suspicious."""
        suspicious = ["91.1.1.1", "104.1.1.1", "188.1.1.1"]
        for ip in suspicious:
            assert _is_suspicious_ip(ip), f"{ip} should be detected as suspicious"

    def test_private_ranges_are_not_suspicious(self):
        """RFC 1918 private ranges should not be flagged."""
        private_ips = [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
        ]
        for ip in private_ips:
            assert not _is_suspicious_ip(ip), (
                f"{ip} should not be detected as suspicious"
            )


class TestSuspiciousTLDDetection:
    """Tests for suspicious TLD detection."""

    def test_suspicious_tlds_detected(self):
        """Domains with suspicious TLDs should be flagged."""
        suspicious_domains = [
            "example.ru",
            "malware.cn",
            "phishing.tk",
            "malware.onion",
        ]
        for domain in suspicious_domains:
            assert _is_suspicious_tld(domain), (
                f"{domain} should be detected as suspicious"
            )

    def test_normal_tlds_not_flagged(self):
        """Domains with normal TLDs should not be flagged."""
        normal_domains = [
            "example.com",
            "example.org",
            "example.net",
            "example.gov",
        ]
        for domain in normal_domains:
            assert not _is_suspicious_tld(domain), (
                f"{domain} should not be detected as suspicious"
            )


class TestIOCAlertGeneration:
    """Tests for IOC-based alert generation."""

    def test_check_intelligence_for_iocs_generates_alert(self, test_session_factory):
        """Should generate alert when intelligence has suspicious IOC."""
        db = test_session_factory()

        # Create source and intelligence
        source = Source(
            name="Test feed",
            source_type="SIMULATED",
            source_identifier="test:suspicious-feed",
        )
        db.add(source)
        db.commit()

        content = "Suspicious connection from 185.220.101.5"
        intel = Intelligence(
            source_id=source.id,
            title="Suspicious activity detected",
            original_content=content,
            normalized_content=content,
            content_fingerprint=_fingerprint(content),
            threat_type="NETWORK_ACTIVITY",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.flush()

        # Add suspicious IP entity
        entity = Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value="185.220.101.5",
            normalized_value="185.220.101.5",
            confidence=90,
        )
        intel.entities.append(entity)
        db.commit()

        # Check for IOC alerts
        alert = check_intelligence_for_iocs(db, intel.id, risk_threshold=50)

        assert alert is not None
        assert alert.title == "Suspicious IOC Detected: IP_ADDRESS"
        assert alert.severity == Severity.CRITICAL.value
        assert alert.risk_score >= 70

        # Verify threat was created
        threat = db.scalar(select(Threat).where(Threat.intelligence_id == intel.id))
        assert threat is not None
        assert threat.severity == Severity.CRITICAL.value

    def test_check_intelligence_for_iocs_returns_none_for_safe_entities(
        self, test_session_factory
    ):
        """Should not generate alert for safe/non-suspicious entities."""
        db = test_session_factory()

        source = Source(
            name="Test feed",
            source_type="SIMULATED",
            source_identifier="test:safe-feed",
        )
        db.add(source)
        db.commit()

        content = "Connection from 10.0.0.1"
        intel = Intelligence(
            source_id=source.id,
            title="Safe activity",
            original_content=content,
            normalized_content=content,
            content_fingerprint=_fingerprint(content),
            threat_type="NETWORK_ACTIVITY",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.flush()

        entity = Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value="10.0.0.1",
            normalized_value="10.0.0.1",
            confidence=90,
        )
        intel.entities.append(entity)
        db.commit()

        alert = check_intelligence_for_iocs(db, intel.id, risk_threshold=50)
        assert alert is None

    def test_auto_generate_alerts_from_entities_high_confidence(
        self, test_session_factory
    ):
        """Should generate alert for high-confidence entities (>= 80)."""
        db = test_session_factory()

        source = Source(
            name="Test feed",
            source_type="SIMULATED",
            source_identifier="test:high-conf-feed",
        )
        db.add(source)
        db.commit()

        content = "Suspicious domain example.ru"
        intel = Intelligence(
            source_id=source.id,
            title="High confidence detection",
            original_content=content,
            normalized_content=content,
            content_fingerprint=_fingerprint(content),
            threat_type="DOMAIN_INFRASTRUCTURE",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.flush()

        entity = Entity(
            entity_type=EntityType.DOMAIN,
            entity_value="example.ru",
            normalized_value="example.ru",
            confidence=95,
        )
        intel.entities.append(entity)
        db.commit()

        alert = auto_generate_alerts_from_entities(db, intel.id, risk_multiplier=1.0)

        assert alert is not None
        assert "High-Confidence IOC" in alert.title
        # Suspicious TLD (.ru) pushes the risk score higher
        assert alert.severity in [Severity.HIGH.value, Severity.CRITICAL.value]

    def test_auto_generate_alerts_returns_none_for_low_confidence(
        self, test_session_factory
    ):
        """Should not generate alert for low-confidence entities (< 80)."""
        db = test_session_factory()

        source = Source(
            name="Test feed",
            source_type="SIMULATED",
            source_identifier="test:low-conf-feed",
        )
        db.add(source)
        db.commit()

        content = "Uncertain domain example.com"
        intel = Intelligence(
            source_id=source.id,
            title="Low confidence detection",
            original_content=content,
            normalized_content=content,
            content_fingerprint=_fingerprint(content),
            threat_type="DOMAIN_INFRASTRUCTURE",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.flush()

        entity = Entity(
            entity_type=EntityType.DOMAIN,
            entity_value="example.com",
            normalized_value="example.com",
            confidence=40,  # Below threshold
        )
        intel.entities.append(entity)
        db.commit()

        alert = auto_generate_alerts_from_entities(db, intel.id)
        assert alert is None


class TestAlertScouting:
    """Tests for scanning analyzed intelligence for alerts."""

    def test_scan_analyzed_intelligence_finds_analyzed_records(
        self, test_session_factory
    ):
        """Should scan and find analyzed intelligence records needing alerts."""
        db = test_session_factory()

        source = Source(
            name="Test feed",
            source_type="SIMULATED",
            source_identifier="test:scan-feed",
        )
        db.add(source)
        db.commit()

        # Create intelligence with suspicious IOC
        content = "Connection from 185.220.101.10"
        intel = Intelligence(
            source_id=source.id,
            title="Suspicious IP detected",
            original_content=content,
            normalized_content=content,
            content_fingerprint=_fingerprint(content),
            threat_type="NETWORK_ACTIVITY",
            processing_status=ProcessingStatus.ANALYZED,
        )
        entity = Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value="185.220.101.10",
            normalized_value="185.220.101.10",
            confidence=90,
        )
        intel.entities.append(entity)
        db.add(intel)
        db.commit()

        # First create a threat for this intelligence (simulating prior analysis)
        threat = Threat(
            intelligence_id=intel.id,
            threat_category="NETWORK_INFRASTRUCTURE",
            severity=Severity.HIGH,
            risk_score=65,
            confidence=85,
            analysis_summary="Test threat for IOC scanning",
        )
        db.add(threat)
        db.commit()

        result = scan_analyzed_intelligence_for_iocs(db, limit=10, risk_threshold=50)

        assert result["records_scanned"] >= 1
        assert result["alerts_generated"] >= 1

    def test_scan_skips_analyzed_records_without_entities(self, test_session_factory):
        """Should skip analyzed records that have no entities."""
        db = test_session_factory()

        source = Source(
            name="Test feed",
            source_type="SIMULATED",
            source_identifier="test:empty-feed",
        )
        db.add(source)
        db.commit()

        content = "Empty investigation"
        intel = Intelligence(
            source_id=source.id,
            title="No entities",
            original_content=content,
            normalized_content=content,
            content_fingerprint=_fingerprint(content),
            threat_type="INFORMATIONAL",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.commit()

        result = scan_analyzed_intelligence_for_iocs(db, limit=10, risk_threshold=50)

        # Should not generate alerts for records without entities
        assert result["alerts_generated"] == 0


class TestAlertIntegration:
    """Integration tests for alerting with other models."""

    def test_alert_creates_linking_through_threat(self, test_session_factory):
        """Alert should be properly linked to intelligence via threat."""
        db = test_session_factory()

        source = Source(
            name="Test feed",
            source_type="SIMULATED",
            source_identifier="test:integrity-feed",
        )
        db.add(source)
        db.commit()

        content = "Suspicious connection"
        intel = Intelligence(
            source_id=source.id,
            title="Test threat",
            original_content=content,
            normalized_content=content,
            content_fingerprint=_fingerprint(content),
            threat_type="NETWORK_ACTIVITY",
        )
        entity = Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value="45.1.1.1",  # Suspicious range
            normalized_value="45.1.1.1",
            confidence=85,
        )
        intel.entities.append(entity)
        db.add(intel)
        db.commit()

        alert = check_intelligence_for_iocs(db, intel.id)

        assert alert is not None
        # Alert has threat_id, which links to intelligence via threat
        assert alert.threat_id is not None
        assert alert.threat.intelligence_id == intel.id
        assert intel.threat.alerts[0].id == alert.id
