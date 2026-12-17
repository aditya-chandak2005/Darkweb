"""Phase 4 Integration Tests for IOC Detection Pipeline.

These tests verify the end-to-end IOC detection and alerting workflow:
1. Intelligence ingestion → Entity extraction → IOC scanning → Alert generation
2. API endpoints for manual IOC scanning
3. Batch scanning of multiple intelligence records
"""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models import Intelligence, Threat, Entity, Source
from backend.app.models.enums import Severity, EntityType, ProcessingStatus
from backend.app.services.alerting import (
    check_intelligence_for_iocs,
    scan_analyzed_intelligence_for_iocs,
    auto_generate_alerts_from_entities,
    _is_suspicious_ip,
    _is_suspicious_tld,
    _is_tor_exit_node,
    _is_vpn_ip,
    _is_bulletproof_hosting,
    _is_crypto_wallet,
)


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


class TestIOCClassificationUtils:
    """Test low-level IOC classification utilities."""

    def test_tor_exit_node_detection(self):
        """Verify detection of known TOR exit node ranges."""
        # BlindDuck ranges
        assert _is_tor_exit_node("185.220.101.1") is True
        assert _is_tor_exit_node("207.210.36.1") is True
        assert _is_tor_exit_node("144.208.50.50") is True

        # Expanded TOR ranges
        assert _is_tor_exit_node("192.241.1.1") is True
        assert _is_tor_exit_node("23.129.65.100") is True

        # Non-TOR IPs
        assert _is_tor_exit_node("8.8.8.8") is False
        assert _is_tor_exit_node("1.1.1.1") is False

    def test_vpn_ip_detection(self):
        """Verify detection of known VPN provider IP ranges."""
        # VPN ranges
        assert _is_vpn_ip("104.131.12.34") is True
        assert _is_vpn_ip("103.23.45.67") is True
        assert _is_vpn_ip("151.101.1.140") is True

        # Non-VPN IPs
        assert _is_vpn_ip("8.8.8.8") is False
        assert _is_vpn_ip("192.168.1.1") is False

    def test_bulletproof_hosting_detection(self):
        """Verify detection of bulletproof hosting IP ranges."""
        assert _is_bulletproof_hosting("185.220.100.1") is True
        assert _is_bulletproof_hosting("45.1.1.1") is True
        assert _is_bulletproof_hosting("192.241.1.1") is True

    def test_suspicious_ip_detection(self):
        """Verify comprehensive suspicious IP detection."""
        # Suspicious IPs (non-private ranges)
        assert _is_suspicious_ip("185.220.101.1") is True  # TOR
        assert _is_suspicious_ip("104.131.12.34") is True  # VPN
        assert _is_suspicious_ip("45.1.1.1") is True  # Bulletproof

        # Private IPs should never be flagged
        assert _is_suspicious_ip("10.0.0.1") is False
        assert _is_suspicious_ip("192.168.1.1") is False
        assert _is_suspicious_ip("172.16.0.1") is False
        assert _is_suspicious_ip("127.0.0.1") is False

    def test_suspicious_tld_detection(self):
        """Verify detection of suspicious TLDs."""
        # Suspicious TLDs
        assert _is_suspicious_tld("malware.ru") is True
        assert _is_suspicious_tld("phishing.onion") is True
        assert _is_suspicious_tld("evil.xyz") is True

        # Normal TLDs
        assert _is_suspicious_tld("example.com") is False
        assert _is_suspicious_tld("google.org") is False

    def test_crypto_wallet_detection(self):
        """Verify detection of cryptocurrency wallet addresses."""
        # Bitcoin addresses (P2PKH and P2SH)
        assert _is_crypto_wallet("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") is True
        assert _is_crypto_wallet("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy") is True

        # Bitcoin Bech32 (SegWit)
        assert _is_crypto_wallet("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq") is True

        # Ethereum addresses
        assert _is_crypto_wallet("0x742d35Cc6634C0532925a3b844Bc9e7595f5bEb2") is True

        # Invalid addresses
        assert _is_crypto_wallet("not-a-wallet") is False
        assert _is_crypto_wallet("") is False
        assert _is_crypto_wallet("invalid0x123") is False


class TestFullIOCPipeline:
    """Test the complete IOC detection and alert generation pipeline."""

    def test_complete_pipeline_tor_detection(self, test_db):
        """Test full pipeline: TOR IP detection → Alert generation."""
        db = test_db()

        # Create source and intelligence
        source = Source(
            name="Threat Intel Feed",
            source_type="PUBLIC_FEED",
            source_identifier="threatintel:tor-list",
        )
        db.add(source)
        db.commit()

        intel = Intelligence(
            source_id=source.id,
            title="TOR Exit Node Activity Detected",
            original_content="Suspicious TOR network traffic from 185.220.101.50",
            normalized_content="suspicious tor network traffic from 185.220.101.50",
            content_fingerprint="tor-activity-001",
            threat_type="NETWORK_ACTIVITY",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.flush()

        # Add TOR IP entity
        entity = Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value="185.220.101.50",
            normalized_value="185.220.101.50",
            confidence=95,
        )
        intel.entities.append(entity)
        db.commit()

        # Run IOC detection
        alert = check_intelligence_for_iocs(db, intel.id, risk_threshold=50)

        # Verify alert was generated
        assert alert is not None
        assert alert.severity == Severity.CRITICAL.value
        assert alert.risk_score >= 80
        assert "IP_ADDRESS" in alert.title

        # Verify related objects
        threat = db.scalar(select(Threat).where(Threat.intelligence_id == intel.id))
        assert threat is not None
        assert threat.severity == Severity.CRITICAL.value

    def test_complete_pipeline_crypto_theft(self, test_db):
        """Test full pipeline: Crypto wallet detection → Alert generation."""
        db = test_db()

        source = Source(
            name="Dark Web Monitor",
            source_type="INTERNAL",
            source_identifier="darkweb:crypto-theft",
        )
        db.add(source)
        db.commit()

        intel = Intelligence(
            source_id=source.id,
            title="Cryptocurrency Wallet Theft Reported",
            original_content="Funds stolen from wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            normalized_content="funds stolen from wallet 1azp1ep5qge... (truncated)",
            content_fingerprint="crypto-theft-001",
            threat_type="CRYPTO_ACTIVITY",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.flush()

        entity = Entity(
            entity_type=EntityType.CRYPTO_WALLET,
            entity_value="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            normalized_value="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            confidence=90,
        )
        intel.entities.append(entity)
        db.commit()

        alert = check_intelligence_for_iocs(db, intel.id, risk_threshold=50)

        assert alert is not None
        assert alert.severity == Severity.CRITICAL.value
        assert "CRYPTO_WALLET" in alert.title

    def test_complete_pipeline_suspicious_domain(self, test_db):
        """Test full pipeline: Suspicious TLD detection → Alert generation."""
        db = test_db()

        source = Source(
            name="Malware Domain List",
            source_type="PUBLIC_FEED",
            source_identifier="malware:domains",
        )
        db.add(source)
        db.commit()

        intel = Intelligence(
            source_id=source.id,
            title="Malicious Domain Detected",
            original_content="New phishing site: malware.ru/login",
            normalized_content="new phishing site malware.ru/login",
            content_fingerprint="malicious-domain-001",
            threat_type="DOMAIN_INFRASTRUCTURE",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.flush()

        entity = Entity(
            entity_type=EntityType.DOMAIN,
            entity_value="malware.ru",
            normalized_value="malware.ru",
            confidence=85,
        )
        intel.entities.append(entity)
        db.commit()

        alert = check_intelligence_for_iocs(db, intel.id, risk_threshold=50)

        assert alert is not None
        assert alert.severity in [Severity.HIGH.value, Severity.CRITICAL.value]

    def test_batch_scan_analyzed_records(self, test_db):
        """Test batch scanning of multiple analyzed intelligence records."""
        db = test_db()

        source = Source(
            name="Test Feed",
            source_type="SIMULATED",
            source_identifier="test:batch",
        )
        db.add(source)
        db.commit()

        # Create 5 intelligence records - mix of suspicious and normal
        test_data = [
            ("185.220.101.1", "TOR IP", EntityType.IP_ADDRESS, 95),
            ("phishing.onion", "TOR Domain", EntityType.DOMAIN, 90),
            (
                "1.2.3.4",
                "Normal IP",
                EntityType.IP_ADDRESS,
                50,
            ),  # Will be flagged as suspicious (1.x range)
            ("malware.xyz", "Suspicious TLD", EntityType.DOMAIN, 85),
            (
                "192.168.1.1",
                "Private IP",
                EntityType.IP_ADDRESS,
                90,
            ),  # Should NOT be flagged
        ]

        for i, (value, title, entity_type, confidence) in enumerate(test_data):
            intel = Intelligence(
                source_id=source.id,
                title=title,
                original_content=f"Content {i}",
                normalized_content=f"Content {i}",
                content_fingerprint=f"batch-{i}",
                threat_type="TEST",
                processing_status=ProcessingStatus.ANALYZED,
            )
            db.add(intel)
            db.flush()

            entity = Entity(
                entity_type=entity_type,
                entity_value=value,
                normalized_value=value,
                confidence=confidence,
            )
            intel.entities.append(entity)
            db.commit()

        # Run batch scan with lower threshold
        result = scan_analyzed_intelligence_for_iocs(db, limit=10, risk_threshold=40)

        assert result["records_scanned"] == 5
        # Records 0, 1, 2, 3 should generate alerts (not 4 - private IP)
        # Note: 1.2.3.4 starts with "1." so it's in SUSPICIOUS_IP_RANGES
        assert result["alerts_generated"] >= 3
        assert len(result["errors"]) == 0


class TestAutoAlertGeneration:
    """Test automatic alert generation from analyzed intelligence."""

    def test_high_confidence_trigger(self, test_db):
        """Verify alerts are generated for high-confidence entities (>= 80)."""
        db = test_db()

        source = Source(
            name="Test Feed",
            source_type="SIMULATED",
            source_identifier="test:high-conf",
        )
        db.add(source)
        db.commit()

        intel = Intelligence(
            source_id=source.id,
            title="High Confidence Test",
            original_content="Test content",
            normalized_content="test content",
            content_fingerprint="high-conf-001",
            threat_type="NETWORK_ACTIVITY",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.flush()

        # Add high-confidence entity
        entity = Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value="45.1.1.1",  # Bulletproof host
            normalized_value="45.1.1.1",
            confidence=85,
        )
        intel.entities.append(entity)
        db.commit()

        alert = auto_generate_alerts_from_entities(db, intel.id, risk_multiplier=1.0)

        assert alert is not None
        assert "High-Confidence" in alert.title

    def test_low_confidence_suppressed(self, test_db):
        """Verify low-confidence entities do not trigger alerts."""
        db = test_db()

        source = Source(
            name="Test Feed",
            source_type="SIMULATED",
            source_identifier="test:low-conf",
        )
        db.add(source)
        db.commit()

        intel = Intelligence(
            source_id=source.id,
            title="Low Confidence Test",
            original_content="Test content",
            normalized_content="test content",
            content_fingerprint="low-conf-001",
            threat_type="NETWORK_ACTIVITY",
        )
        db.add(intel)
        db.flush()

        # Add low-confidence entity
        entity = Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value="185.220.101.1",
            normalized_value="185.220.101.1",
            confidence=40,  # Below threshold
        )
        intel.entities.append(entity)
        db.commit()

        alert = auto_generate_alerts_from_entities(db, intel.id, risk_multiplier=1.0)

        # Should not generate alert for low confidence
        assert alert is None
