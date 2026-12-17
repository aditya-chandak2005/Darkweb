"""Tests for alert API endpoints - using unit tests without TestClient dependency."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models import Alert, Intelligence, Threat, Entity, Source
from backend.app.models.enums import AlertStatus, Severity, EntityType, ProcessingStatus
from backend.app.services.alerting import check_intelligence_for_iocs


# Create a test database for API tests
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


def test_alert_crud_operations(test_db):
    """Test alert creation, reading, and relationship integrity."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:feed",
    )
    db.add(source)
    db.commit()

    # Create intelligence with suspicious IOC
    content = "Suspicious IP 185.220.101.5"
    intel = Intelligence(
        source_id=source.id,
        title="Suspicious activity",
        original_content=content,
        normalized_content=content,
        content_fingerprint="test-fingerprint",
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

    # Generate alert through IOC detection
    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None
    assert alert.title == "Suspicious IOC Detected: IP_ADDRESS"
    assert alert.severity == Severity.CRITICAL.value
    assert alert.risk_score >= 70

    # Verify threat was created and linked
    threat = db.scalar(select(Threat).where(Threat.intelligence_id == intel.id))
    assert threat is not None
    assert threat.severity == Severity.CRITICAL.value

    # Verify alert has intelligence_id through threat relationship
    assert alert.threat.intelligence_id == intel.id

    # Verify bidirectional relationships
    assert intel.threat.alerts[0].id == alert.id


def test_auto_generate_alerts_flow(test_db):
    """Test the auto-generate alerts function workflow."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:auto-feed",
    )
    db.add(source)
    db.commit()

    # Create intelligence with high-confidence suspicious entity
    content = "Critical malware domain"
    intel = Intelligence(
        source_id=source.id,
        title="Malware detected",
        original_content=content,
        normalized_content=content,
        content_fingerprint="auto-fingerprint",
        threat_type="DOMAIN_INFRASTRUCTURE",
        processing_status=ProcessingStatus.ANALYZED,
    )
    db.add(intel)
    db.flush()

    entity = Entity(
        entity_type=EntityType.DOMAIN,
        entity_value="malware.ru",
        normalized_value="malware.ru",
        confidence=95,
    )
    intel.entities.append(entity)
    db.commit()

    # Generate alert using auto_generate_alerts_from_entities
    from backend.app.services.alerting import auto_generate_alerts_from_entities

    alert = auto_generate_alerts_from_entities(db, intel.id, risk_multiplier=1.0)

    assert alert is not None
    assert "High-Confidence IOC" in alert.title
    assert alert.severity in [Severity.HIGH.value, Severity.CRITICAL.value]

    # Verify threat was created
    threat = db.scalar(select(Threat).where(Threat.intelligence_id == intel.id))
    assert threat is not None


def test_alert_deduplication(test_db):
    """Test that calling check_intelligence_for_iocs multiple times doesn't create duplicate alerts."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:dup-feed",
    )
    db.add(source)
    db.commit()

    # Create intelligence
    content = "Suspicious IP 185.220.101.10"
    intel = Intelligence(
        source_id=source.id,
        title="Duplicate test",
        original_content=content,
        normalized_content=content,
        content_fingerprint="dup-fingerprint",
        threat_type="NETWORK_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    entity = Entity(
        entity_type=EntityType.IP_ADDRESS,
        entity_value="185.220.101.10",
        normalized_value="185.220.101.10",
        confidence=90,
    )
    intel.entities.append(entity)
    db.commit()

    # First call - creates alert
    alert1 = check_intelligence_for_iocs(db, intel.id)
    assert alert1 is not None

    # Second call - should return existing alert
    alert2 = check_intelligence_for_iocs(db, intel.id)
    assert alert2 is not None
    assert alert2.id == alert1.id

    # Verify only one alert exists
    alerts = db.scalars(select(Alert)).all()
    assert len(alerts) == 1


def test_alert_update_operation(test_db):
    """Test updating an alert."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:update-feed",
    )
    db.add(source)
    db.commit()

    # Create intelligence with entity
    content = "Test update"
    intel = Intelligence(
        source_id=source.id,
        title="Update test",
        original_content=content,
        normalized_content=content,
        content_fingerprint="update-fingerprint",
        threat_type="NETWORK_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    entity = Entity(
        entity_type=EntityType.IP_ADDRESS,
        entity_value="45.1.1.1",  # Suspicious range
        normalized_value="45.1.1.1",
        confidence=85,
    )
    intel.entities.append(entity)
    db.commit()

    # Create initial alert
    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None

    # Update alert
    alert.title = "Updated Alert Title"
    alert.status = AlertStatus.ACKNOWLEDGED
    alert.assigned_department = "Security Team"
    db.add(alert)
    db.commit()
    db.refresh(alert)

    assert alert.title == "Updated Alert Title"
    assert alert.status == AlertStatus.ACKNOWLEDGED
    assert alert.assigned_department == "Security Team"


def test_alert_severe_ip_detection(test_db):
    """Test detection of severe IP addresses including BlindDuck Tor exit nodes."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:severe-feed",
    )
    db.add(source)
    db.commit()

    # Create intelligence with BlindDuck Tor exit node IP
    content = "Tor exit node 185.220.101.1"
    intel = Intelligence(
        source_id=source.id,
        title="Tor network detected",
        original_content=content,
        normalized_content=content,
        content_fingerprint="severe-fingerprint",
        threat_type="NETWORK_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    entity = Entity(
        entity_type=EntityType.IP_ADDRESS,
        entity_value="185.220.101.1",
        normalized_value="185.220.101.1",
        confidence=95,
    )
    intel.entities.append(entity)
    db.commit()

    # Generate alert
    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None
    # BlindDuck Tor exit nodes should trigger CRITICAL severity
    assert alert.severity == Severity.CRITICAL.value
    assert alert.risk_score >= 80


def test_suspicious_tld_detection(test_db):
    """Test detection of suspicious TLDs."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:tld-feed",
    )
    db.add(source)
    db.commit()

    # Create intelligence with suspicious TLD
    content = "Domain example.ru detected"
    intel = Intelligence(
        source_id=source.id,
        title="Suspicious domain",
        original_content=content,
        normalized_content=content,
        content_fingerprint="tld-fingerprint",
        threat_type="DOMAIN_INFRASTRUCTURE",
    )
    db.add(intel)
    db.flush()

    entity = Entity(
        entity_type=EntityType.DOMAIN,
        entity_value="example.ru",
        normalized_value="example.ru",
        confidence=90,
    )
    intel.entities.append(entity)
    db.commit()

    # Generate alert
    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None
    assert alert.severity in [Severity.HIGH.value, Severity.CRITICAL.value]


def test_alert_intelligence_id_property(test_db):
    """Test the intelligence_id property on Alert model."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:prop-feed",
    )
    db.add(source)
    db.commit()

    # Create intelligence
    content = "Test property"
    intel = Intelligence(
        source_id=source.id,
        title="Property test",
        original_content=content,
        normalized_content=content,
        content_fingerprint="prop-fingerprint",
        threat_type="NETWORK_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    # Add entity
    entity = Entity(
        entity_type=EntityType.IP_ADDRESS,
        entity_value="185.220.50.50",
        normalized_value="185.220.50.50",
        confidence=90,
    )
    intel.entities.append(entity)
    db.commit()

    # Create alert through IOC detection
    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None

    # Test the intelligence_id property
    assert alert.intelligence_id == intel.id

    # Verify it returns None when threat relationship is cleared
    alert.threat = None
    assert alert.intelligence_id is None


def test_alert_stats_function(test_db):
    """Test the alert statistics function."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:stats-feed",
    )
    db.add(source)
    db.commit()

    # Create multiple intelligence records with entities
    for i in range(3):
        intel = Intelligence(
            source_id=source.id,
            title=f"Stats test {i}",
            original_content=f"Content {i}",
            normalized_content=f"Content {i}",
            content_fingerprint=f"stats-fingerprint-{i}",
            threat_type="NETWORK_ACTIVITY",
        )
        db.add(intel)
        db.flush()

        entity = Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value=f"185.220.10{i}.1",
            normalized_value=f"185.220.10{i}.1",
            confidence=90,
        )
        intel.entities.append(entity)
        db.commit()

        # Generate alert
        if i < 2:  # Only generate alerts for first 2
            check_intelligence_for_iocs(db, intel.id)

    # Query stats manually (simulating the API endpoint stats)
    stats = db.execute(
        select(Alert.status, Alert.severity, func.count()).group_by(
            Alert.status, Alert.severity
        )
    ).all()

    result = {
        "by_status": {},
        "by_severity": {},
        "total": 0,
    }

    for status, severity, count in stats:
        result["by_status"][status] = result["by_status"].get(status, 0) + count
        result["by_severity"][severity] = result["by_severity"].get(severity, 0) + count
        result["total"] += count

    assert result["total"] == 2
    assert result["by_status"]["NEW"] == 2


def test_alert_not_found_for_nonexistent_intelligence(test_db):
    """Test that check_intelligence_for_iocs returns None for non-existent intelligence."""
    db = test_db()
    alert = check_intelligence_for_iocs(db, 99999)
    assert alert is None


def test_alert_no_entities(test_db):
    """Test that check_intelligence_for_iocs returns None when intelligence has no entities."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:no-ents-feed",
    )
    db.add(source)
    db.commit()

    # Create intelligence without entities
    intel = Intelligence(
        source_id=source.id,
        title="No entities test",
        original_content="Empty content",
        normalized_content="Empty content",
        content_fingerprint="no-ents-fingerprint",
        threat_type="NETWORK_ACTIVITY",
    )
    db.add(intel)
    db.commit()

    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is None


def test_alert_below_threshold(test_db):
    """Test that alerts are not generated for low-risk IOCs."""
    db = test_db()

    # Create source
    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:low-risk-feed",
    )
    db.add(source)
    db.commit()

    # Create intelligence with low-confidence, non-suspicious entity
    intel = Intelligence(
        source_id=source.id,
        title="Low risk test",
        original_content="Normal IP 8.8.8.8",
        normalized_content="Normal IP 8.8.8.8",
        content_fingerprint="low-risk-fingerprint",
        threat_type="NETWORK_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    # Google DNS IP - not suspicious
    entity = Entity(
        entity_type=EntityType.IP_ADDRESS,
        entity_value="8.8.8.8",
        normalized_value="8.8.8.8",
        confidence=50,  # Low confidence
    )
    intel.entities.append(entity)
    db.commit()

    # Should not generate alert for low-risk
    alert = check_intelligence_for_iocs(db, intel.id, risk_threshold=50)
    # IP 8.8.8.8 is not in suspicious ranges, so no alert should be generated
    assert alert is None


def test_vpn_ip_detection(test_db):
    """Test detection of VPN IP addresses."""
    db = test_db()

    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:vpn-feed",
    )
    db.add(source)
    db.commit()

    # VPN IP (104.x.x.x range)
    content = "VPN IP detected"
    intel = Intelligence(
        source_id=source.id,
        title="VPN detection",
        original_content=content,
        normalized_content=content,
        content_fingerprint="vpn-fingerprint",
        threat_type="NETWORK_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    entity = Entity(
        entity_type=EntityType.IP_ADDRESS,
        entity_value="104.131.12.34",
        normalized_value="104.131.12.34",
        confidence=80,
    )
    intel.entities.append(entity)
    db.commit()

    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None
    # VPN IPs are flagged as suspicious, 104.x is in VPN ranges
    assert alert.severity in [Severity.HIGH.value, Severity.CRITICAL.value]


def test_bulletproof_hosting_ip_detection(test_db):
    """Test detection of bulletproof hosting IP addresses."""
    db = test_db()

    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:bulletproof-feed",
    )
    db.add(source)
    db.commit()

    # Bulletproof hosting IP (185.x.x.x range)
    content = "Bulletproof host detected"
    intel = Intelligence(
        source_id=source.id,
        title="Bulletproof detection",
        original_content=content,
        normalized_content=content,
        content_fingerprint="bp-fingerprint",
        threat_type="NETWORK_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    entity = Entity(
        entity_type=EntityType.IP_ADDRESS,
        entity_value="185.220.100.1",
        normalized_value="185.220.100.1",
        confidence=85,
    )
    intel.entities.append(entity)
    db.commit()

    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None
    assert alert.severity in [Severity.HIGH.value, Severity.CRITICAL.value]


def test_crypto_wallet_detection(test_db):
    """Test detection of cryptocurrency wallet addresses."""
    db = test_db()

    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:crypto-feed",
    )
    db.add(source)
    db.commit()

    # Bitcoin wallet
    content = "Suspicious Bitcoin wallet"
    intel = Intelligence(
        source_id=source.id,
        title="Crypto theft detection",
        original_content=content,
        normalized_content=content,
        content_fingerprint="crypto-fingerprint",
        threat_type="CRYPTO_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    entity = Entity(
        entity_type=EntityType.CRYPTO_WALLET,
        entity_value="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        normalized_value="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        confidence=80,
    )
    intel.entities.append(entity)
    db.commit()

    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None
    assert alert.severity == Severity.CRITICAL.value
    assert "CRYPTO_WALLET" in alert.title


def test_mixed_entity_suspicious_detection(test_db):
    """Test detection with multiple entity types including suspicious ones."""
    db = test_db()

    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:mixed-feed",
    )
    db.add(source)
    db.commit()

    content = "Mixed suspicious entities detected"
    intel = Intelligence(
        source_id=source.id,
        title="Mixed entities test",
        original_content=content,
        normalized_content=content,
        content_fingerprint="mixed-fingerprint",
        threat_type="MIXED_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    # Mix of normal and suspicious entities
    entities = [
        Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value="8.8.8.8",
            normalized_value="8.8.8.8",
            confidence=90,  # Google DNS - not suspicious
        ),
        Entity(
            entity_type=EntityType.DOMAIN,
            entity_value="malware.ru",
            normalized_value="malware.ru",
            confidence=95,
        ),
        Entity(
            entity_type=EntityType.EMAIL,
            entity_value="suspicious@phishing.xyz",
            normalized_value="suspicious@phishing.xyz",
            confidence=85,
        ),
    ]
    for entity in entities:
        intel.entities.append(entity)
    db.commit()

    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None
    # Should detect the suspicious domain and email
    assert alert.severity in [Severity.HIGH.value, Severity.CRITICAL.value]


def test_multiple_tor_exit_nodes(test_db):
    """Test detection across multiple known TOR exit node ranges."""
    db = test_db()

    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:tor-feed",
    )
    db.add(source)
    db.commit()

    content = "Tor network activity"
    intel = Intelligence(
        source_id=source.id,
        title="TOR network detected",
        original_content=content,
        normalized_content=content,
        content_fingerprint="tor-fingerprint",
        threat_type="NETWORK_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    # Test multiple TOR exit nodes
    tor_ips = ["185.220.101.1", "144.208.50.50", "23.129.65.100", "207.210.36.1"]

    for tor_ip in tor_ips:
        entity = Entity(
            entity_type=EntityType.IP_ADDRESS,
            entity_value=tor_ip,
            normalized_value=tor_ip,
            confidence=95,
        )
        intel.entities.append(entity)
    db.commit()

    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None
    # TOR exit nodes should trigger CRITICAL severity
    assert alert.severity == Severity.CRITICAL.value


def test_ethereum_wallet_detection(test_db):
    """Test detection of Ethereum wallet addresses."""
    db = test_db()

    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:eth-feed",
    )
    db.add(source)
    db.commit()

    content = "Ethereum wallet theft"
    intel = Intelligence(
        source_id=source.id,
        title="ETH wallet theft",
        original_content=content,
        normalized_content=content,
        content_fingerprint="eth-fingerprint",
        threat_type="CRYPTO_ACTIVITY",
    )
    db.add(intel)
    db.flush()

    entity = Entity(
        entity_type=EntityType.CRYPTO_WALLET,
        entity_value="0x742d35Cc6634C0532925a3b844Bc9e7595f5bEb2",
        normalized_value="0x742d35Cc6634C0532925a3b844Bc9e7595f5bEb2",
        confidence=90,
    )
    intel.entities.append(entity)
    db.commit()

    alert = check_intelligence_for_iocs(db, intel.id)
    assert alert is not None
    assert alert.severity == Severity.CRITICAL.value


def test_scan_analyzed_intelligence_for_iocs(test_db):
    """Test scanning multiple analyzed intelligence records for IOC alerts."""
    db = test_db()

    source = Source(
        name="Test feed",
        source_type="SIMULATED",
        source_identifier="test:scan-feed",
    )
    db.add(source)
    db.commit()

    from backend.app.services.alerting import scan_analyzed_intelligence_for_iocs

    # Create multiple intelligence records
    for i in range(3):
        intel = Intelligence(
            source_id=source.id,
            title=f"Scan test {i}",
            original_content=f"Content {i}",
            normalized_content=f"Content {i}",
            content_fingerprint=f"scan-fingerprint-{i}",
            threat_type="NETWORK_ACTIVITY",
            processing_status=ProcessingStatus.ANALYZED,
        )
        db.add(intel)
        db.flush()

        if i == 0:
            # Suspicious IP - should trigger alert
            entity = Entity(
                entity_type=EntityType.IP_ADDRESS,
                entity_value="185.220.101.50",
                normalized_value="185.220.101.50",
                confidence=90,
            )
        elif i == 1:
            # Suspicious domain - should trigger alert
            entity = Entity(
                entity_type=EntityType.DOMAIN,
                entity_value="phishing.onion",
                normalized_value="phishing.onion",
                confidence=85,
            )
        else:
            # Normal IP - should NOT trigger alert (use a non-suspicious IP)
            # Using 31.x.x.x range which is NOT in our suspicious ranges
            entity = Entity(
                entity_type=EntityType.IP_ADDRESS,
                entity_value="31.13.77.10",  # Facebook CDN - not in suspicious ranges
                normalized_value="31.13.77.10",
                confidence=50,
            )
        intel.entities.append(entity)
        db.commit()

    result = scan_analyzed_intelligence_for_iocs(db, limit=10, risk_threshold=50)

    assert result["records_scanned"] == 3
    assert result["alerts_generated"] == 2  # First two should generate alerts
    assert len(result["errors"]) == 0


# =============================================================================


# =============================================================================
# Notification Endpoint Tests (Phase 5)
# =============================================================================


def _make_alert_with_threat(db: Session, status: str = AlertStatus.NEW.value) -> Alert:
    """Create a valid Threat + Alert pair for notification tests."""
    source = Source(
        name="Notification feed",
        source_type="SIMULATED",
        source_identifier="test:notif-feed",
    )
    db.add(source)
    db.flush()

    content = "Notification test content"
    intel = Intelligence(
        source_id=source.id,
        title="Notification test intelligence",
        original_content=content,
        normalized_content=content,
        content_fingerprint=f"notif-{status}-{id(db)}",
        threat_type="NETWORK_ACTIVITY",
        processing_status=ProcessingStatus.ANALYZED,
    )
    db.add(intel)
    db.flush()

    threat = Threat(
        intelligence_id=intel.id,
        threat_category="NETWORK_INFRASTRUCTURE",
        severity=Severity.HIGH,
        risk_score=75,
        confidence=85,
        analysis_summary="Threat for notification tests",
    )
    db.add(threat)
    db.flush()

    alert = Alert(
        threat_id=threat.id,
        title="Notification test alert",
        description="Alert awaiting notification",
        severity=Severity.HIGH,
        risk_score=75,
        status=status,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


@pytest.fixture()
def sample_alert(test_db):
    """Create a simple alert directly for notification tests."""
    db = test_db()
    alert = _make_alert_with_threat(db)
    yield alert
    db.close()


@pytest.fixture()
def no_notification_config():
    """Ensure notification config doesn't leak between tests."""
    from backend.app.services import notification as notif_service

    saved = notif_service._notification_config
    notif_service._notification_config = None
    yield
    notif_service._notification_config = saved


def test_notify_alert_not_found(test_db):
    """Notify endpoint returns 404 for a nonexistent alert."""
    import asyncio
    from backend.app.api.alerts import notify_alert

    db = test_db()
    with pytest.raises(Exception) as exc_info:
        asyncio.run(notify_alert(alert_id=99999, db=db))
    assert "99999" in str(exc_info.value)


def test_notify_resolved_alert_rejected(test_db):
    """Notify endpoint refuses to notify resolved alerts."""
    import asyncio
    from backend.app.api.alerts import notify_alert

    db = test_db()
    alert = _make_alert_with_threat(db, status=AlertStatus.RESOLVED.value)

    with pytest.raises(Exception) as exc_info:
        asyncio.run(notify_alert(alert_id=alert.id, db=db))
    assert "resolved" in str(exc_info.value).lower()


def test_notify_unconfigured_channels_return_false(
    sample_alert, no_notification_config
):
    """With no channels configured, notify returns False for all channels."""
    import asyncio
    from backend.app.api.alerts import notify_alert

    db = sample_alert._sa_instance_state.session
    results = asyncio.run(
        notify_alert(
            alert_id=sample_alert.id,
            channels=["email", "slack", "webhook"],
            recipients=["soc@example.com"],
            db=db,
        )
    )
    assert results == {"email": False, "slack": False, "webhook": False}


def test_notify_email_without_recipients_skipped(sample_alert, no_notification_config):
    """Email channel without recipients is skipped (not attempted)."""
    import asyncio
    from backend.app.api.alerts import notify_alert

    db = sample_alert._sa_instance_state.session
    results = asyncio.run(
        notify_alert(alert_id=sample_alert.id, channels=["email"], db=db)
    )
    assert results["email"] is False


def test_notification_config_status(no_notification_config):
    """Config status endpoint reports unconfigured channels correctly."""
    from backend.app.api.alerts import get_notification_config

    result = get_notification_config()
    assert result["smtp_configured"] is False
    assert result["slack_configured"] is False
    assert result["webhook_configured"] is False
    assert result["channels"] == {"email": False, "slack": False, "webhook": False}


def test_notification_config_from_env(monkeypatch, no_notification_config):
    """Config status reflects environment variables."""
    from backend.app.api.alerts import get_notification_config

    monkeypatch.setenv(
        "SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T000/B000/XXXX"
    )
    result = get_notification_config()
    assert result["slack_configured"] is True
    assert result["channels"]["slack"] is True


def test_notification_request_schema_validation():
    """NotificationRequest schema enforces recipients for email channel."""
    from pydantic import ValidationError
    from backend.app.schemas.alert import NotificationRequest

    # Email without recipients -> invalid
    with pytest.raises(ValidationError):
        NotificationRequest(channels=["email"], recipients=[])

    # Email with recipients -> valid
    req = NotificationRequest(channels=["email"], recipients=["soc@example.com"])
    assert req.recipients == ["soc@example.com"]

    # Slack-only without recipients -> valid
    req = NotificationRequest(channels=["slack"])
    assert req.channels == ["slack"]

    # Invalid channel name -> invalid
    with pytest.raises(ValidationError):
        NotificationRequest(channels=["sms"])


def test_notification_response_schema():
    """NotificationResponse schema serializes per-channel results."""
    from backend.app.schemas.alert import NotificationResponse

    resp = NotificationResponse(
        alert_id=1,
        channels_requested=["email", "slack"],
        results={"email": True, "slack": False},
        all_delivered=False,
    )
    assert resp.all_delivered is False
    assert resp.results["email"] is True
