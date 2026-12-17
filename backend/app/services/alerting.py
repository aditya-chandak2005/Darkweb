"""IOC-based automated alert generation from intelligence entities."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional, Set

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models import Alert, Intelligence, Threat, Entity
from backend.app.models.enums import AlertStatus, Severity, EntityType


# IOC pattern matching for threat categorization

# Known malicious IP ranges - Tor, VPN, bulletproof hosting
BLIND_DUCK_TOR_IPS = {
    "185.220.101.",
    "207.210.36.",
    "144.208.",
    "23.129.64.",
    "23.129.65.",
    "23.129.66.",
}

# Bulletproof hosting / Anonymous proxy networks
BULLETPROOF_IP_PREFIXES = {
    "185.",
    "188.",
    "192.241.",
    "192.247.",
    "192.250.",
    "192.251.",
    "192.252.",
    "192.253.",
    "192.254.",
    "193.",
    "195.",
    "199.",
    "23.",
    "45.",
    "91.",
    "95.",
    "104.",
    "107.",
    "128.",
    "129.",
    "176.",
    "186.",
    "187.",
    "188.",
    "189.",
    "190.",
    "191.",
    "192.241.",
    "192.242.",
    "23.129.",
    "23.130.",
    "23.131.",
    "45.1.",
    "45.11.",
    "45.132.",
    "45.144.",
    "45.145.",
    "45.146.",
    "91.189.",
    "91.195.",
    "91.197.",
    "94.",
    "104.131.",
    "104.132.",
}

# Known malicious / suspicious ASN ranges (common threat actor infrastructure)
SUSPICIOUS_IP_RANGES = {
    # Russian-based suspicious ranges
    "5.",
    "78.",
    "86.",
    "90.",
    "91.",
    "94.",
    "176.",
    "185.",
    "188.",
    "193.",
    "194.",
    "195.",
    "217.",
    # Chinese-based suspicious ranges
    "41.",
    "42.",
    "43.",
    "44.",
    "45.",
    "46.",
    "50.",
    "51.",
    "52.",
    "54.",
    "55.",
    "58.",
    "59.",
    "60.",
    "61.",
    "62.",
    "63.",
    "64.",
    "66.",
    "67.",
    "68.",
    "69.",
    "70.",
    "71.",
    "72.",
    "73.",
    "74.",
    "75.",
    "76.",
    "77.",
    "78.",
    "79.",
    "80.",
    "81.",
    "82.",
    "83.",
    "84.",
    "85.",
    "86.",
    "87.",
    "88.",
    "89.",
    "90.",
    "91.",
    "92.",
    "93.",
    "94.",
    "95.",
}

# Private / safe IP ranges that should never be flagged as suspicious
# These are excluded from suspicious detection regardless of other factors
PRIVATE_IP_RANGES = {
    "10.",  # RFC 1918 Class A private
    "172.16.",
    "172.17.",
    "172.18.",
    "172.19.",
    "172.20.",
    "172.21.",
    "172.22.",
    "172.23.",
    "172.24.",
    "172.25.",
    "172.26.",
    "172.27.",
    "172.28.",
    "172.29.",
    "172.30.",
    "172.31.",
    "192.168.",  # RFC 1918 Class C private
    "127.",  # Loopback
    "169.254.",  # Link-local
    "224.",
    "225.",
    "226.",
    "227.",
    "228.",
    "229.",
    "230.",
    "231.",
    "232.",
    "233.",
    "234.",
    "235.",
    "236.",
    "237.",
    "238.",
    "239.",
    "240.",
    "241.",
    "242.",
    "243.",
    "244.",
    "245.",
    "246.",
    "247.",
    "248.",
    "249.",
    "250.",
    "251.",
    "252.",
    "253.",
    "254.",
    "255.",
}

# Suspicious TLDs - known for malicious hosting, free domains, or dark web
SUSPICIOUS_TLDS: Set[str] = {
    # Country code TLDs known for cybercrime
    ".ru",
    ".cn",
    ".tk",
    ".ga",
    ".ml",
    ".cf",
    ".gq",
    ".ru.com",
    # Dark web
    ".onion",
    ".bazar",
    ".coin",
    ".zip",
    # Free / bulletproof domain providers
    ".xyz",
    ".top",
    ".win",
    ".loan",
    ".host",
    ".download",
    # Recently abused new gTLDs
    ".work",
    ".click",
    ".link",
    ".pw",
    ".site",
    ".space",
    # Cryptocurrency domains
    ".crypto",
    ".dao",
    ".wallet",
}

# Known TOR exit nodes (expanded beyond BlindDuck)
TOR_EXIT_NODE_PREFIXES = {
    "185.220.101.",
    "185.220.102.",
    "185.220.103.",
    "185.220.104.",
    "185.220.105.",
    "192.241.",
    "192.242.",
    "192.247.",
    "193.176.",
    "207.210.36.",
    "207.210.37.",
    "144.208.",
    "144.209.",
    "216.197.",
    "23.129.64.",
    "23.129.65.",
    "23.129.66.",
    "23.129.67.",
    "23.129.68.",
    "23.129.69.",
    "23.129.70.",
}

# Known VPN service IP ranges (for higher-risk flagging)
VPN_IP_PREFIXES = {
    "103.",
    "104.",
    "107.",
    "108.",
    "151.",
    "192.241.",
    "192.242.",
    "192.243.",
    "192.244.",
    "192.245.",
    "192.246.",
    "192.247.",
    "192.248.",
    "192.249.",
    "192.250.",
    "192.251.",
    "192.252.",
    "192.253.",
    "192.254.",
}

# Known cryptocurrency wallet addresses (Bitcoin, Monero, Ethereum patterns)
# These are commonly seen in crypto theft reports
SUSPICIOUS_CRYPTO_PATTERNS = {
    # Bitcoin addresses (P2PKH and P2SH starting with 1, 3, bc1)
    "1",
    "3",
    "bc1",
    "bc1q",
    "bc1p",
    # Monero (xmr)
    "4Ad",
    "4Aa",
    "4As",
    "4A5",
    "4A6",
    "4A7",
    "4A8",
    "4A9",
    # Ethereum (starts with 0x)
    "0x0",
    "0x1",
    "0x2",
    "0x3",
    "0x4",
    "0x5",
    "0x6",
    "0x7",
    "0x8",
    "0x9",
    "0xa",
    "0xb",
    "0xc",
    "0xd",
    "0xe",
    "0xf",
}

# Known Exchange wallet addresses (high-value targets for theft)
EXCHANGE_WALLETS = {
    # Common exchange prefixes (not exhaustive - these are known legitimate exchange addresses)
    # These should be flagged for monitoring when seen in suspicious contexts
}


def _is_crypto_wallet(value: str) -> bool:
    """Check if a value looks like a cryptocurrency wallet address."""
    if not value or len(value) < 20:
        return False

    import re

    # Bitcoin addresses (Base58 or Bech32) - keep original case for Base58
    if value.startswith(("1", "3", "bc1")):
        if value.startswith("bc1"):
            # Bech32 SegWit address - lowercase
            if value != value.lower():
                return False
            return bool(
                re.match(r"^bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{39,59}$", value)
            )
        else:
            # Base58 P2PKH or P2SH - mixed case
            return bool(re.match(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$", value))

    # Ethereum addresses - case insensitive
    if value.lower().startswith("0x"):
        return bool(re.match(r"^0x[0-9a-fA-F]{40}$", value))

    return False


def _is_known_exchange_wallet(value: str) -> bool:
    """Check if a crypto wallet belongs to a known exchange (for monitoring context)."""
    value_lower = value.lower()
    for prefix in EXCHANGE_WALLETS:
        if value_lower.startswith(prefix):
            return True
    return False


def _is_tor_exit_node(ip: str) -> bool:
    """Check if IP is a known TOR exit node."""
    for prefix in TOR_EXIT_NODE_PREFIXES:
        if ip.startswith(prefix):
            return True
    return False


def _is_vpn_ip(ip: str) -> bool:
    """Check if IP belongs to known VPN providers."""
    for prefix in VPN_IP_PREFIXES:
        if ip.startswith(prefix):
            return True
    return False


def _is_bulletproof_hosting(ip: str) -> bool:
    """Check if IP is from bulletproof hosting providers."""
    for prefix in BULLETPROOF_IP_PREFIXES:
        if ip.startswith(prefix):
            return True
    return False


def _is_private_ip(ip: str) -> bool:
    """Check if IP is in a private/safe range."""
    for prefix in PRIVATE_IP_RANGES:
        if ip.startswith(prefix):
            return True
    return False


def _is_suspicious_ip(ip: str) -> bool:
    """Check if an IP address is from a known suspicious range."""
    # First, check if it's a private/safe range (never suspicious)
    if _is_private_ip(ip):
        return False

    # Check against BlindDuck Tor exit node ranges first (highest risk)
    if _is_tor_exit_node(ip):
        return True

    # Check bulletproof hosting
    if _is_bulletproof_hosting(ip):
        return True

    # Check for Russian/Chinese/General suspicious ranges
    for prefix in SUSPICIOUS_IP_RANGES:
        if ip.startswith(prefix):
            return True

    # Check for VPN IPs
    if _is_vpn_ip(ip):
        return True

    return False


def _is_suspicious_tld(domain: str) -> bool:
    """Check if a domain uses a suspicious TLD."""
    domain_lower = domain.lower()
    for tld in SUSPICIOUS_TLDS:
        if domain_lower.endswith(tld):
            return True
    return False


def _is_observable_suspicious(entity: Entity) -> bool:
    """Determine if an entity represents a suspicious observable."""
    if entity.entity_type == EntityType.IP_ADDRESS:
        try:
            # IPv4 check
            if "." in entity.normalized_value:
                return _is_suspicious_ip(entity.normalized_value)
        except (ValueError, AttributeError):
            pass
    elif entity.entity_type == EntityType.DOMAIN:
        return _is_suspicious_tld(entity.normalized_value)
    elif entity.entity_type == EntityType.URL:
        # Check URL for suspicious patterns
        url = entity.normalized_value.lower()
        for tld in SUSPICIOUS_TLDS:
            if tld in url:
                return True
    elif entity.entity_type == EntityType.CRYPTO_WALLET:
        # Crypto wallets are always considered suspicious by default
        # as they are often associated with theft/crime
        value = entity.normalized_value or ""
        return bool(value)  # Any valid crypto wallet value is suspicious
    elif entity.entity_type == EntityType.EMAIL:
        # Check for suspicious email domains
        email = entity.normalized_value or ""
        if "@" in email:
            domain = email.split("@")[1].lower()
            return _is_suspicious_tld(domain)
    return False


def _determine_threat_category(entity: Entity) -> str:
    """Categorize the threat type based on the entity type."""
    category_map = {
        EntityType.IP_ADDRESS: "Network Infrastructure",
        EntityType.DOMAIN: "Domain Infrastructure",
        EntityType.URL: "Malicious URL",
        EntityType.EMAIL: "Suspicious Email",
        EntityType.CRYPTO_WALLET: "Cryptocurrency Theft",
    }
    return category_map.get(entity.entity_type, "Observed IOC")


def _compute_derived_severity(
    entity: Entity, base_risk: int = 50, confidence: int = 75
) -> tuple[Severity, int]:
    """Compute severity score based on entity characteristics."""
    risk_boost = 0

    if entity.entity_type == EntityType.IP_ADDRESS:
        risk_boost += 15
        if _is_suspicious_ip(entity.normalized_value):
            risk_boost += 10
    elif entity.entity_type == EntityType.DOMAIN:
        risk_boost += 12
        if _is_suspicious_tld(entity.normalized_value):
            risk_boost += 15
    elif entity.entity_type == EntityType.URL:
        risk_boost += 20
        if _is_observable_suspicious(entity):
            risk_boost += 10
    elif entity.entity_type == EntityType.CRYPTO_WALLET:
        risk_boost += 25  # Crypto theft is high risk

    adjusted_risk = min(100, base_risk + risk_boost)

    if adjusted_risk >= 80:
        return Severity.CRITICAL, adjusted_risk
    elif adjusted_risk >= 60:
        return Severity.HIGH, adjusted_risk
    elif adjusted_risk >= 40:
        return Severity.MEDIUM, adjusted_risk
    return Severity.LOW, adjusted_risk


def check_intelligence_for_iocs(
    db: Session,
    intelligence_id: int,
    risk_threshold: int = 50,
) -> Optional[Alert]:
    """Check intelligence record for suspicious IOCs and generate alert if threshold exceeded.

    Returns the generated Alert if one was created, None otherwise.
    """
    # Get intelligence with entities
    intel = db.get(Intelligence, intelligence_id)
    if not intel:
        return None

    # Get entities linked to this intelligence
    entities = (
        db.execute(
            select(Entity)
            .join(Intelligence.entities)
            .where(Intelligence.id == intelligence_id)
        )
        .scalars()
        .all()
    )

    if not entities:
        return None

    # Find suspicious entities
    suspicious_entities = [e for e in entities if _is_observable_suspicious(e)]

    if not suspicious_entities:
        return None

    # Check if threat already exists
    existing_threat = db.scalar(
        select(Threat).where(Threat.intelligence_id == intelligence_id)
    )

    # Check if alert already exists for this threat
    existing_alert = None
    if existing_threat:
        existing_alert = db.scalar(
            select(Alert).where(Alert.threat_id == existing_threat.id)
        )

    # Generate alert for suspicious IOCs
    total_entities = len(entities)
    suspicious_count = len(suspicious_entities)
    avg_confidence = (
        sum(e.confidence or 50 for e in suspicious_entities) / suspicious_count
        if suspicious_entities
        else 50
    )

    # Calculate risk based on IOC count and characteristics
    ioc_risk = min(100, 50 + (suspicious_count * 10))

    severity, risk_score = _compute_derived_severity(
        suspicious_entities[0], base_risk=ioc_risk, confidence=int(avg_confidence)
    )

    # Check threshold
    if risk_score < risk_threshold:
        return None

    # Generate descriptive text
    entity_types = "/".join(e.entity_type.value for e in suspicious_entities[:3])
    if len(suspicious_entities) > 3:
        entity_types += f" (+{len(suspicious_entities) - 3} more)"

    # Update or create threat record
    if existing_threat:
        existing_threat.threat_category = f"IOC: {entity_types}"
        existing_threat.severity = severity.value
        existing_threat.risk_score = risk_score
        existing_threat.confidence = int(avg_confidence)
        db.add(existing_threat)
        threat_id = existing_threat.id
    else:
        threat = Threat(
            intelligence_id=intelligence_id,
            threat_category=f"IOC: {entity_types}",
            severity=severity.value,
            risk_score=risk_score,
            confidence=int(avg_confidence),
            analysis_summary=f"Detected {suspicious_count} suspicious IOC(s) from {total_entities} entities",
        )
        db.add(threat)
        db.flush()
        threat_id = threat.id

    # Return existing alert if one already exists
    if existing_alert:
        return existing_alert

    # Create alert
    alert = Alert(
        threat_id=threat_id,
        title=f"Suspicious IOC Detected: {entity_types}",
        description=f"Found {suspicious_count} suspicious indicator(s) from intelligence record. "
        f"Entity types: {entity_types}. Risk score: {risk_score}",
        severity=severity.value,
        risk_score=risk_score,
        status=AlertStatus.NEW.value,
    )
    db.add(alert)

    db.commit()
    db.refresh(alert)

    return alert


def scan_analyzed_intelligence_for_iocs(
    db: Session,
    limit: int = 100,
    risk_threshold: int = 50,
) -> dict:
    """Scan recently analyzed intelligence records for IOC-based alerts.

    Returns dict with statistics about alerts generated.
    """
    from backend.app.models.enums import ProcessingStatus

    # Find intelligence records with ANALYZED status that have entities but no alerts
    query = (
        select(Intelligence)
        .where(
            Intelligence.processing_status == ProcessingStatus.ANALYZED,
        )
        .outerjoin(Threat)
        .outerjoin(Alert)
        .where(Alert.id == None)  # noqa: E711
        .limit(limit)
    )

    intel_records = db.scalars(query).all()

    alerts_generated = 0
    alerts_skipped = 0
    errors = []

    for intel in intel_records:
        try:
            alert = check_intelligence_for_iocs(db, intel.id, risk_threshold)
            if alert:
                alerts_generated += 1
            else:
                alerts_skipped += 1
        except Exception as e:
            errors.append(str(e)[:200])

    return {
        "records_scanned": len(intel_records),
        "alerts_generated": alerts_generated,
        "alerts_skipped": alerts_skipped,
        "errors": errors[:10] if errors else [],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def auto_generate_alerts_from_entities(
    db: Session,
    intelligence_id: int,
    risk_multiplier: float = 1.0,
) -> Optional[Alert]:
    """Generate alert based on entities extracted from analyzed intelligence.

    This function is called after analysis completes to automatically
    generate alerts for intelligence records containing suspicious IOCs.
    """
    intel = db.get(Intelligence, intelligence_id)
    if not intel:
        return None

    # Get all entities for this intelligence
    entities = (
        db.execute(
            select(Entity)
            .join(Intelligence.entities)
            .where(Intelligence.id == intelligence_id)
        )
        .scalars()
        .all()
    )

    if not entities:
        return None

    # Check for high-confidence entities (>= 80) as trigger
    high_confidence_entities = [e for e in entities if (e.confidence or 0) >= 80]

    if not high_confidence_entities:
        return None

    # Calculate aggregate risk
    avg_confidence = sum(e.confidence or 50 for e in high_confidence_entities) / len(
        high_confidence_entities
    )
    base_risk = min(100, int(avg_confidence))

    # Check if threat already exists
    existing_threat = db.scalar(
        select(Threat).where(Threat.intelligence_id == intelligence_id)
    )

    # Determine severity
    adjusted_risk = int(base_risk * risk_multiplier)
    if adjusted_risk >= 80:
        severity = Severity.CRITICAL
    elif adjusted_risk >= 60:
        severity = Severity.HIGH
    elif adjusted_risk >= 40:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW

    # Check if alert already exists for this threat
    existing_alert = None
    if existing_threat:
        existing_alert = db.scalar(
            select(Alert).where(Alert.threat_id == existing_threat.id)
        )
        if existing_alert:
            return existing_alert

    # Generate alert title based on entity types
    unique_types = set(e.entity_type.value for e in high_confidence_entities)
    title = f"High-Confidence IOC: {', '.join(sorted(unique_types))}"

    threat_id = None

    # If existing threat, update it
    if existing_threat:
        existing_threat.risk_score = adjusted_risk
        existing_threat.severity = severity.value
        db.add(existing_threat)
        threat_id = existing_threat.id

    # If no existing threat, create one
    if not threat_id:
        new_threat = Threat(
            intelligence_id=intelligence_id,
            threat_category=f"IOC: {', '.join(sorted(unique_types))}",
            severity=severity.value,
            risk_score=adjusted_risk,
            confidence=int(avg_confidence),
            analysis_summary="Automated threat assessment from IOC extraction",
        )
        db.add(new_threat)
        db.flush()
        threat_id = new_threat.id

    # Create alert
    alert = Alert(
        threat_id=threat_id,
        title=title,
        description=f"Detected {len(high_confidence_entities)} high-confidence indicators requiring attention. "
        f"Threat category: {', '.join(sorted(unique_types))}",
        severity=severity.value,
        risk_score=adjusted_risk,
        status=AlertStatus.NEW.value,
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    return alert
