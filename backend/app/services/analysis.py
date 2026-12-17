"""Explainable IOC extraction and entity linking for stored intelligence."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from backend.app.models import Entity, Intelligence
from backend.app.models.enums import EntityType, ProcessingStatus

# Comprehensive TLD list - includes common gTLDs, ccTLDs, and new gTLDs
TLD_PATTERN = (
    r"(?:com|net|org|edu|gov|mil|int|info|biz|dev|app|xyz|online|site|cloud|tech|me|ai|"
    r"io|co|uk|us|ca|au|de|fr|jp|cn|in|br|mx|ru|kr|nl|es|it|pl|be|ch|at|se|no|dk|fi|"
    r"cz|hu|gr|pt|ie|nz|za|sg|hk|tw|my|th|vn|ph|id|ar|cl|co|ve|pe|ec|uy|py|bo|gt|"
    r"cr|pa|sv|hn|ni|do|pr|cu|jm|tt|bb|gd|lc|vc|kn|ag|dm|sr|gy|gf|fk|pm|wf|nc|pf|"
    r"tv|fm|mh|pw|nr|ki|to|ws|nu|ck|tk|cc|ws|biz|name|pro|aero|coop|museum|jobs|mobi|"
    r"travel|cat|asia|tel|xxx|post|gov|edu|mil|arpa|root|localhost|example|test|invalid|"
    r"local|internal|corp|home|lan|onion|bit|eth|crypto|wallet|dao|nft|defi|web3|metaverse|"
    r"ai|ml|cf|ga|tk|gq|top|win|loan|date|trade|review|party|science|accountant|download|"
    r"racing|faith|cricket|bid|stream|pw|bid|men|gdn|club|online|vip|wang|mom|shop|store|"
    r"site|space|website|host|press|link|center|city|company|solutions|services|systems|"
    r"network|technology|digital|software|agency|media|studio|design|graphics|photo|pictures|"
    r"video|film|live|tv|news|blog|social|community|forum|chat|mail|email|cloud|storage|"
    r"data|analytics|stats|metrics|monitor|security|safe|protect|shield|guard|lock|key|"
    r"identity|auth|access|login|signup|register|account|profile|settings|dashboard|admin|"
    r"api|app|dev|test|staging|prod|production|demo|preview|beta|alpha|release|stable|"
    r"latest|current|next|previous|old|new|update|upgrade|patch|fix|hotfix|bug|issue|"
    r"feature|enhancement|improvement|optimization|performance|speed|fast|quick|rapid|"
    r"instant|real-time|live|streaming|broadcast|cast|podcast|radio|music|audio|sound|"
    r"voice|speech|text|chat|message|mail|email|sms|notification|alert|warning|error|"
    r"info|debug|trace|log|audit|history|record|archive|backup|restore|sync|replicate|"
    r"cluster|node|server|host|client|gateway|proxy|load-balancer|firewall|router|switch|"
    r"database|cache|queue|topic|stream|pipeline|workflow|job|task|cron|schedule|timer|"
    r"event|trigger|webhook|callback|hook|integration|connector|adapter|bridge|gateway|"
    r"service|microservice|function|lambda|container|pod|deployment|release|build|ci|cd|"
    r"git|repo|repository|branch|commit|merge|pull|push|fetch|clone|fork|star|watch|"
    r"issue|pr|review|approve|reject|comment|label|milestone|project|board|sprint|backlog|"
    r"epic|story|task|bug|feature|spike|chore|refactor|docs|test|spec|e2e|unit|integration|"
    r"mock|stub|fake|double|spy|verify|assert|expect|should|must|shall|will|can|may|might|"
    r"could|would|should|ought|need|dare|used|be|been|being|am|is|are|was|were|have|has|"
    r"had|do|does|did|say|said|get|got|make|made|go|went|know|knew|think|thought|see|saw|"
    r"take|took|come|came|want|wanted|use|used|find|found|give|gave|tell|told|work|worked|"
    r"call|called|try|tried|ask|asked|need|needed|feel|felt|become|became|leave|left|put|"
    r"mean|meant|keep|kept|let|let|begin|began|seem|seemed|help|helped|show|showed|hear|"
    r"heard|play|played|run|ran|move|moved|live|lived|believe|believed|bring|brought|happen|"
    r"happened|write|wrote|provide|provided|sit|sat|stand|stood|lose|lost|pay|paid|meet|met|"
    r"include|included|continue|continued|set|set|learn|learned|change|changed|lead|led|"
    r"understand|understood|watch|watched|follow|followed|stop|stopped|create|created|speak|"
    r"spoke|read|read|allow|allowed|add|added|spend|spent|grow|grew|open|opened|walk|walked|"
    r"win|won|offer|offered|remember|remembered|love|loved|consider|considered|appear|appeared|"
    r"buy|bought|wait|waited|serve|served|die|died|send|sent|expect|expected|build|built|stay|"
    r"stayed|fall|fell|cut|cut|reach|reached|kill|killed|remain|remained)"
)

URL_RE = re.compile(r"(?i)\bhttps?://[^\s<>\"']+")
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6_RE = re.compile(
    r"(?<![:\w])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![:\w])|(?<![:\w])(?:[0-9a-fA-F]{1,4}:){1,7}:(?![:\w])|(?<![:\w])(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}(?![:\w])|(?<![:\w])(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}(?![:\w])|(?<![:\w])(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}(?![:\w])|(?<![:\w])(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}(?![:\w])|(?<![:\w])(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}(?![:\w])|(?<![:\w])[0-9a-fA-F]{1,4}:(?:(?::[0-9a-fA-F]{1,4}){1,6})(?![:\w])|(?<![:\w])::(?:(?::[0-9a-fA-F]{1,4}){1,7}|:)(?![:\w])|(?<![:\w])fe80:(?::[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}(?![:\w])|(?<![:\w])::ffff:(?:(?:25[0-5]|(?:2[0-4]|1?\d?)\d)(?:\.(?:25[0-5]|(?:2[0-4]|1?\d?)\d)){3})(?![:\w])|(?<![:\w])(?:[0-9a-fA-F]{1,4}:){1,4}:(?:(?:25[0-5]|(?:2[0-4]|1?\d?)\d)(?:\.(?:25[0-5]|(?:2[0-4]|1?\d?)\d)){3})(?![:\w])"
)
CIDR_RE = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}(?![\w.])|(?<![:\w])(?:[0-9a-fA-F]{1,4}:){1,7}[0-9a-fA-F]{1,4}/\d{1,3}(?![:\w])"
)
DOMAIN_RE = re.compile(
    rf"(?i)(?<![@\w-])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+{TLD_PATTERN}(?![\w-])"
)
BTC_RE = re.compile(
    r"\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"
)
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
TRAILING_URL_PUNCTUATION = ".,;:!?)]}"


def _clean_url(value: str) -> str:
    return value.rstrip(TRAILING_URL_PUNCTUATION)


def extract_indicators(text: str) -> list[dict]:
    """Extract supported observable types without making attribution claims."""
    found: dict[tuple[str, str], dict] = {}

    def add(entity_type: EntityType, value: str, normalized: str, confidence: int = 95):
        key = (entity_type.value, normalized)
        found.setdefault(
            key,
            {
                "entity_type": entity_type,
                "entity_value": value,
                "normalized_value": normalized,
                "confidence": confidence,
            },
        )

    urls = [_clean_url(match.group(0)) for match in URL_RE.finditer(text)]
    for url in urls:
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if host:
            try:
                ipaddress.ip_address(host)
                add(EntityType.IP_ADDRESS, host, host.lower())
            except ValueError:
                add(EntityType.DOMAIN, host, host.lower())
        add(EntityType.URL, url, url.lower())

    for match in EMAIL_RE.finditer(text):
        value = match.group(0)
        add(EntityType.EMAIL, value, value.lower())

    for match in IP_RE.finditer(text):
        value = match.group(0)
        try:
            normalized = str(ipaddress.ip_address(value))
        except ValueError:
            continue
        add(EntityType.IP_ADDRESS, value, normalized)

    # IPv6 extraction
    for match in IPV6_RE.finditer(text):
        value = match.group(0)
        try:
            normalized = str(ipaddress.IPv6Address(value))
        except ValueError:
            continue
        add(EntityType.IP_ADDRESS, value, normalized, confidence=90)

    # CIDR extraction (IPv4 and IPv6)
    for match in CIDR_RE.finditer(text):
        value = match.group(0)
        try:
            network = ipaddress.ip_network(value, strict=False)
            normalized = str(network)
        except ValueError:
            continue
        add(EntityType.IP_ADDRESS, value, normalized, confidence=85)

    for match in DOMAIN_RE.finditer(text):
        value = match.group(0).rstrip(".")
        add(EntityType.DOMAIN, value, value.lower())

    for pattern in (BTC_RE, ETH_RE):
        for match in pattern.finditer(text):
            value = match.group(0)
            add(EntityType.CRYPTO_WALLET, value, value.lower(), confidence=90)

    return list(found.values())


class IntelligenceNotFoundError(Exception):
    pass


def analyze_intelligence(session: Session, intelligence_id: int) -> dict:
    """Extract indicators, persist entities and link them to one intelligence item."""
    record = session.scalar(
        select(Intelligence)
        .options(selectinload(Intelligence.entities))
        .where(Intelligence.id == intelligence_id)
    )
    if record is None:
        raise IntelligenceNotFoundError(
            f"Intelligence record {intelligence_id} was not found."
        )

    record.processing_status = ProcessingStatus.PROCESSING
    session.flush()
    try:
        evidence = f"{record.title}\n{record.original_content}"
        indicators = extract_indicators(evidence)
        linked = []
        for item in indicators:
            entity = session.scalar(
                select(Entity).where(
                    Entity.entity_type == item["entity_type"],
                    Entity.normalized_value == item["normalized_value"],
                )
            )
            if entity is None:
                entity = Entity(
                    entity_type=item["entity_type"],
                    entity_value=item["entity_value"],
                    normalized_value=item["normalized_value"],
                    confidence=item["confidence"],
                )
                session.add(entity)
                session.flush()
            if all(existing.id != entity.id for existing in record.entities):
                record.entities.append(entity)
            linked.append(
                {
                    "id": entity.id,
                    "entity_type": entity.entity_type.value,
                    "entity_value": entity.entity_value,
                    "normalized_value": entity.normalized_value,
                    "confidence": entity.confidence,
                }
            )

        record.normalized_content = record.normalized_content or evidence
        record.processing_status = ProcessingStatus.ANALYZED
        record.analyzed_at = datetime.now(timezone.utc)
        session.add(record)
        session.commit()
        return {
            "intelligence_id": record.id,
            "processing_status": record.processing_status.value,
            "analyzed_at": record.analyzed_at,
            "indicators_found": len(linked),
            "entities": linked,
            "analysis_method": "deterministic_regex_v1",
            "limitations": [
                "Extracted indicators are observables, not proof of malicious activity.",
                "No threat-actor attribution or intent is inferred.",
            ],
        }
    except Exception:
        session.rollback()
        raise


def analyze_pending_intelligence(session: Session, limit: int = 50) -> dict:
    """Analyze a bounded batch of NEW records independently."""
    records = session.scalars(
        select(Intelligence.id)
        .where(Intelligence.processing_status == ProcessingStatus.NEW)
        .order_by(Intelligence.collected_at.asc(), Intelligence.id.asc())
        .limit(limit)
    ).all()
    succeeded = failed = 0
    results = []
    for record_id in records:
        try:
            results.append(analyze_intelligence(session, record_id))
            succeeded += 1
        except Exception as exc:
            failed += 1
            results.append(
                {
                    "intelligence_id": record_id,
                    "processing_status": "FAILED",
                    "error": f"{type(exc).__name__}: {str(exc)}"[:500],
                }
            )
            record = session.get(Intelligence, record_id)
            if record is not None:
                record.processing_status = ProcessingStatus.FAILED
                session.commit()
    return {
        "records_considered": len(records),
        "records_analyzed": succeeded,
        "records_failed": failed,
        "results": results,
    }


def get_intelligence_version_history(session: Session, intelligence_id: int) -> dict:
    """Retrieve the complete version lineage for an intelligence record.

    Returns the current version and all previous versions in chronological order
    (oldest first). This allows tracking how threat intelligence evidence has evolved.
    """
    record = session.get(Intelligence, intelligence_id)
    if record is None:
        raise IntelligenceNotFoundError(
            f"Intelligence record {intelligence_id} was not found."
        )

    # Build version chain by following previous_version links
    version_chain = []
    current = record

    # Traverse backwards to find all previous versions
    while current is not None:
        version_chain.append(current)
        if current.previous_version_id:
            current = session.get(Intelligence, current.previous_version_id)
        else:
            current = None

    # Reverse to get chronological order (oldest first)
    version_chain.reverse()

    # Convert to dict format
    versions = []
    for v in version_chain:
        # Get next_version_id from relationship if loaded, otherwise compute from chain
        next_ver_id = None
        if v.next_version:
            next_ver_id = (
                v.next_version.id
                if isinstance(v.next_version, Intelligence)
                else v.next_version
            )

        versions.append(
            {
                "id": v.id,
                "version": v.version,
                "title": v.title,
                "original_content": v.original_content,
                "normalized_content": v.normalized_content,
                "threat_type": v.threat_type,
                "severity": v.severity.value
                if hasattr(v.severity, "value")
                else v.severity,
                "risk_score": v.risk_score,
                "processing_status": v.processing_status.value
                if hasattr(v.processing_status, "value")
                else v.processing_status,
                "collected_at": v.collected_at,
                "analyzed_at": v.analyzed_at,
                "created_at": v.created_at,
                "updated_at": v.updated_at,
                "previous_version_id": v.previous_version_id,
                "next_version_id": next_ver_id,
            }
        )

    # current is the latest version (last in chain)
    latest = version_chain[-1] if version_chain else record

    result = {
        "current_version_id": latest.id,
        "current_version": versions[-1] if versions else None,
        "previous_versions": versions[:-1],
        "version_count": len(versions),
    }

    return result


class IntelligenceVersionNotFoundError(Exception):
    """Raised when an intelligence record has no version history."""

    pass
