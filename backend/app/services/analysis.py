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

URL_RE = re.compile(r"(?i)\bhttps?://[^\s<>\"']+")
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
DOMAIN_RE = re.compile(r"(?i)(?<![@\w-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|edu|gov|mil|int|in|io|co|uk|us|info|biz|dev|app|xyz|online|site|cloud|tech|me|ai)(?![\w-])")
BTC_RE = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
TRAILING_URL_PUNCTUATION = ".,;:!?)]}"


def _clean_url(value: str) -> str:
    return value.rstrip(TRAILING_URL_PUNCTUATION)


def extract_indicators(text: str) -> list[dict]:
    """Extract supported observable types without making attribution claims."""
    found: dict[tuple[str, str], dict] = {}

    def add(entity_type: EntityType, value: str, normalized: str, confidence: int = 95):
        key = (entity_type.value, normalized)
        found.setdefault(key, {
            "entity_type": entity_type,
            "entity_value": value,
            "normalized_value": normalized,
            "confidence": confidence,
        })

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
        raise IntelligenceNotFoundError(f"Intelligence record {intelligence_id} was not found.")

    record.processing_status = ProcessingStatus.PROCESSING
    session.flush()
    try:
        evidence = f"{record.title}\n{record.original_content}"
        indicators = extract_indicators(evidence)
        linked = []
        for item in indicators:
            entity = session.scalar(select(Entity).where(
                Entity.entity_type == item["entity_type"],
                Entity.normalized_value == item["normalized_value"],
            ))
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
            linked.append({
                "id": entity.id,
                "entity_type": entity.entity_type.value,
                "entity_value": entity.entity_value,
                "normalized_value": entity.normalized_value,
                "confidence": entity.confidence,
            })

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
            results.append({
                "intelligence_id": record_id,
                "processing_status": "FAILED",
                "error": f"{type(exc).__name__}: {str(exc)}"[:500],
            })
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
