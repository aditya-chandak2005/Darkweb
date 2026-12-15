"""Deterministic, source-aware intelligence ingestion.

External collection is handled by authorized feed adapters. Batch ingestion
uses one transaction so large public catalogs do not cause one commit per row.
"""
from hashlib import sha256
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models import Intelligence, Source
from backend.app.models.enums import ProcessingStatus
from backend.app.schemas.ingestion import IngestionRequest


class SourceNotFoundError(Exception):
    pass


class SourceInactiveError(Exception):
    pass


def normalize_content(content: str) -> str:
    """Normalize whitespace without altering the original evidence."""
    return re.sub(r"\\s+", " ", content).strip()


def fingerprint_content(normalized_content: str) -> str:
    return sha256(normalized_content.encode("utf-8")).hexdigest()


def ingest_intelligence(session: Session, payload: IngestionRequest) -> tuple[Intelligence, bool]:
    """Persist one record, returning the existing row when it is a duplicate."""
    source = session.scalar(select(Source).where(Source.id == payload.source_id))
    if source is None:
        raise SourceNotFoundError(f"Source {payload.source_id} does not exist.")
    if not source.is_active:
        raise SourceInactiveError(f"Source {payload.source_id} is inactive.")

    normalized = normalize_content(payload.content)
    fingerprint = fingerprint_content(normalized)
    existing = session.scalar(select(Intelligence).where(
        Intelligence.source_id == source.id,
        Intelligence.content_fingerprint == fingerprint,
    ))
    if existing is None and payload.external_id:
        existing = session.scalar(select(Intelligence).where(
            Intelligence.source_id == source.id,
            Intelligence.external_id == payload.external_id,
        ))
    if existing is not None:
        return existing, True

    record = Intelligence(
        source=source, external_id=payload.external_id, title=payload.title,
        original_content=payload.content, normalized_content=normalized,
        content_fingerprint=fingerprint, threat_type=payload.threat_type,
        severity=payload.severity, risk_score=0,
        processing_status=ProcessingStatus.NEW,
    )
    session.add(record)
    try:
        session.commit()
    except Exception:
        session.rollback()
        concurrent = session.scalar(select(Intelligence).where(
            Intelligence.source_id == source.id,
            Intelligence.content_fingerprint == fingerprint,
        ))
        if concurrent is not None:
            return concurrent, True
        raise
    session.refresh(record)
    return record, False


def ingest_intelligence_batch(
    session: Session, source: Source, payloads: list[IngestionRequest]
) -> tuple[int, int]:
    """Ingest a feed batch in one transaction; return (inserted, duplicates)."""
    if not source.is_active:
        raise SourceInactiveError(f"Source {source.id} is inactive.")

    existing_pairs = session.execute(
        select(Intelligence.external_id, Intelligence.content_fingerprint).where(
            Intelligence.source_id == source.id
        )
    ).all()
    seen_external_ids = {external_id for external_id, _ in existing_pairs if external_id}
    seen_fingerprints = {fingerprint for _, fingerprint in existing_pairs}
    inserted = 0
    duplicates = 0

    for payload in payloads:
        normalized = normalize_content(payload.content)
        fingerprint = fingerprint_content(normalized)
        if fingerprint in seen_fingerprints or (
            payload.external_id and payload.external_id in seen_external_ids
        ):
            duplicates += 1
            continue

        session.add(Intelligence(
            source_id=source.id,
            external_id=payload.external_id,
            title=payload.title,
            original_content=payload.content,
            normalized_content=normalized,
            content_fingerprint=fingerprint,
            threat_type=payload.threat_type,
            severity=payload.severity,
            risk_score=0,
            processing_status=ProcessingStatus.NEW,
        ))
        inserted += 1
        seen_fingerprints.add(fingerprint)
        if payload.external_id:
            seen_external_ids.add(payload.external_id)

    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return inserted, duplicates
