"""Deterministic, source-aware intelligence ingestion.

External collection is handled by authorized feed adapters. Batch ingestion
uses one transaction so large public catalogs do not cause one commit per row.
"""

from hashlib import sha256
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models import Intelligence, Source
from backend.app.schemas.ingestion import IngestionRequest


class SourceNotFoundError(Exception):
    pass


class SourceInactiveError(Exception):
    pass


def normalize_content(content: str) -> str:
    """Normalize whitespace without altering the original evidence."""
    return re.sub(r"\s+", " ", content).strip()


def fingerprint_content(normalized_content: str) -> str:
    return sha256(normalized_content.encode("utf-8")).hexdigest()


def ingest_intelligence(
    session: Session, payload: IngestionRequest
) -> tuple[Intelligence, bool]:
    """Persist one record, returning the existing row when it is a duplicate.

    If an existing record has the same external_id but different content (updated evidence),
    a new version is created with incremented version number. The old record is preserved
    for audit trail with processing_status=ARCHIVED.
    """
    from backend.app.models.enums import ProcessingStatus

    source = session.scalar(select(Source).where(Source.id == payload.source_id))
    if source is None:
        raise SourceNotFoundError(f"Source {payload.source_id} does not exist.")
    if not source.is_active:
        raise SourceInactiveError(f"Source {payload.source_id} is inactive.")

    normalized = normalize_content(payload.content)
    fingerprint = fingerprint_content(normalized)

    # First check for exact content match (same fingerprint)
    existing = session.scalar(
        select(Intelligence).where(
            Intelligence.source_id == source.id,
            Intelligence.content_fingerprint == fingerprint,
        )
    )
    if existing is not None:
        return existing, True

    # Check for same external_id with different content (updated evidence)
    if payload.external_id:
        existing_by_ext = session.scalar(
            select(Intelligence)
            .where(
                Intelligence.source_id == source.id,
                Intelligence.external_id == payload.external_id,
            )
            .order_by(Intelligence.version.desc())
        )

        if existing_by_ext is not None:
            # Content changed - create new version
            old_record = existing_by_ext
            old_record.processing_status = ProcessingStatus.ARCHIVED
            session.add(old_record)

            record = Intelligence(
                source=source,
                external_id=payload.external_id,
                title=payload.title,
                original_content=payload.content,
                normalized_content=normalized,
                content_fingerprint=fingerprint,
                threat_type=payload.threat_type,
                severity=payload.severity,
                risk_score=0,
                processing_status=ProcessingStatus.NEW,
                version=old_record.version + 1,
                previous_version_id=old_record.id,
            )
            session.add(record)
            try:
                session.commit()
            except Exception:
                session.rollback()
                # Check if concurrent insert happened
                concurrent = session.scalar(
                    select(Intelligence).where(
                        Intelligence.source_id == source.id,
                        Intelligence.content_fingerprint == fingerprint,
                    )
                )
                if concurrent is not None:
                    return concurrent, True
                raise
            session.refresh(record)
            return record, False

    # No existing record - create new
    record = Intelligence(
        source=source,
        external_id=payload.external_id,
        title=payload.title,
        original_content=payload.content,
        normalized_content=normalized,
        content_fingerprint=fingerprint,
        threat_type=payload.threat_type,
        severity=payload.severity,
        risk_score=0,
        processing_status=ProcessingStatus.NEW,
        version=1,
    )
    session.add(record)
    try:
        session.commit()
    except Exception:
        session.rollback()
        concurrent = session.scalar(
            select(Intelligence).where(
                Intelligence.source_id == source.id,
                Intelligence.content_fingerprint == fingerprint,
            )
        )
        if concurrent is not None:
            return concurrent, True
        raise
    session.refresh(record)
    return record, False


def ingest_intelligence_batch(
    session: Session, source: Source, payloads: list[IngestionRequest]
) -> tuple[int, int, int]:
    """Ingest a feed batch in one transaction; return (inserted, duplicates, updated).

    Updated count tracks records where external_id existed but content changed (new version created).
    """
    from backend.app.models.enums import ProcessingStatus

    if not source.is_active:
        raise SourceInactiveError(f"Source {source.id} is inactive.")

    # Load existing records for this source
    existing_records = session.execute(
        select(
            Intelligence.external_id,
            Intelligence.content_fingerprint,
            Intelligence.id,
            Intelligence.version,
        ).where(Intelligence.source_id == source.id)
    ).all()

    seen_fingerprints = {fingerprint for _, fingerprint, _, _ in existing_records}
    # Map external_id -> (id, version, fingerprint)
    seen_external_ids = {
        external_id: (id_, version, fingerprint)
        for external_id, fingerprint, id_, version in existing_records
        if external_id
    }

    inserted = 0
    duplicates = 0
    updated = 0

    for payload in payloads:
        normalized = normalize_content(payload.content)
        fingerprint = fingerprint_content(normalized)

        # Exact content match - duplicate
        if fingerprint in seen_fingerprints:
            duplicates += 1
            continue

        # Same external_id but different content - update (new version)
        if payload.external_id and payload.external_id in seen_external_ids:
            old_id, old_version, old_fingerprint = seen_external_ids[
                payload.external_id
            ]

            # Archive old record
            old_record = session.get(Intelligence, old_id)
            if old_record:
                old_record.processing_status = ProcessingStatus.ARCHIVED
                session.add(old_record)

            # Create new version
            session.add(
                Intelligence(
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
                    version=old_version + 1,
                    previous_version_id=old_id,
                )
            )
            updated += 1
            seen_fingerprints.add(fingerprint)
            seen_external_ids[payload.external_id] = (
                None,
                old_version + 1,
                fingerprint,
            )  # Mark as updated
            continue

        # New record
        session.add(
            Intelligence(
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
                version=1,
            )
        )
        inserted += 1
        seen_fingerprints.add(fingerprint)
        if payload.external_id:
            seen_external_ids[payload.external_id] = (None, 1, fingerprint)

    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return inserted, duplicates, updated
