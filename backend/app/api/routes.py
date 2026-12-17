"""Versioned API routes for sources and intelligence ingestion."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from backend.app.database.connection import get_db
from backend.app.models import Intelligence, Source
from backend.app.models.enums import Severity
from backend.app.schemas import IntelligenceRead, SourceCreate, SourceRead
from backend.app.schemas.ingestion import IngestionRequest, IngestionResult
from backend.app.schemas.analysis import (
    IntelligenceVersionHistory,
    IntelligenceVersionRead,
)
from backend.app.services.ingestion import (
    SourceInactiveError,
    SourceNotFoundError,
    ingest_intelligence,
)
from backend.app.services.analysis import (
    get_intelligence_version_history,
    create_intelligence_version,
    compare_intelligence_versions,
    compare_two_versions,
    IntelligenceNotFoundError as AnalysisIntelligenceNotFoundError,
    IntelligenceVersionNotFoundError,
)

router = APIRouter(prefix="/api/v1", tags=["CTI"])


@router.post("/sources", response_model=SourceRead, status_code=status.HTTP_201_CREATED)
def create_source(payload: SourceCreate, db: Session = Depends(get_db)):
    existing = db.scalar(
        select(Source).where(Source.source_identifier == payload.source_identifier)
    )
    if existing is not None:
        raise HTTPException(
            status_code=409, detail="A source with this identifier already exists."
        )
    source = Source(**payload.model_dump())
    db.add(source)
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="Source could not be created; check unique fields."
        ) from exc
    db.refresh(source)
    return source


@router.get("/sources", response_model=list[SourceRead])
def list_sources(db: Session = Depends(get_db)):
    return db.scalars(select(Source).order_by(Source.created_at.desc())).all()


@router.post("/intelligence/ingest", response_model=IngestionResult)
def ingest(payload: IngestionRequest, db: Session = Depends(get_db)):
    try:
        record, duplicate = ingest_intelligence(db, payload)
    except SourceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SourceInactiveError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    return IngestionResult(
        duplicate=duplicate,
        message="Existing intelligence record returned; duplicate was not stored."
        if duplicate
        else "Intelligence record ingested successfully.",
        intelligence=record,
    )


@router.get("/intelligence", response_model=list[IntelligenceRead])
def list_intelligence(
    source_id: int | None = Query(default=None, gt=0),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    statement = select(Intelligence).options(selectinload(Intelligence.source))
    if source_id is not None:
        statement = statement.where(Intelligence.source_id == source_id)
    statement = statement.order_by(Intelligence.collected_at.desc()).limit(limit)
    return db.scalars(statement).all()


@router.get(
    "/intelligence/{intelligence_id}/versions",
    response_model=IntelligenceVersionHistory,
)
def get_intelligence_versions(
    intelligence_id: int,
    db: Session = Depends(get_db),
):
    """Get the complete version history and lineage for an intelligence record.

    Returns the current version with all previous versions in chronological order.
    Useful for tracking how threat intelligence evidence has evolved over time.
    """
    try:
        result = get_intelligence_version_history(db, intelligence_id)
    except AnalysisIntelligenceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return result


@router.post(
    "/intelligence/{intelligence_id}/version",
    response_model=IntelligenceVersionRead,
    status_code=status.HTTP_201_CREATED,
)
def create_version(
    intelligence_id: int,
    db: Session = Depends(get_db),
    title: str | None = Query(default=None, description="New title for the version"),
    original_content: str | None = Query(
        default=None, description="New original content for the version"
    ),
    normalized_content: str | None = Query(
        default=None, description="New normalized content for the version"
    ),
    threat_type: str | None = Query(default=None, description="New threat type"),
    severity: Severity | None = Query(default=None, description="New severity level"),
):
    """Create a new version of an existing intelligence record.

    Archives the current version and creates a new version with updated content.
    Useful when intelligence evidence is updated with new information.

    Returns the newly created version.
    """
    try:
        new_version = create_intelligence_version(
            session=db,
            intelligence_id=intelligence_id,
            title=title,
            original_content=original_content,
            normalized_content=normalized_content,
            threat_type=threat_type,
            severity=severity,
        )
    except AnalysisIntelligenceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except IntelligenceVersionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return new_version


@router.get(
    "/intelligence/{intelligence_id}/diff",
    response_model=dict[str, Any],
)
def compare_versions(
    intelligence_id: int,
    db: Session = Depends(get_db),
):
    """Compare an intelligence record with its immediate previous version.

    Returns a diff showing what changed between the current version and
    its immediate predecessor. Useful for tracking evolution of threat
    intelligence evidence over time.

    Returns:
        Dictionary with diff information including changed fields
    """
    try:
        result = compare_intelligence_versions(db, intelligence_id)
    except AnalysisIntelligenceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except IntelligenceVersionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return result


@router.get(
    "/intelligence/{intelligence_id}/diff/{version}",
    response_model=dict[str, Any],
)
def compare_version(
    intelligence_id: int,
    version: int,
    db: Session = Depends(get_db),
):
    """Compare a specific version of an intelligence record with its predecessor.

    Args:
        intelligence_id: ID of the intelligence record
        version: Version number to compare as "current"

    Returns:
        Dictionary with diff information for the specified version
    """
    try:
        result = compare_two_versions(db, intelligence_id, version)
    except (AnalysisIntelligenceNotFoundError, IntelligenceVersionNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return result
