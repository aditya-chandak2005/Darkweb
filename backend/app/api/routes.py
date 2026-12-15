"""Versioned API routes for sources and intelligence ingestion."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from backend.app.database.connection import get_db
from backend.app.models import Intelligence, Source
from backend.app.schemas import IntelligenceRead, SourceCreate, SourceRead
from backend.app.schemas.ingestion import IngestionRequest, IngestionResult
from backend.app.services.ingestion import (
    SourceInactiveError,
    SourceNotFoundError,
    ingest_intelligence,
)

router = APIRouter(prefix="/api/v1", tags=["CTI"])


@router.post("/sources", response_model=SourceRead, status_code=status.HTTP_201_CREATED)
def create_source(payload: SourceCreate, db: Session = Depends(get_db)):
    existing = db.scalar(select(Source).where(Source.source_identifier == payload.source_identifier))
    if existing is not None:
        raise HTTPException(status_code=409, detail="A source with this identifier already exists.")
    source = Source(**payload.model_dump())
    db.add(source)
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Source could not be created; check unique fields.") from exc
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
