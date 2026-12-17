"""Endpoints for deterministic IOC extraction and entity linking."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.schemas.analysis import BatchAnalysisRead, IntelligenceAnalysisRead
from backend.app.services.analysis import (
    IntelligenceNotFoundError,
    analyze_intelligence,
    analyze_pending_intelligence,
)

router = APIRouter(prefix="/api/v1/analysis", tags=["Intelligence Analysis"])


@router.post("/intelligence/{intelligence_id}", response_model=IntelligenceAnalysisRead)
def analyze_one(intelligence_id: int, db: Session = Depends(get_db)):
    try:
        return analyze_intelligence(db, intelligence_id)
    except IntelligenceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/pending", response_model=BatchAnalysisRead)
def analyze_pending(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    return analyze_pending_intelligence(db, limit=limit)
