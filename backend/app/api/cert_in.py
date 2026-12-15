"""API routes for the public CERT-In advisory collector."""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.models import Source
from backend.app.schemas.cert_in import CertInCollectionResult, CertInCollectorStatus
from backend.app.services.cert_in import (
    CERT_IN_SOURCE_IDENTIFIER,
    CertInFeedError,
    collect_cert_in_advisories,
)

router = APIRouter(prefix="/api/v1/collectors/cert-in", tags=["CERT-In"])


@router.post("/run", response_model=CertInCollectionResult)
def run_cert_in_collection(db: Session = Depends(get_db)):
    try:
        return collect_cert_in_advisories(db)
    except CertInFeedError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/status", response_model=CertInCollectorStatus)
def cert_in_status(db: Session = Depends(get_db)):
    source = db.scalar(select(Source).where(
        Source.source_identifier == CERT_IN_SOURCE_IDENTIFIER
    ))
    if source is None:
        raise HTTPException(status_code=404, detail="CERT-In collector has not run yet.")
    return source
