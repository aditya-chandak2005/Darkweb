"""API endpoints for authorized public intelligence collectors."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.schemas.collectors import CisaKevCollectionResult, CollectorStatus
from backend.app.services.cisa_kev import CisaKevFeedError, collect_cisa_kev
from backend.app.models import Source
from sqlalchemy import select

router = APIRouter(prefix="/api/v1/collectors", tags=["Collectors"])


@router.post("/cisa-kev/run", response_model=CisaKevCollectionResult)
def run_cisa_kev_collection(db: Session = Depends(get_db)):
    """Run one on-demand collection of the official CISA KEV catalog."""
    try:
        return collect_cisa_kev(db)
    except CisaKevFeedError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/cisa-kev/status", response_model=CollectorStatus)
def cisa_kev_status(db: Session = Depends(get_db)):
    source = db.scalar(
        select(Source).where(
            Source.source_identifier
            == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        )
    )
    if source is None:
        raise HTTPException(
            status_code=404, detail="CISA KEV collector has not run yet."
        )
    return source
