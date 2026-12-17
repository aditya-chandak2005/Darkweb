"""API endpoints for NVD vulnerability enrichment and incremental synchronization."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.schemas.nvd import NvdCollectionResult, NvdLookupRequest, NvdSyncResult
from backend.app.services.nvd import NvdApiError, collect_nvd_cve
from backend.app.services.nvd_sync import NvdSyncError, sync_nvd_modified_cves

router = APIRouter(prefix="/api/v1/collectors/nvd", tags=["NVD"])


@router.post("/lookup", response_model=NvdCollectionResult)
def lookup_nvd_cve(payload: NvdLookupRequest, db: Session = Depends(get_db)):
    try:
        return collect_nvd_cve(db, payload.cve_id)
    except NvdApiError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.post("/sync", response_model=NvdSyncResult)
def sync_nvd(db: Session = Depends(get_db)):
    try:
        return sync_nvd_modified_cves(db)
    except NvdSyncError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
