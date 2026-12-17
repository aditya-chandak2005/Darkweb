"""Monitoring and manual execution endpoints for automated collectors."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.schemas.automation import AutomationStatusRead, CollectionRunRead
from backend.app.services.automation import (
    execute_collector,
    list_collection_runs,
    scheduler_status,
)

router = APIRouter(prefix="/api/v1/automation", tags=["Automation"])


@router.get("/status", response_model=AutomationStatusRead)
def get_automation_status():
    return scheduler_status()


@router.get("/runs", response_model=list[CollectionRunRead])
def get_collection_runs(
    source_key: str | None = Query(default=None, pattern=r"^(cisa-kev|cert-in|nvd)$"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    return list_collection_runs(db, source_key=source_key, limit=limit)


@router.post("/run/{source_key}", response_model=CollectionRunRead)
def run_collector_now(source_key: str, db: Session = Depends(get_db)):
    if source_key not in {"cisa-kev", "cert-in", "nvd"}:
        raise HTTPException(
            status_code=404,
            detail="Collector is not available for automated execution.",
        )
    result = execute_collector(source_key, trigger="MANUAL")
    if result.get("status") == "SKIPPED":
        raise HTTPException(status_code=409, detail=result["reason"])
    runs = list_collection_runs(db, source_key=source_key, limit=1)
    if not runs:
        raise HTTPException(
            status_code=500,
            detail="Collection execution did not create a history record.",
        )
    return runs[0]
