"""APScheduler integration and durable collector execution history.

NVD remains manual in this phase: the existing adapter performs single-CVE
lookups, not a bounded incremental feed sync. It will be scheduled after that
incremental collector is implemented and tested.
"""
from __future__ import annotations

import os
import threading
import time
from datetime import datetime, timezone
from typing import Callable

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database.connection import SessionLocal
from backend.app.models import CollectionRun, Source
from backend.app.services.cisa_kev import collect_cisa_kev
from backend.app.services.cert_in import collect_cert_in_advisories
from backend.app.services.nvd_sync import sync_nvd_modified_cves

_scheduler: BackgroundScheduler | None = None
_scheduler_lock = threading.Lock()
_source_locks = {key: threading.Lock() for key in ("cisa-kev", "cert-in", "nvd")}


def _interval(name: str, default: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer number of minutes.") from exc
    if value < 5 or value > 10080:
        raise ValueError(f"{name} must be between 5 and 10080 minutes.")
    return value


def get_schedule_config() -> dict[str, int]:
    return {
        "cisa-kev": _interval("DARKWEB_CISA_INTERVAL_MINUTES", 360),
        "cert-in": _interval("DARKWEB_CERTIN_INTERVAL_MINUTES", 360),
        "nvd": _interval("DARKWEB_NVD_INTERVAL_MINUTES", 720),
    }


def execute_collector(source_key: str, trigger: str = "SCHEDULED") -> dict:
    """Run one collector independently and persist success/failure metrics."""
    if source_key not in _source_locks:
        raise ValueError(f"Unsupported automated collector: {source_key}")
    lock = _source_locks[source_key]
    if not lock.acquire(blocking=False):
        return {"source_key": source_key, "status": "SKIPPED", "reason": "A run is already active."}

    started = datetime.now(timezone.utc)
    started_clock = time.perf_counter()
    db: Session = SessionLocal()
    run = CollectionRun(
        source_key=source_key,
        trigger=trigger,
        status="RUNNING",
        started_at=started,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    try:
        if source_key == "cisa-kev":
            result = collect_cisa_kev(db)
            run.source_id = result.source_id
            run.records_received = result.records_received
            run.records_inserted = result.records_inserted
            run.records_duplicated = result.records_duplicated
            run.records_skipped = result.records_skipped
        elif source_key == "cert-in":
            result = collect_cert_in_advisories(db)
            run.source_id = result.source_id
            run.records_received = result.records_received
            run.records_inserted = result.records_inserted
            run.records_duplicated = result.records_duplicated
            run.records_skipped = result.records_skipped
        elif source_key == "nvd":
            result = sync_nvd_modified_cves(db)
            run.source_id = result.source_id
            run.records_received = result.records_received
            run.records_inserted = result.records_inserted
            run.records_duplicated = result.records_duplicated
            run.records_skipped = result.records_skipped
        run.status = "SUCCESS"
        return {
            "source_key": source_key,
            "status": run.status,
            "records_received": run.records_received,
            "records_inserted": run.records_inserted,
            "records_duplicated": run.records_duplicated,
            "records_skipped": run.records_skipped,
        }
    except Exception as exc:
        db.rollback()
        run.status = "FAILED"
        run.error_message = f"{type(exc).__name__}: {str(exc)}"[:2000]
        return {"source_key": source_key, "status": "FAILED", "error": run.error_message}
    finally:
        run.finished_at = datetime.now(timezone.utc)
        run.duration_ms = max(0, int((time.perf_counter() - started_clock) * 1000))
        db.add(run)
        db.commit()
        db.close()
        lock.release()


def start_scheduler() -> BackgroundScheduler | None:
    """Start one in-process scheduler; use a single API worker in this phase."""
    global _scheduler
    if os.getenv("DARKWEB_SCHEDULER_ENABLED", "true").strip().lower() not in {"1", "true", "yes", "on"}:
        return None
    with _scheduler_lock:
        if _scheduler is not None and _scheduler.running:
            return _scheduler
        config = get_schedule_config()
        scheduler = BackgroundScheduler(timezone="UTC", daemon=True)
        for source_key, minutes in config.items():
            scheduler.add_job(
                execute_collector,
                trigger=IntervalTrigger(minutes=minutes, timezone="UTC"),
                args=[source_key, "SCHEDULED"],
                id=f"darkweb-{source_key}",
                name=f"DARKWEB {source_key} collection",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
                misfire_grace_time=300,
            )
        scheduler.start()
        _scheduler = scheduler
        return scheduler


def stop_scheduler() -> None:
    global _scheduler
    with _scheduler_lock:
        if _scheduler is not None and _scheduler.running:
            _scheduler.shutdown(wait=False)
        _scheduler = None


def scheduler_status() -> dict:
    scheduler = _scheduler
    running = bool(scheduler and scheduler.running)
    schedules = []
    config = get_schedule_config()
    for source_key, minutes in config.items():
        job = scheduler.get_job(f"darkweb-{source_key}") if running else None
        schedules.append({
            "source_key": source_key,
            "enabled": running,
            "interval_minutes": minutes,
            "next_run_at": job.next_run_time if job else None,
        })
    return {"scheduler_running": running, "schedules": schedules}


def list_collection_runs(db: Session, source_key: str | None = None, limit: int = 50):
    query = select(CollectionRun).order_by(CollectionRun.started_at.desc(), CollectionRun.id.desc())
    if source_key:
        query = query.where(CollectionRun.source_key == source_key)
    return db.scalars(query.limit(limit)).all()
