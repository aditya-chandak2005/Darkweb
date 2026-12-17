"""APScheduler integration and durable collector execution history.

NVD remains manual in this phase: the existing adapter performs single-CVE
lookups, not a bounded incremental feed sync. It will be scheduled after that
incremental collector is implemented and tested.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.config import create_settings
from backend.app.database.connection import SessionLocal
from backend.app.models import CollectionRun, Intelligence
from backend.app.services.cisa_kev import collect_cisa_kev
from backend.app.services.cert_in import collect_cert_in_advisories
from backend.app.services.nvd_sync import sync_nvd_modified_cves
from backend.app.services.analysis import analyze_pending_intelligence
from backend.app.services.alerting import (
    check_intelligence_for_iocs,
    auto_generate_alerts_from_entities,
    scan_analyzed_intelligence_for_iocs,
)

_scheduler: BackgroundScheduler | None = None
_scheduler_lock = threading.Lock()
_source_locks = {key: threading.Lock() for key in ("cisa-kev", "cert-in", "nvd")}


def get_schedule_config() -> dict[str, int]:
    cfg = create_settings()
    return {
        "cisa-kev": cfg.cisa_interval_minutes,
        "cert-in": cfg.certin_interval_minutes,
        "nvd": cfg.nvd_interval_minutes,
    }


def execute_collector(source_key: str, trigger: str = "SCHEDULED") -> dict:
    """Run one collector independently and persist success/failure metrics."""
    if source_key not in _source_locks:
        raise ValueError(f"Unsupported automated collector: {source_key}")
    lock = _source_locks[source_key]
    if not lock.acquire(blocking=False):
        return {
            "source_key": source_key,
            "status": "SKIPPED",
            "reason": "A run is already active.",
        }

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
            run.records_updated = result.records_updated
            run.records_skipped = result.records_skipped
        elif source_key == "cert-in":
            result = collect_cert_in_advisories(db)
            run.source_id = result.source_id
            run.records_received = result.records_received
            run.records_inserted = result.records_inserted
            run.records_duplicated = result.records_duplicated
            run.records_updated = result.records_updated
            run.records_skipped = result.records_skipped
        elif source_key == "nvd":
            result = sync_nvd_modified_cves(db)
            run.source_id = result.source_id
            run.records_received = result.records_received
            run.records_inserted = result.records_inserted
            run.records_duplicated = result.records_duplicated
            run.records_updated = result.records_updated
            run.records_skipped = result.records_skipped
        run.status = "SUCCESS"

        # Auto-trigger analysis for newly ingested records
        if run.records_inserted > 0 or run.records_updated > 0:
            try:
                analysis_result = analyze_pending_intelligence(db, limit=100)
                run.records_analyzed = analysis_result.get("records_analyzed", 0)
                run.records_analysis_failed = analysis_result.get("records_failed", 0)
            except Exception as analysis_exc:
                # Log but don't fail the collection run
                run.records_analyzed = 0
                run.records_analysis_failed = 0
                if run.error_message:
                    run.error_message += f"; Analysis error: {type(analysis_exc).__name__}: {analysis_exc}"
                else:
                    run.error_message = (
                        f"Analysis error: {type(analysis_exc).__name__}: {analysis_exc}"
                    )

        # Auto-trigger IOC-based alert generation for analyzed records
        try:
            alert_stats = generate_alerts_from_analyzed_records(
                db, limit=run.records_analyzed or 50
            )
            if alert_stats.get("alerts_generated", 0) > 0:
                # Track alerts generated as part of IOC pipeline
                pass  # Alerts are now part of the threat assessment workflow
        except Exception as alert_exc:
            # Log but don't fail the collection run
            if run.error_message:
                run.error_message += (
                    f"; IOC alert error: {type(alert_exc).__name__}: {alert_exc}"
                )
            else:
                run.error_message = (
                    f"IOC alert error: {type(alert_exc).__name__}: {alert_exc}"
                )

        return {
            "source_key": source_key,
            "status": run.status,
            "records_received": run.records_received,
            "records_inserted": run.records_inserted,
            "records_duplicated": run.records_duplicated,
            "records_updated": run.records_updated,
            "records_skipped": run.records_skipped,
            "records_analyzed": run.records_analyzed,
            "records_analysis_failed": run.records_analysis_failed,
        }
    except Exception as exc:
        db.rollback()
        run.status = "FAILED"
        run.error_message = f"{type(exc).__name__}: {str(exc)}"[:2000]
        return {
            "source_key": source_key,
            "status": "FAILED",
            "error": run.error_message,
        }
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
    cfg = create_settings()
    if not cfg.scheduler_enabled:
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
        schedules.append(
            {
                "source_key": source_key,
                "enabled": running,
                "interval_minutes": minutes,
                "next_run_at": job.next_run_time if job else None,
            }
        )
    return {"scheduler_running": running, "schedules": schedules}


def list_collection_runs(db: Session, source_key: str | None = None, limit: int = 50):
    query = select(CollectionRun).order_by(
        CollectionRun.started_at.desc(), CollectionRun.id.desc()
    )
    if source_key:
        query = query.where(CollectionRun.source_key == source_key)
    return db.scalars(query.limit(limit)).all()


def process_ioc_alerts_for_intelligence(
    db: Session,
    intelligence_id: int,
    risk_threshold: int = 50,
) -> dict:
    """Process an intelligence record for IOC-based alert generation.

    This is called after analysis completes to automatically generate
    alerts for intelligence records containing suspicious IOCs.

    Returns dict with alert generation results.
    """

    alert = check_intelligence_for_iocs(db, intelligence_id, risk_threshold)
    if alert:
        return {
            "intelligence_id": intelligence_id,
            "alert_generated": True,
            "alert_id": alert.id,
            "severity": alert.severity,
            "risk_score": alert.risk_score,
        }
    return {
        "intelligence_id": intelligence_id,
        "alert_generated": False,
        "alert_id": None,
    }


def generate_alerts_from_analyzed_records(
    db: Session,
    limit: int = 50,
    risk_threshold: int = 50,
) -> dict:
    """Scan all analyzed intelligence records for IOC-based alert generation.

    This function runs periodically (or after collection runs) to ensure
    all high-risk intelligence records have corresponding alerts.

    Returns dict with statistics about alerts generated.
    """
    from backend.app.models.enums import ProcessingStatus
    from backend.app.models import Threat

    alert_stats = scan_analyzed_intelligence_for_iocs(db, limit, risk_threshold)

    # Also check for analyzed records without threats that have high-risk entities
    analyzed_without_threats = (
        db.execute(
            select(Intelligence).where(
                Intelligence.processing_status == ProcessingStatus.ANALYZED,
                Intelligence.id.not_in(select(Threat.intelligence_id)),
            )
        )
        .scalars()
        .limit(limit)
        .all()
    )

    for intel in analyzed_without_threats:
        try:
            alert = auto_generate_alerts_from_entities(db, intel.id)
            if alert:
                alert_stats["alerts_generated"] = (
                    alert_stats.get("alerts_generated", 0) + 1
                )
        except Exception as e:
            alert_stats.setdefault("errors", []).append(
                f"Intel {intel.id}: {str(e)[:100]}"
            )

    return alert_stats
