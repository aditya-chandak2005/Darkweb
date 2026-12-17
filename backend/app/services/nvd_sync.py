"""Incremental NVD CVE synchronization using the official NVD API 2.0."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.models import CollectorState, Source
from backend.app.models.enums import SourceType
from backend.app.schemas.ingestion import IngestionRequest
from backend.app.schemas.nvd import NvdSyncResult
from backend.app.services.ingestion import ingest_intelligence_batch
from backend.app.services.nvd import (
    NVD_API_URL,
    NVD_SOURCE_IDENTIFIER,
    _severity,
)

MAX_WINDOW_DAYS = 120
RESULTS_PER_PAGE = 2000
MAX_PAGE_BYTES = 25 * 1024 * 1024
OVERLAP = timedelta(minutes=2)
SAFETY_LAG = timedelta(minutes=2)


class NvdSyncError(Exception):
    """Raised when incremental NVD synchronization cannot complete safely."""


def _timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def build_nvd_sync_url(
    start: datetime, end: datetime, start_index: int, page_size: int = RESULTS_PER_PAGE
) -> str:
    if start.tzinfo is None or end.tzinfo is None or end <= start:
        raise NvdSyncError(
            "NVD sync window must use ordered timezone-aware timestamps."
        )
    if end - start > timedelta(days=MAX_WINDOW_DAYS):
        raise NvdSyncError("NVD API modification windows cannot exceed 120 days.")
    query = urlencode(
        {
            "lastModStartDate": _timestamp(start),
            "lastModEndDate": _timestamp(end),
            "resultsPerPage": page_size,
            "startIndex": start_index,
        }
    )
    return f"{NVD_API_URL}?{query}"


def fetch_nvd_modified_page(
    start: datetime,
    end: datetime,
    start_index: int,
    page_size: int = RESULTS_PER_PAGE,
    timeout: float = 60.0,
) -> dict:
    url = build_nvd_sync_url(start, end, start_index, page_size)
    headers = {"Accept": "application/json", "User-Agent": "DARKWEB-CTI/1.0"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    request = Request(url, headers=headers)
    for attempt in range(4):
        try:
            with urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise NvdSyncError(f"NVD API returned HTTP {response.status}.")
                raw = response.read(MAX_PAGE_BYTES + 1)
            if len(raw) > MAX_PAGE_BYTES:
                raise NvdSyncError("NVD response exceeded the 25 MiB page limit.")
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict) or not isinstance(
                payload.get("vulnerabilities"), list
            ):
                raise NvdSyncError(
                    "NVD returned an unexpected synchronization response."
                )
            return payload
        except HTTPError as exc:
            if exc.code not in {403, 429, 503} or attempt == 3:
                raise NvdSyncError(
                    f"NVD API synchronization failed with HTTP {exc.code}."
                ) from exc
            retry_after = exc.headers.get("Retry-After")
            delay = (
                min(60.0, float(retry_after))
                if retry_after and retry_after.isdigit()
                else 2 ** (attempt + 1)
            )
            time.sleep(delay)
        except (URLError, TimeoutError) as exc:
            if attempt == 3:
                raise NvdSyncError(
                    f"Unable to retrieve NVD modified CVEs: {exc}"
                ) from exc
            time.sleep(2 ** (attempt + 1))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise NvdSyncError(
                "NVD returned invalid JSON during synchronization."
            ) from exc
    raise NvdSyncError("NVD synchronization exhausted retries.")


def _get_nvd_source(session: Session) -> Source:
    source = session.scalar(
        select(Source).where(Source.source_identifier == NVD_SOURCE_IDENTIFIER)
    )
    if source is None:
        source = Source(
            name="NIST National Vulnerability Database",
            source_type=SourceType.API,
            description="NIST NVD CVE API 2.0 incremental modification feed.",
            source_identifier=NVD_SOURCE_IDENTIFIER,
            reliability_score=100,
            is_active=True,
        )
        session.add(source)
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            source = session.scalar(
                select(Source).where(Source.source_identifier == NVD_SOURCE_IDENTIFIER)
            )
            if source is None:
                raise
        else:
            session.refresh(source)
    if not source.is_active:
        raise NvdSyncError("The registered NVD source is inactive.")
    return source


def _page_payloads(
    vulnerabilities: list[dict], source_id: int
) -> tuple[list[IngestionRequest], int]:
    payloads: list[IngestionRequest] = []
    skipped = 0
    for item in vulnerabilities:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict):
            skipped += 1
            continue
        cve_id = cve.get("id")
        if not isinstance(cve_id, str) or not cve_id.startswith("CVE-"):
            skipped += 1
            continue
        descriptions = cve.get("descriptions") or []
        description = next(
            (
                d.get("value", "")
                for d in descriptions
                if isinstance(d, dict) and d.get("lang") == "en"
            ),
            "",
        )
        if not description:
            description = f"NVD record for {cve_id}"
        metrics = cve.get("metrics") or {}
        cvss_severity = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                data = entries[0].get("cvssData") or {}
                cvss_severity = data.get("baseSeverity") or entries[0].get(
                    "baseSeverity"
                )
                break
        payloads.append(
            IngestionRequest(
                source_id=source_id,
                external_id=cve_id,
                title=f"{cve_id}: NVD vulnerability record",
                content=json.dumps(cve, ensure_ascii=False, sort_keys=True),
                threat_type="VULNERABILITY_NVD",
                severity=_severity(cvss_severity),
            )
        )
    return payloads, skipped


def sync_nvd_modified_cves(
    session: Session,
    *,
    now: datetime | None = None,
    initial_lookback_days: int = 7,
    page_size: int = RESULTS_PER_PAGE,
    fetch_page=fetch_nvd_modified_page,
    sleep=time.sleep,
    page_delay_seconds: float = 6.1,
) -> NvdSyncResult:
    """Fetch every modified-CVE page and advance checkpoint only after full success."""
    if not 1 <= initial_lookback_days <= MAX_WINDOW_DAYS:
        raise NvdSyncError("Initial NVD lookback must be between 1 and 120 days.")
    if not 1 <= page_size <= RESULTS_PER_PAGE:
        raise NvdSyncError("NVD page size must be between 1 and 2000.")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    window_end = current - SAFETY_LAG
    state = session.get(CollectorState, "nvd")
    if state and state.last_successful_sync_at:
        checkpoint = state.last_successful_sync_at
        if checkpoint.tzinfo is None:
            checkpoint = checkpoint.replace(tzinfo=timezone.utc)
        window_start = checkpoint.astimezone(timezone.utc) - OVERLAP
    else:
        window_start = window_end - timedelta(days=initial_lookback_days)
    if window_end <= window_start:
        raise NvdSyncError("NVD sync window is empty; wait before running again.")
    if window_end - window_start > timedelta(days=MAX_WINDOW_DAYS):
        window_start = window_end - timedelta(days=MAX_WINDOW_DAYS)

    source = _get_nvd_source(session)
    start_index = 0
    total_results: int | None = None
    pages = received = inserted = duplicates = updated = skipped = 0
    while True:
        page = fetch_page(window_start, window_end, start_index, page_size)
        vulnerabilities = page.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise NvdSyncError("NVD page did not contain a vulnerabilities array.")
        reported_total = page.get("totalResults")
        if not isinstance(reported_total, int) or reported_total < 0:
            raise NvdSyncError("NVD page did not contain a valid totalResults value.")
        if total_results is None:
            total_results = reported_total
        elif reported_total != total_results:
            raise NvdSyncError(
                "NVD totalResults changed during pagination; checkpoint not advanced."
            )
        if len(vulnerabilities) > page_size:
            raise NvdSyncError(
                "NVD returned more records than the requested page size."
            )

        payloads, page_skipped = _page_payloads(vulnerabilities, source.id)
        page_inserted, page_duplicates, page_updated = ingest_intelligence_batch(
            session, source, payloads
        )
        session.commit()
        received += len(vulnerabilities)
        inserted += page_inserted
        duplicates += page_duplicates
        updated += page_updated
        skipped += page_skipped
        pages += 1
        start_index += len(vulnerabilities)
        if start_index >= total_results or not vulnerabilities:
            break
        sleep(page_delay_seconds)

    collected_at = datetime.now(timezone.utc)
    if state is None:
        state = CollectorState(source_key="nvd")
        session.add(state)
    state.last_successful_sync_at = window_end
    state.updated_at = collected_at
    source.last_collected_at = collected_at
    session.add_all([state, source])
    session.commit()
    return NvdSyncResult(
        source_id=source.id,
        window_start=window_start,
        window_end=window_end,
        pages_fetched=pages,
        records_received=received,
        records_inserted=inserted,
        records_duplicated=duplicates,
        records_updated=updated,
        records_skipped=skipped,
        collected_at=collected_at,
        next_sync_from=window_end,
        source_url=NVD_API_URL,
    )
