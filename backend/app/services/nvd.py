"""NVD CVE API 2.0 adapter for authorized vulnerability enrichment."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.models import Source
from backend.app.models.enums import Severity, SourceType
from backend.app.schemas.ingestion import IngestionRequest
from backend.app.schemas.nvd import NvdCollectionResult
from backend.app.services.ingestion import ingest_intelligence_batch

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_SOURCE_IDENTIFIER = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")


class NvdApiError(Exception):
    """Raised for invalid or unavailable NVD API responses."""


def fetch_nvd_cve(cve_id: str, timeout: float = 20.0) -> dict:
    if not CVE_PATTERN.fullmatch(cve_id):
        raise NvdApiError("A valid CVE identifier is required.")
    url = f"{NVD_API_URL}?{urlencode({'cveId': cve_id})}"
    headers = {"Accept": "application/json", "User-Agent": "DARKWEB-CTI/1.0"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    request = Request(url, headers=headers)
    try:
        with urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise NvdApiError(f"NVD API returned HTTP {response.status}.")
            raw = response.read(5 * 1024 * 1024 + 1)
    except HTTPError as exc:
        if exc.code == 403 or exc.code == 429:
            raise NvdApiError(
                f"NVD rate limit or access restriction (HTTP {exc.code}); wait before retrying."
            ) from exc
        raise NvdApiError(f"NVD API returned HTTP {exc.code}.") from exc
    except (URLError, TimeoutError) as exc:
        raise NvdApiError(f"Unable to retrieve NVD CVE: {exc}") from exc
    if len(raw) > 5 * 1024 * 1024:
        raise NvdApiError("NVD response exceeded the 5 MiB safety limit.")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NvdApiError("NVD returned invalid JSON.") from exc
    if not isinstance(payload, dict) or not isinstance(
        payload.get("vulnerabilities"), list
    ):
        raise NvdApiError("NVD response has an unexpected structure.")
    return payload


def _extract_cvss(cve: dict) -> tuple[str | None, float | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData") or {}
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity")
            return version, score if isinstance(score, (int, float)) else None, severity
    return None, None, None


def _severity(value: str | None) -> Severity:
    return {
        "LOW": Severity.LOW,
        "MEDIUM": Severity.MEDIUM,
        "HIGH": Severity.HIGH,
        "CRITICAL": Severity.CRITICAL,
    }.get((value or "").upper(), Severity.LOW)


def collect_nvd_cve(
    session: Session, cve_id: str, record: dict | None = None
) -> NvdCollectionResult:
    """Fetch one CVE from NVD and store its original JSON as source evidence."""
    if not CVE_PATTERN.fullmatch(cve_id):
        raise NvdApiError("A valid CVE identifier is required.")
    payload = record if record is not None else fetch_nvd_cve(cve_id)
    entries = payload.get("vulnerabilities")
    if not isinstance(entries, list):
        raise NvdApiError("NVD response has no vulnerabilities list.")
    matching = next(
        (
            item.get("cve")
            for item in entries
            if isinstance(item, dict)
            and isinstance(item.get("cve"), dict)
            and item["cve"].get("id") == cve_id
        ),
        None,
    )
    if matching is None:
        raise NvdApiError(f"NVD has no record for {cve_id}.")
    descriptions = matching.get("descriptions") or []
    description = next(
        (item.get("value", "") for item in descriptions if item.get("lang") == "en"),
        "No English description provided.",
    )
    version, score, cvss_severity = _extract_cvss(matching)
    evidence = json.dumps(matching, ensure_ascii=False, sort_keys=True)

    source = session.scalar(
        select(Source).where(Source.source_identifier == NVD_SOURCE_IDENTIFIER)
    )
    if source is None:
        source = Source(
            name="NIST National Vulnerability Database",
            source_type=SourceType.API,
            description="NIST NVD CVE API 2.0 vulnerability enrichment.",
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
        raise NvdApiError("The registered NVD source is inactive.")

    request = IngestionRequest(
        source_id=source.id,
        external_id=cve_id,
        title=f"{cve_id}: NVD vulnerability record",
        content=evidence,
        threat_type="VULNERABILITY_NVD",
        severity=_severity(cvss_severity),
    )
    inserted, duplicates, updated = ingest_intelligence_batch(
        session, source, [request]
    )
    collected_at = datetime.now(timezone.utc)
    source.last_collected_at = collected_at
    session.add(source)
    session.commit()
    return NvdCollectionResult(
        source_id=source.id,
        cve_id=cve_id,
        description=description,
        cvss_version=version,
        cvss_score=score,
        cvss_severity=cvss_severity,
        records_inserted=inserted,
        records_duplicated=duplicates,
        records_updated=updated,
        collected_at=collected_at,
        source_url=f"{NVD_API_URL}?cveId={cve_id}",
    )
