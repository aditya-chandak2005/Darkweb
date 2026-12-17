"""Authorized collector for CISA's public Known Exploited Vulnerabilities feed."""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.models import Source
from backend.app.models.enums import SourceType
from backend.app.schemas.collectors import CisaKevCollectionResult
from backend.app.schemas.ingestion import IngestionRequest
from backend.app.services.ingestion import ingest_intelligence_batch

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
CISA_SOURCE_IDENTIFIER = CISA_KEV_URL
CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")
MAX_FEED_BYTES = 10 * 1024 * 1024


class CisaKevFeedError(Exception):
    """Raised when the public CISA catalog cannot be safely consumed."""


def fetch_cisa_kev_catalog(timeout: float = 20.0) -> dict:
    """Fetch the official JSON catalog with a bounded response size and timeout."""
    request = Request(
        CISA_KEV_URL,
        headers={
            "Accept": "application/json",
            "User-Agent": "DARKWEB-CTI/1.0 (authorized public-feed collector)",
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise CisaKevFeedError(f"CISA feed returned HTTP {response.status}.")
            raw = response.read(MAX_FEED_BYTES + 1)
    except (HTTPError, URLError, TimeoutError) as exc:
        raise CisaKevFeedError(f"Unable to retrieve CISA KEV feed: {exc}") from exc

    if len(raw) > MAX_FEED_BYTES:
        raise CisaKevFeedError("CISA feed exceeded the 10 MiB safety limit.")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CisaKevFeedError("CISA feed did not contain valid UTF-8 JSON.") from exc
    if not isinstance(payload, dict):
        raise CisaKevFeedError("CISA feed root must be a JSON object.")
    return payload


def _validate_catalog(catalog: dict) -> tuple[str, datetime, list[dict]]:
    version = catalog.get("catalogVersion")
    released = catalog.get("dateReleased")
    records = catalog.get("vulnerabilities")
    count = catalog.get("count")

    if not isinstance(version, str) or not version.strip():
        raise CisaKevFeedError("CISA catalogVersion is missing or invalid.")
    if not isinstance(released, str) or not isinstance(records, list):
        raise CisaKevFeedError(
            "CISA catalog release timestamp or vulnerabilities list is invalid."
        )
    try:
        released_at = datetime.fromisoformat(released.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CisaKevFeedError(
            "CISA dateReleased is not a valid ISO timestamp."
        ) from exc
    if released_at.tzinfo is None:
        raise CisaKevFeedError("CISA dateReleased must include a timezone.")
    if not isinstance(count, int) or count != len(records):
        raise CisaKevFeedError(
            "CISA catalog count does not match its vulnerabilities array."
        )
    return version, released_at.astimezone(timezone.utc), records


def _record_to_payload(record: dict) -> IngestionRequest | None:
    """Map one schema-valid KEV entry to the existing evidence-ingestion contract."""
    if not isinstance(record, dict):
        return None
    cve_id = record.get("cveID")
    required = (
        "vendorProject",
        "product",
        "vulnerabilityName",
        "dateAdded",
        "shortDescription",
        "requiredAction",
        "dueDate",
    )
    if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
        return None
    if any(
        not isinstance(record.get(field), str) or not record[field].strip()
        for field in required
    ):
        return None
    try:
        date.fromisoformat(record["dateAdded"])
        date.fromisoformat(record["dueDate"])
    except ValueError:
        return None

    evidence = json.dumps(record, ensure_ascii=False, sort_keys=True)
    title = f"{cve_id}: {record['vulnerabilityName']}"
    return IngestionRequest(
        source_id=1,  # Replaced with the registered source ID by the collector.
        external_id=cve_id,
        title=title[:500],
        content=evidence,
        threat_type="VULNERABILITY_KEV",
    )


def collect_cisa_kev(
    session: Session, catalog: dict | None = None
) -> CisaKevCollectionResult:
    """Validate and ingest the latest CISA KEV catalog idempotently."""
    catalog = catalog if catalog is not None else fetch_cisa_kev_catalog()
    version, released_at, records = _validate_catalog(catalog)

    source = session.scalar(
        select(Source).where(Source.source_identifier == CISA_SOURCE_IDENTIFIER)
    )
    if source is None:
        source = Source(
            name="CISA Known Exploited Vulnerabilities",
            source_type=SourceType.PUBLIC_FEED,
            description="Official CISA catalog of vulnerabilities known to be exploited in the wild.",
            source_identifier=CISA_SOURCE_IDENTIFIER,
            reliability_score=100,
            is_active=True,
        )
        session.add(source)
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            source = session.scalar(
                select(Source).where(Source.source_identifier == CISA_SOURCE_IDENTIFIER)
            )
            if source is None:
                raise
        else:
            session.refresh(source)

    if not source.is_active:
        raise CisaKevFeedError("The registered CISA KEV source is inactive.")

    payloads: list[IngestionRequest] = []
    skipped = 0
    for record in records:
        payload = _record_to_payload(record)
        if payload is None:
            skipped += 1
            continue
        payloads.append(payload.model_copy(update={"source_id": source.id}))

    inserted, duplicates, updated = ingest_intelligence_batch(session, source, payloads)
    collected_at = datetime.now(timezone.utc)
    source.last_collected_at = collected_at
    session.add(source)
    session.commit()

    return CisaKevCollectionResult(
        source_id=source.id,
        catalog_version=version,
        catalog_released_at=released_at,
        catalog_count=len(records),
        records_received=len(records),
        records_inserted=inserted,
        records_duplicated=duplicates,
        records_updated=updated,
        records_skipped=skipped,
        collected_at=collected_at,
        source_url=CISA_KEV_URL,
    )
