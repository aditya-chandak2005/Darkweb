"""Conservative collector for CERT-In's publicly listed advisories.

The official site exposes an HTML advisory index; this adapter deliberately
collects only public index metadata and links. It does not crawl restricted
content or infer severity/attribution.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.models import Source
from backend.app.models.enums import SourceType
from backend.app.schemas.cert_in import CertInCollectionResult
from backend.app.schemas.ingestion import IngestionRequest
from backend.app.services.ingestion import ingest_intelligence_batch

CERT_IN_HOST = "www.cert-in.org.in"
CERT_IN_INDEX_URL = (
    "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST02&year={year}"
)
CERT_IN_SOURCE_IDENTIFIER = (
    "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST02"
)
ADVISORY_PATTERN = re.compile(r"CIAD-[0-9]{4}-[0-9]{4}")
MAX_PAGE_BYTES = 5 * 1024 * 1024


class CertInFeedError(Exception):
    """Raised when the official CERT-In index cannot be safely consumed."""


class _AdvisoryLinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            attrs_dict = dict(attrs)
            self._href = attrs_dict.get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append((self._href, " ".join(" ".join(self._text).split())))
            self._href = None
            self._text = []


def fetch_cert_in_advisory_index(year: int, timeout: float = 20.0) -> str:
    if year < 2004 or year > datetime.now(timezone.utc).year + 1:
        raise CertInFeedError(
            "Requested CERT-In advisory year is outside the supported range."
        )
    url = CERT_IN_INDEX_URL.format(year=year)
    request = Request(
        url,
        headers={
            "Accept": "text/html",
            "User-Agent": "DARKWEB-CTI/1.0 (public advisory index collector)",
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise CertInFeedError(f"CERT-In index returned HTTP {response.status}.")
            raw = response.read(MAX_PAGE_BYTES + 1)
    except HTTPError as exc:
        raise CertInFeedError(f"CERT-In index returned HTTP {exc.code}.") from exc
    except (URLError, TimeoutError) as exc:
        raise CertInFeedError(
            f"Unable to retrieve CERT-In advisory index: {exc}"
        ) from exc
    if len(raw) > MAX_PAGE_BYTES:
        raise CertInFeedError("CERT-In advisory index exceeded the 5 MiB safety limit.")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CertInFeedError("CERT-In advisory index was not valid UTF-8.") from exc


def parse_cert_in_advisories(html: str, year: int) -> list[dict[str, str]]:
    parser = _AdvisoryLinkParser()
    parser.feed(html)
    records: dict[str, dict[str, str]] = {}
    for href, title in parser.links:
        match = ADVISORY_PATTERN.search(href) or ADVISORY_PATTERN.search(title)
        if not match or not title:
            continue
        advisory_id = match.group(0)
        if not advisory_id.startswith(f"CIAD-{year}-"):
            continue
        url = urljoin("https://www.cert-in.org.in/", href)
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.hostname != CERT_IN_HOST:
            continue
        records[advisory_id] = {
            "advisory_id": advisory_id,
            "title": title[:500],
            "url": url,
        }
    return list(records.values())


def collect_cert_in_advisories(
    session: Session, year: int | None = None, html: str | None = None
) -> CertInCollectionResult:
    """Collect public advisory index metadata and ingest it idempotently."""
    year = year or datetime.now(timezone.utc).year
    page_url = CERT_IN_INDEX_URL.format(year=year)
    page = html if html is not None else fetch_cert_in_advisory_index(year)
    records = parse_cert_in_advisories(page, year)
    if not records:
        raise CertInFeedError(
            "No CERT-In advisory entries were found; the page structure may have changed."
        )

    source = session.scalar(
        select(Source).where(Source.source_identifier == CERT_IN_SOURCE_IDENTIFIER)
    )
    if source is None:
        source = Source(
            name="CERT-In Public Security Advisories",
            source_type=SourceType.PUBLIC_FEED,
            description="Public advisory metadata from the official CERT-In website.",
            source_identifier=CERT_IN_SOURCE_IDENTIFIER,
            reliability_score=100,
            is_active=True,
        )
        session.add(source)
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            source = session.scalar(
                select(Source).where(
                    Source.source_identifier == CERT_IN_SOURCE_IDENTIFIER
                )
            )
            if source is None:
                raise
        else:
            session.refresh(source)
    if not source.is_active:
        raise CertInFeedError("The registered CERT-In source is inactive.")

    payloads = [
        IngestionRequest(
            source_id=source.id,
            external_id=item["advisory_id"],
            title=item["title"],
            content=json.dumps(
                {
                    **item,
                    "source_page": page_url,
                    "collection_note": "Public index metadata only; advisory body not downloaded.",
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
            threat_type="CERTIN_ADVISORY",
        )
        for item in records
    ]
    inserted, duplicates, updated = ingest_intelligence_batch(session, source, payloads)
    collected_at = datetime.now(timezone.utc)
    source.last_collected_at = collected_at
    session.add(source)
    session.commit()
    return CertInCollectionResult(
        source_id=source.id,
        year=year,
        records_received=len(records),
        records_inserted=inserted,
        records_duplicated=duplicates,
        records_updated=updated,
        records_skipped=0,
        collected_at=collected_at,
        source_url=page_url,
    )
