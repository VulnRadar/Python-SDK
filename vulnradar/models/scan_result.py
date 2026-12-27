from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Self

from .fields import integer, mapping, required_list, tags, text, timestamp
from .findings import Finding
from .summary import Summary


@dataclass
class ScanResult:
    """A finished scan.

    Check ``incomplete`` before treating a scan without findings as clean: it
    lists what was not checked. Everything the server sent, such as
    ``siteGrade`` or ``dnsRecords``, is in ``raw``.
    """

    id: str | None
    """The scan's id, for history.get(). None for a scan that was not saved."""
    url: str
    findings: list[Finding]
    summary: Summary
    scanned_at: datetime | None
    duration_ms: int | None
    response_headers: dict[str, str]
    notes: str | None
    incomplete: list[str]
    tags: list[str]
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        return cls(**cls._fields(data))

    @classmethod
    def _fields(cls, data: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": text(data.get("id")),
            "url": text(data.get("url")) or "",
            "findings": [Finding.from_dict(item) for item in required_list(data, "findings")],
            "summary": Summary.of_finished_scan(data["summary"]),
            "scanned_at": timestamp(data.get("scannedAt")),
            "duration_ms": integer(data.get("duration")),
            "response_headers": mapping(data.get("responseHeaders")),
            "notes": text(data.get("notes")),
            "incomplete": _incomplete(data),
            "tags": tags(data.get("tags")),
            "raw": data,
        }


def _incomplete(data: dict[str, Any]) -> list[str]:
    # Anything here means part of the scan is missing, whatever shape it takes.
    value = data.get("incomplete")
    items = value if isinstance(value, list) else [value]
    areas = [str(item) for item in items] if value else []
    # Checks that failed to run leave part of the scan unchecked, listed or not.
    if (integer(data.get("checksErrored")) or 0) > 0 and "page-checks" not in areas:
        areas.append("page-checks")
    # A login that failed or dropped out means signed-in pages were not all checked.
    session = mapping(data.get("authReport")).get("status")
    if session in ("lost", "failed") and "authenticated-session" not in areas:
        areas.append("authenticated-session")
    # Asked for and not run. The server says so only here, not in its own list.
    if data.get("portScanSkipped") is True and "port-scan" not in areas:
        areas.append("port-scan")
    # One page of a crawl: DNS, TLS and other host checks are only on the crawl itself.
    if data.get("crawlPage"):
        areas.append("host-checks")
    return areas
