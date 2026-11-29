from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Self

from .fields import integer, mapping, required_list, text, timestamp
from .findings import Finding
from .summary import Summary


@dataclass
class ScanResult:
    """A finished scan.

    Check ``incomplete`` before treating a scan without findings as clean: it
    lists what was not checked. Everything the server sent, such as
    ``siteGrade`` or ``dnsRecords``, is in ``raw``.
    """

    url: str
    findings: list[Finding]
    summary: Summary
    scanned_at: datetime | None
    duration_ms: int | None
    scan_history_id: int | None
    public_id: str | None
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
            "url": text(data.get("url")) or "",
            "findings": [Finding.from_dict(item) for item in required_list(data, "findings")],
            "summary": Summary.of_finished_scan(data["summary"]),
            "scanned_at": timestamp(data.get("scannedAt")),
            "duration_ms": integer(data.get("duration")),
            # A history entry calls the same number "id".
            "scan_history_id": integer(data.get("scanHistoryId", data.get("id"))),
            "public_id": text(data.get("scanPublicId")) or text(data.get("publicId")),
            "response_headers": mapping(data.get("responseHeaders")),
            "notes": text(data.get("notes")),
            "incomplete": _incomplete(data),
            "tags": _tags(data.get("tags")),
            "raw": data,
        }


def _incomplete(data: dict[str, Any]) -> list[str]:
    # Anything here means part of the scan is missing, whatever shape it takes.
    value = data.get("incomplete")
    items = value if isinstance(value, list) else [value]
    areas = [str(item) for item in items] if value else []
    # Servers before 4.0 count the checks that failed to run without listing them here.
    if (integer(data.get("checksErrored")) or 0) > 0 and "page-checks" not in areas:
        areas.append("page-checks")
    return areas


def _tags(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    names = (item.get("tag") if isinstance(item, dict) else item for item in value)
    return [name for name in names if isinstance(name, str)]
