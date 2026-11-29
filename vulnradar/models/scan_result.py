from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .findings import Finding
from .summary import Summary


@dataclass
class ScanResult:
    """Full result of a single URL scan."""

    url: str
    scanned_at: datetime
    duration: float
    findings: list[Finding]
    summary: Summary
    response_headers: dict[str, str]
    scan_history_id: int | None
    notes: str | None

    @staticmethod
    def _parse_int(value: Any) -> int | None:
        if value is None or isinstance(value, bool):
            return None
        try:
            return int(value)
        except (OverflowError, TypeError, ValueError):
            return None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanResult:
        raw_ts = data.get("scannedAt", "")
        scanned_at = (
            datetime.fromisoformat(raw_ts.replace("Z", "+00:00")) if raw_ts else datetime.now(UTC)
        )

        return cls(
            url=data.get("url", ""),
            scanned_at=scanned_at,
            duration=float(data.get("duration", 0.0)),
            findings=[Finding.from_dict(f) for f in data["findings"]],
            summary=Summary.of_finished_scan(data["summary"]),
            response_headers=data.get("responseHeaders", {}),
            scan_history_id=cls._parse_int(data.get("scanHistoryId")),
            notes=data.get("notes"),
        )
