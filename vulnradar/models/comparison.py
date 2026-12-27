from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..enums import Severity
from .fields import integer, required, required_list, severity, text, timestamp


@dataclass
class ComparedScan:
    """One of the two scans of a comparison."""

    id: str
    url: str
    scanned_at: datetime | None
    findings_count: int | None
    incomplete: bool
    """Whether part of the scan is missing. It does not count a port scan that could not
    run, or pages of a crawl that could not be read: history.get() does."""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComparedScan:
        return cls(
            id=required(data, "id", str),
            url=required(data, "url", str),
            scanned_at=timestamp(data.get("scannedAt")),
            findings_count=integer(data.get("findingsCount")),
            incomplete=required(data, "incomplete", bool),
        )


@dataclass
class ComparedFinding:
    """A finding in a comparison. The scan it is from has the details."""

    id: str | None
    """None for scans from before findings had ids."""
    title: str
    severity: Severity
    previous_severity: Severity | None
    """What it was in the older scan, for a finding in ``changed``."""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComparedFinding:
        previous = data.get("previousSeverity")
        return cls(
            id=text(data.get("id")),
            title=required(data, "title", str),
            severity=severity(data["severity"]),
            previous_severity=None if previous is None else severity(previous),
        )


@dataclass
class ScanComparison:
    """What changed between two scans.

    A finding in ``removed`` is not always fixed, and one in ``added`` is not always new:
    one of the scans may have checked less. Look at ``incomplete`` of both, and at which
    scanners each one ran.
    """

    before: ComparedScan
    """The older scan, whichever way round you named them."""
    after: ComparedScan
    added: list[ComparedFinding]
    removed: list[ComparedFinding]
    changed: list[ComparedFinding]
    """In both scans, with another severity."""
    unchanged: list[ComparedFinding]
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanComparison:
        def findings(key: str) -> list[ComparedFinding]:
            return [ComparedFinding.from_dict(item) for item in required_list(data, key)]

        return cls(
            before=ComparedScan.from_dict(data["before"]),
            after=ComparedScan.from_dict(data["after"]),
            added=findings("added"),
            removed=findings("removed"),
            changed=findings("changed"),
            unchanged=findings("unchanged"),
            raw=data,
        )
