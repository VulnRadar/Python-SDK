from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..enums import ScanState
from .crawl import CrawlResult
from .fields import integer, mapping, objects, text
from .scan_result import ScanResult


@dataclass
class ScanJob:
    """A scan the server has started."""

    id: int
    public_id: str | None
    """The text id newer servers also give a scan."""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanJob:
        scan_id = data["scanId"]
        if type(scan_id) is not int:
            raise TypeError("scanId")
        return cls(id=scan_id, public_id=text(data.get("publicId")))


@dataclass
class ScanStatus:
    """Where a scan stands.

    ``state`` is normally one of the ScanState values. ``result`` is set only
    when the scan has completed.
    """

    state: str
    current_category: str | None
    categories_completed: int
    categories_total: int
    """0 while a crawl is still finding its pages."""
    elapsed_ms: int
    partial_findings: list[dict[str, Any]]
    """Severity and title of findings so far. The final list may differ."""
    result: ScanResult | None
    error: str | None
    failure_kind: str | None
    raw: dict[str, Any] = field(repr=False)

    @property
    def finished(self) -> bool:
        return self.state in (ScanState.COMPLETED, ScanState.FAILED)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanStatus:
        state = data["status"]
        if not isinstance(state, str):
            raise TypeError("status")
        completed = state == ScanState.COMPLETED
        return cls(
            state=state,
            current_category=text(data.get("currentCategory")),
            categories_completed=integer(data.get("categoriesCompleted")) or 0,
            categories_total=integer(data.get("categoriesTotal")) or 0,
            elapsed_ms=integer(data.get("elapsedMs")) or 0,
            partial_findings=objects(data.get("partialFindings")),
            result=_result(data["result"]) if completed else None,
            error=text(data.get("errorMessage")) or text(data.get("error")),
            failure_kind=text(data.get("failureKind")),
            raw=data,
        )


def _result(data: dict[str, Any]) -> ScanResult:
    crawled = bool(mapping(data.get("crawl")))
    return CrawlResult.from_dict(data) if crawled else ScanResult.from_dict(data)
