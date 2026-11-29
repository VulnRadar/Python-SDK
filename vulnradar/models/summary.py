from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class Summary:
    """Aggregated vulnerability counts from a scan."""

    total: int
    critical: int
    high: int
    medium: int
    low: int
    info: int

    @classmethod
    def of_finished_scan(cls, data: dict[str, Any]) -> Summary:
        """Like from_dict, but refuse the empty summary of an unfinished scan."""
        if "total" not in data:
            raise KeyError("summary.total")
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Summary:
        return cls(
            total=data.get("total", 0),
            critical=data.get("critical", 0),
            high=data.get("high", 0),
            medium=data.get("medium", 0),
            low=data.get("low", 0),
            info=data.get("info", 0),
        )
