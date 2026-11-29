from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .fields import integer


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
            total=_count(data, "total"),
            critical=_count(data, "critical"),
            high=_count(data, "high"),
            medium=_count(data, "medium"),
            low=_count(data, "low"),
            info=_count(data, "info"),
        )


def _count(data: dict[str, Any], name: str) -> int:
    if name not in data:
        return 0
    value = integer(data[name])
    if value is None:  # reading it as zero could hide findings
        raise TypeError(name)
    return value
