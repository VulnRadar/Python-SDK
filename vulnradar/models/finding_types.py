from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..enums import Severity


@dataclass
class FindingType:
    """A classification type for security findings."""

    id: str
    type: str
    title: str
    category: str
    severity: Severity

    @staticmethod
    def _parse_severity(value: str | None) -> Severity:
        raw = (value or "info").strip().lower()
        try:
            return Severity(raw)
        except ValueError:
            return Severity.INFO

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FindingType:
        return cls(
            id=data.get("id", ""),
            type=data.get("type", ""),
            title=data.get("title", ""),
            category=data.get("category", ""),
            severity=cls._parse_severity(data.get("severity")),
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, FindingType):
            return NotImplemented
        return self.id == other.id or self.type == other.type or self.title == other.title


@dataclass
class FindingTypesResult:
    """The full catalog of supported finding types."""

    version: str
    count: int
    types: list[FindingType] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FindingTypesResult:
        raw_types = data.get("types")
        if not isinstance(raw_types, list):
            raw_types = data.get("data", [])
        types = [FindingType.from_dict(t) for t in raw_types]
        return cls(
            version=data.get("version", ""),
            count=data.get("count", len(types)),
            types=types,
        )
