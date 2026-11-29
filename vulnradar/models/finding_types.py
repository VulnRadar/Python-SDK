from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..enums import Severity
from .fields import integer, mapping, required_list, severity, text


@dataclass(frozen=True)
class FindingType:
    """One check in the catalogue.

    ``type`` says how the check works and is shared by many checks; ``id``
    identifies this one.
    """

    id: str
    type: str
    title: str
    category: str
    severity: Severity
    description: str
    raw: dict[str, Any] = field(repr=False, compare=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FindingType:
        return cls(
            id=text(data.get("id")) or "",
            type=text(data.get("type")) or "",
            title=text(data.get("title")) or "",
            category=text(data.get("category")) or "",
            severity=severity(data.get("severity")),
            description=text(data.get("description")) or "",
            raw=data,
        )


@dataclass
class FindingTypesResult:
    """The full catalog of supported finding types."""

    count: int
    categories: dict[str, int]
    """Checks per category."""
    types: list[FindingType]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FindingTypesResult:
        types = [FindingType.from_dict(item) for item in required_list(data, "data")]
        count = integer(data.get("count"))
        return cls(
            count=len(types) if count is None else count,
            categories=mapping(data.get("categories")),
            types=types,
        )
