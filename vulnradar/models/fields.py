"""Reading single fields of a reply. A value of the wrong type counts as missing."""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any, TypeVar

from ..enums import Severity

T = TypeVar("T")


def text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def integer(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(value)
    if isinstance(value, str) and value.isdecimal() and len(value) <= 18:
        return int(value)
    return None


def strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def objects(value: object) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def counts(value: object) -> dict[str, int]:
    """Names with a whole number each; anything else is left out."""
    pairs = ((name, integer(number)) for name, number in mapping(value).items())
    return {name: number for name, number in pairs if number is not None}


def severity(value: object) -> Severity:
    # An unfamiliar value must not be filed under a harmless level.
    try:
        return Severity(str(value).strip().lower())
    except ValueError:
        return Severity.UNKNOWN


def tags(value: object) -> list[str]:
    """Tag names, whether sent as text or as objects with a ``tag``."""
    if not isinstance(value, list):
        return []
    names = (item.get("tag") if isinstance(item, dict) else item for item in value)
    return [name for name in names if isinstance(name, str)]


def required(data: dict[str, Any], key: str, kind: type[T]) -> T:
    """A field the model cannot do without, of exactly this type."""
    value = data[key]
    if type(value) is not kind:
        raise TypeError(key)
    return value


def required_list(data: dict[str, Any], key: str) -> list[Any]:
    """A list the model cannot do without, so that its absence never reads as empty."""
    value = data[key]
    if not isinstance(value, list):
        raise TypeError(key)
    return value
