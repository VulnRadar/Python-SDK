from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .fields import text


@dataclass
class VersionInfo:
    """The server's version."""

    current: str
    latest: str | None
    """None when the server could not find out."""
    engine: str | None
    status: str
    """``up-to-date``, ``behind``, ``ahead`` or ``unknown``."""
    message: str | None
    release_url: str | None
    api: dict[str, Any] | None
    """The API versions the server offers. None from servers before 4.0."""
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VersionInfo:
        current = data["current"]
        if not isinstance(current, str):
            raise TypeError("current")
        api = data.get("api")
        return cls(
            current=current,
            latest=text(data.get("latest")),
            engine=text(data.get("engine")),
            status=text(data.get("status")) or "unknown",
            message=text(data.get("message")),
            release_url=text(data.get("release_url")),
            api=api if isinstance(api, dict) else None,
            raw=data,
        )
