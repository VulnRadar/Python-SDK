from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .fields import required, required_list, text, timestamp


@dataclass
class Badge:
    """A badge that shows the result of a site's newest scan."""

    token: str
    """Names the badge, for the calls that change it."""
    url: str
    """The scanned address it follows."""
    scope: str
    """``user`` follows only your scans, ``global`` anyone's newest public scan."""
    options: dict[str, Any] | None
    """How it looks. None for the original look."""
    preset: str | None
    """The ready-made look that ``options`` match, or ``custom``."""
    image_url: str
    """The image to embed."""
    report_url: str
    """The public report to link it to."""
    created_at: datetime | None
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Badge:
        options = data.get("options")
        return cls(
            token=required(data, "token", str),
            url=required(data, "url", str),
            scope=required(data, "scope", str),
            options=options if isinstance(options, dict) else None,
            preset=text(data.get("preset")),
            image_url=required(data, "imageUrl", str),
            report_url=required(data, "reportUrl", str),
            created_at=timestamp(data.get("createdAt")),
            raw=data,
        )


@dataclass
class BadgeList:
    """Your badges, newest first."""

    badges: list[Badge]
    limit: int
    """The most badges the server lists."""
    truncated: bool
    """True if you have more than that."""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BadgeList:
        return cls(
            badges=[Badge.from_dict(item) for item in required_list(data, "badges")],
            limit=required(data, "limit", int),
            truncated=required(data, "truncated", bool),
        )
