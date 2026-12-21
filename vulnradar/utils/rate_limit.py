"""Reading what a server says about its limits. Nothing here raises."""

from __future__ import annotations

import math
from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from ..enums import RateLimitKind
from ..exceptions import RateLimitInfo

__all__ = ["RateLimitInfo", "parse_rate_limit", "parse_retry_after", "rate_limit_kind"]

_KIND_BY_CODE = {
    "API_QUOTA_EXCEEDED": RateLimitKind.API_QUOTA,
    "DAILY_LIMIT": RateLimitKind.DAILY_SCANS,
    "CONCURRENT_SCAN_LIMIT": RateLimitKind.CONCURRENT_SCANS,
    "TARGET_RATE_LIMIT": RateLimitKind.TARGET,
    "BULK_RATE_LIMIT": RateLimitKind.BULK,
    "RATE_LIMITED": RateLimitKind.OTHER,
}


def parse_rate_limit(
    headers: Mapping[str, str], details: Mapping[str, Any]
) -> RateLimitInfo | None:
    """Collect the limit figures from the headers, falling back to the error's details.

    Returns:
        A RateLimitInfo, or None if the reply carried no usable figure.
    """
    limit = _count(headers.get("X-RateLimit-Limit"), details.get("limit"))
    remaining = _count(headers.get("X-RateLimit-Remaining"), details.get("remaining"))
    used = _count(headers.get("X-RateLimit-Used"), details.get("used"))
    if used is None and limit is not None and remaining is not None:
        used = limit - remaining
    resets_at = _time(headers.get("X-RateLimit-Reset")) or _time(details.get("resetsAt"))

    if limit is None and used is None and remaining is None and resets_at is None:
        return None
    return RateLimitInfo(limit=limit, used=used, remaining=remaining, resets_at=resets_at)


def rate_limit_kind(
    code: str | None, rate_limit: RateLimitInfo | None, retry_after: float | None
) -> RateLimitKind:
    """Name the limit behind a 429 reply."""
    if code in _KIND_BY_CODE:
        return _KIND_BY_CODE[code]
    # A reply whose body was dropped has no code. Of the limits that come with figures,
    # only the key's request budget also says how long to wait.
    if rate_limit is not None:
        return RateLimitKind.API_QUOTA if retry_after is not None else RateLimitKind.DAILY_SCANS
    return RateLimitKind.OTHER


def parse_retry_after(value: str | None) -> float | None:
    """Read a Retry-After header, given in seconds or as a date."""
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return max(0.0, (when - datetime.now(UTC)).total_seconds())
    return seconds if math.isfinite(seconds) and seconds >= 0 else None


def _count(*values: object) -> int | None:
    for value in values:
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        # No real figure is this long, and int() refuses extremely long text.
        if isinstance(value, str) and value.isdecimal() and len(value) <= 18:
            return int(value)
    return None


def _time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        if value.isdecimal():
            return datetime.fromtimestamp(int(value), tz=UTC)
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError, OSError):
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)
