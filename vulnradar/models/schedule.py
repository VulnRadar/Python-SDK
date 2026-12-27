from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .fields import integer, required, strings, text, timestamp


@dataclass
class Schedule:
    """A scan that runs by itself."""

    id: int
    url: str
    active: bool
    """False while it is paused."""
    frequency: str
    hour_utc: int | None
    day_of_week: int | None
    """For a weekly schedule. 0 is Sunday."""
    day_of_month: int | None
    """For a monthly schedule."""
    is_public: bool
    mode: str
    """``quick`` scans the start page, ``deep`` crawls the site."""
    scanners: list[str] | None
    """The scanners it runs. None means all the default ones."""
    port_scan: bool
    capture_screenshot: bool
    keep_latest_only: bool
    """Whether each run that works deletes the site's older scheduled results."""
    ai_review: bool | None
    """Whether AI checks each run's findings. None from servers before 4.2.2."""
    owned: bool
    """False for one that a teammate shares with you."""
    last_run_at: datetime | None
    next_run_at: datetime | None
    """From server 4.2.6 on, minutes away if a passing problem stopped the last run."""
    last_outcome: str | None
    """``scanned`` when the last run worked, otherwise why it did not."""
    last_outcome_reason: str | None
    """Why it did not run, or what a run that worked had to leave out."""
    created_at: datetime | None
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Schedule:
        scanners = data["scanners"]
        ai_review = data.get("aiReview")
        return cls(
            id=required(data, "id", int),
            url=required(data, "url", str),
            active=required(data, "active", bool),
            frequency=required(data, "frequency", str),
            hour_utc=integer(data.get("preferredHourUtc")),
            day_of_week=integer(data.get("preferredDayOfWeek")),
            day_of_month=integer(data.get("preferredDayOfMonth")),
            is_public=required(data, "isPublic", bool),
            mode=required(data, "mode", str),
            scanners=None if scanners is None else strings(required(data, "scanners", list)),
            port_scan=required(data, "portScan", bool),
            capture_screenshot=required(data, "captureScreenshot", bool),
            keep_latest_only=required(data, "keepLatestOnly", bool),
            ai_review=ai_review if isinstance(ai_review, bool) else None,
            owned=required(data, "owned", bool),
            last_run_at=timestamp(data.get("lastRunAt")),
            next_run_at=timestamp(data.get("nextRunAt")),
            last_outcome=text(data.get("lastOutcome")),
            last_outcome_reason=text(data.get("lastOutcomeReason")),
            created_at=timestamp(data.get("createdAt")),
            raw=data,
        )
