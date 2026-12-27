from __future__ import annotations

import builtins
from collections.abc import Sequence
from typing import Any, Literal, TypedDict, Unpack, get_args

from ..http import HTTPClient
from ..models.fields import required_list
from ..models.schedule import Schedule
from ..replies import read_reply, require
from ..utils.scan_id import number_segment
from ..utils.url_validation import with_scheme
from .scan_service import check_scanners

_Frequency = Literal["hourly", "6hourly", "daily", "weekly", "monthly"]


class ScheduleOptions(TypedDict, total=False):
    """Optional settings of a schedule. An update leaves alone what is left out."""

    frequency: _Frequency
    """Weekly if left out. The plan limits how often a schedule may run."""
    hour_utc: int
    """0 to 23. The current hour if left out. It runs within that hour, not at its start."""
    day_of_week: int
    """For a weekly schedule, 0 to 6. 0 is Sunday."""
    day_of_month: int
    """For a monthly schedule, 1 to 28."""
    public: bool
    """Private if left out. A badge shows only public results."""
    mode: Literal["quick", "deep"]
    """``quick``, the default, scans the start page. ``deep`` crawls the site."""
    scanners: Sequence[str] | None
    """Scanner names to run; see Scanner. None means all the default ones."""
    port_scan: bool
    """Needs a verified domain, whose web server also proves itself: see
    ``Domain.record_value``. Without that proof the run leaves the port scan out. From
    server 4.2 on, ``port-scan`` is then in the result's ``incomplete``."""
    capture_screenshot: bool
    keep_latest_only: bool
    """After each run that works, delete the site's older scheduled results. Scans you started and
    scans with a share link stay. The key also needs the ``scan:delete`` permission."""
    ai_review: bool
    """After each run that works, check the findings with AI and write a summary. It uses
    your AI allowance and then your credits, or your own AI key. The key also needs the
    ``scan:write`` permission. Servers before 4.2.2 ignore it, and ``Schedule.ai_review``
    is then None. They refuse an update that changes nothing else."""


_FIELD_NAMES = {
    "frequency": "frequency",
    "hour_utc": "preferredHourUtc",
    "day_of_week": "preferredDayOfWeek",
    "day_of_month": "preferredDayOfMonth",
    "public": "isPublic",
    "mode": "mode",
    "scanners": "scanners",
    "port_scan": "portScan",
    "capture_screenshot": "captureScreenshot",
    "keep_latest_only": "keepLatestOnly",
    "ai_review": "aiReview",
}
_RANGES = {"hour_utc": (0, 23), "day_of_week": (0, 6), "day_of_month": (1, 28)}


class ScheduleService:
    """Scans that run by themselves. Needs a server on 4.1 or newer."""

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def list(self) -> builtins.list[Schedule]:
        """Your schedules and those your teams share with you, newest first.

        The key needs the ``schedule:read`` permission.
        """
        return read_reply(
            lambda data: [Schedule.from_dict(item) for item in required_list(data, "schedules")],
            self._http.get("/schedules"),
        )

    def create(self, url: str, **options: Unpack[ScheduleOptions]) -> Schedule:
        """Scan a site regularly.

        A quick run counts as one of your daily scans, a deep one as one per page.

        A site has one running schedule. If there is one, it is returned unchanged,
        whatever the options say: use update() to change it. This and the calls below
        need the ``schedule:write`` permission.

        Args:
            url: The site, with or without a scheme.
            **options: See ScheduleOptions.
        """
        payload = {"url": with_scheme(url), **_payload(options)}
        return read_reply(Schedule.from_dict, self._http.post("/schedules", payload))

    def update(
        self,
        schedule_id: int,
        *,
        active: bool | None = None,
        url: str | None = None,
        **options: Unpack[ScheduleOptions],
    ) -> Schedule:
        """Change a schedule. Anything left out stays as it is.

        ``scanners=None`` is a change: it goes back to all the default ones.

        Args:
            schedule_id: The id of the schedule.
            active: False pauses it and True resumes it.
            url: Another site to scan.
            **options: See ScheduleOptions.
        """
        changes = _payload(options)
        if active is not None:
            changes["active"] = active
        if url is not None:
            changes["url"] = with_scheme(url)
        if not changes:
            raise ValueError("Nothing to change: give active, url or an option.")
        reply = self._http.patch(_schedule_path(schedule_id), changes)
        return read_reply(Schedule.from_dict, reply)

    def delete(self, schedule_id: int) -> None:
        """Delete a schedule. The scans it made stay."""
        read_reply(require("message", str), self._http.delete(_schedule_path(schedule_id)))


def _schedule_path(schedule_id: int) -> str:
    return f"/schedules/{number_segment(schedule_id)}"


def _payload(options: ScheduleOptions) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for name, value in options.items():
        if name not in _FIELD_NAMES:
            raise TypeError(f"Unknown schedule option: {name}")
        if name == "scanners":
            value = None if value is None else check_scanners(value)  # type: ignore[arg-type]
        elif value is None:
            raise ValueError(f"{name} cannot be None. Leave it out instead.")
        # The server replaces a wrong time or frequency with its own choice.
        elif name == "frequency" and value not in get_args(_Frequency):
            raise ValueError(f"frequency must be one of {', '.join(get_args(_Frequency))}.")
        elif name in _RANGES:
            low, high = _RANGES[name]
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"{name} must be a whole number from {low} to {high}.")
        payload[_FIELD_NAMES[name]] = value
    return payload
