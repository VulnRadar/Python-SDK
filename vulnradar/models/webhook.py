from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..enums import Severity
from .fields import integer, required, required_list, severity, strings, text, timestamp


@dataclass
class Webhook:
    """An address that is told about finished scans."""

    id: int
    name: str
    type: str
    """``discord``, ``slack``, ``teams`` or ``generic``."""
    url_host: str | None
    """The host it sends to. The server never repeats the whole address."""
    active: bool
    """False while it is paused."""
    events: list[str]
    """What it is told about: ``scan.completed``, ``scan.regressed`` or both."""
    min_severity: Severity | None
    """Only scans with a finding this severe or worse are sent. None means every scan."""
    owned: bool
    """False for one that a teammate shares with you."""
    consecutive_failures: int | None
    last_failure_at: datetime | None
    paused_by_system: bool
    """True if the server paused it because its deliveries kept failing."""
    created_at: datetime | None
    secret: str | None = field(repr=False)
    """What signs its deliveries, for verify_webhook(). Only create() gives it."""
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Webhook:
        lowest = data["minSeverity"]
        return cls(
            id=required(data, "id", int),
            name=required(data, "name", str),
            type=required(data, "type", str),
            url_host=text(data.get("urlHost")),
            active=required(data, "active", bool),
            events=strings(required_list(data, "events")),
            min_severity=None if lowest is None else severity(lowest),
            owned=required(data, "owned", bool),
            consecutive_failures=integer(data.get("consecutiveFailures")),
            last_failure_at=timestamp(data.get("lastFailureAt")),
            paused_by_system=required(data, "pausedBySystem", bool),
            created_at=timestamp(data.get("createdAt")),
            secret=text(data.get("secret")),
            raw=data,
        )


@dataclass
class WebhookDelivery:
    """One attempt to send something to a webhook."""

    id: int
    event: str
    http_status: int | None
    """What the address answered. None means no answer came."""
    attempted_at: datetime | None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WebhookDelivery:
        return cls(
            id=required(data, "id", int),
            event=required(data, "event", str),
            http_status=integer(data["httpStatus"]),
            attempted_at=timestamp(data.get("attemptedAt")),
        )
