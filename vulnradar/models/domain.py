from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .fields import required, text, timestamp


@dataclass
class Domain:
    """A domain you have added, verified or not."""

    id: int
    domain: str
    status: str
    """``pending``, ``verified``, or ``reverify_failed`` if the last check failed."""
    owned: bool
    """False for one that a teammate shares with you."""
    usable_for_scanning: bool
    """Whether you may ask for active probes and port scans on it. The server scanned must
    also prove itself, see ``record_value``."""
    record_name: str
    """The name of the TXT record to publish."""
    record_value: str | None
    """The value of that record. None for a teammate's domain, and on servers before 4.2.6
    also once verified.

    Keep it: for active probes and port scans the web server must answer it too, at
    ``/.well-known/vulnradar-verify/`` and the part after ``=``.
    """
    verified_at: datetime | None
    last_checked_at: datetime | None
    last_check_error: str | None
    created_at: datetime | None
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Domain:
        return cls(
            id=required(data, "id", int),
            domain=required(data, "domain", str),
            status=required(data, "status", str),
            owned=required(data, "owned", bool),
            usable_for_scanning=required(data, "usableForScanning", bool),
            record_name=required(data, "verificationRecordName", str),
            record_value=text(data.get("verificationRecordValue")),
            verified_at=timestamp(data.get("verifiedAt")),
            last_checked_at=timestamp(data.get("lastCheckedAt")),
            last_check_error=text(data.get("lastCheckError")),
            created_at=timestamp(data.get("createdAt")),
            raw=data,
        )


@dataclass
class DomainCheck:
    """What a check of a domain's TXT record found."""

    verified: bool
    status: str
    error: str | None
    """Why it is not verified."""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DomainCheck:
        return cls(
            verified=required(data, "verified", bool),
            status=required(data, "status", str),
            error=text(data.get("error")),
        )
