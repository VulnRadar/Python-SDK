from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from email.message import Message
from typing import Any

from .fields import integer, required, required_list, tags, text, timestamp
from .summary import Summary


@dataclass
class HistoryScan:
    """One scan in the history list.

    ``summary`` and ``findings_count`` are None unless the scan has a result, so
    that a pending or failed scan never reads as one without findings.
    """

    id: str
    """The scan's id, for history.get() and scans.status()."""
    url: str
    status: str
    summary: Summary | None
    findings_count: int | None
    duration_ms: int | None
    scanned_at: datetime | None
    source: str | None
    tags: list[str]
    incomplete: bool | None
    """Whether part of the scan is missing. None if the server does not say.

    True for one page of a crawl, which had no host checks. For a crawl, False does
    not count pages that could not be read, and for any scan it does not count a port
    scan that could not run: history.get() does.
    """
    error: str | None
    """Why the scan failed, from servers that say."""
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HistoryScan:
        scan_id = data["id"]
        if type(scan_id) is not str:
            raise TypeError("id")
        status = text(data.get("status")) or ""
        summary = data.get("summary")
        has_result = (
            status in ("", "completed") and isinstance(summary, dict) and "total" in summary
        )
        # A page of a crawl had only page checks; the crawl has a row of its own.
        incomplete = data.get("crawlPage") is True or data.get("incomplete")
        return cls(
            id=scan_id,
            url=text(data.get("url")) or "",
            status=status,
            summary=Summary.from_dict(data["summary"]) if has_result else None,
            findings_count=integer(data.get("findingsCount")) if has_result else None,
            duration_ms=integer(data.get("duration")),
            scanned_at=timestamp(data.get("scannedAt")),
            source=text(data.get("source")),
            tags=tags(data.get("tags")),
            incomplete=incomplete if isinstance(incomplete, bool) else None,
            error=text(data.get("errorMessage")),
            raw=data,
        )


@dataclass
class HistoryList:
    """One page of scan history, newest first."""

    scans: list[HistoryScan]
    total: int
    """Scans in the account's history."""
    matched: int
    """Scans that match the search."""
    limit: int
    offset: int
    truncated: bool
    """True if there are more matching scans after this page."""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HistoryList:
        scans = [HistoryScan.from_dict(item) for item in required_list(data, "scans")]
        total = integer(data.get("total"))
        matched = integer(data.get("matched"))
        limit = integer(data.get("limit"))
        return cls(
            scans=scans,
            total=len(scans) if total is None else total,
            matched=len(scans) if matched is None else matched,
            limit=len(scans) if limit is None else limit,
            offset=integer(data.get("offset")) or 0,
            truncated=data.get("truncated") is True,
        )


@dataclass
class DeleteScanResult:
    """Result for deleting a scan from history."""

    success: bool
    message: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DeleteScanResult:
        success = data["success"]
        if not isinstance(success, bool):
            raise TypeError("success")
        message = str(data.get("message", "")).strip()
        if success and not message:
            message = "Scan deleted successfully"
        return cls(
            success=success,
            message=message,
        )


@dataclass
class ScanSettings:
    """What can be changed about a stored scan, as it now stands."""

    notes: str | None
    is_public: bool
    team_ids: list[int]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanSettings:
        is_public = data["isPublic"]
        if not isinstance(is_public, bool):
            raise TypeError("isPublic")
        return cls(
            notes=text(data.get("notes")),
            is_public=is_public,
            team_ids=required_list(data, "teamIds"),
        )


@dataclass
class ShareLink:
    """A link that shows one scan to anyone who has it."""

    url: str
    token: str
    expires_at: datetime | None
    """When it stops working. None means never."""
    publicly_listed: bool

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ShareLink:
        expires_at = timestamp(data["expiresAt"])
        if expires_at is None and data["expiresAt"] is not None:
            # Must not read as a link that never expires.
            raise ValueError("expiresAt")
        return cls(
            url=required(data, "url", str),
            token=required(data, "token", str),
            expires_at=expires_at,
            publicly_listed=required(data, "publiclyListed", bool),
        )


@dataclass
class FindingTracking:
    """What you did about one finding, on every scan of the same address."""

    finding_id: str
    status: str
    """``open``, ``in_progress``, ``fixed``, ``accepted_risk`` or ``wont_fix``."""
    note: str | None
    assignee: str | None
    due_at: datetime | None
    updated_at: datetime | None
    """None for a finding that is open."""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FindingTracking:
        return cls(
            finding_id=required(data, "findingId", str),
            status=required(data, "status", str),
            note=text(data.get("note")),
            assignee=text(data.get("assignee")),
            due_at=timestamp(data.get("dueAt")),
            updated_at=timestamp(data.get("updatedAt")),
        )


@dataclass
class Screenshot:
    """The picture taken with a scan."""

    content: bytes = field(repr=False)
    content_type: str
    """Such as ``image/jpeg``."""


@dataclass
class Report:
    """A downloaded report."""

    content: bytes = field(repr=False)
    content_type: str
    filename: str | None
    """The name the server suggests, if it is a plain file name."""
    incomplete: list[str]
    """What the scan did not check. The report itself may not say."""

    @classmethod
    def from_headers(
        cls, content: bytes, headers: Mapping[str, str], incomplete: list[str]
    ) -> Report:
        message = Message()
        message["content-disposition"] = headers.get("Content-Disposition", "")
        name = message.get_filename()
        # Never hand back something that could write outside the chosen folder.
        if name and (name in (".", "..") or not name.isprintable() or set(name) & set("/\\:")):
            name = None
        return cls(content, headers.get("Content-Type", ""), name or None, incomplete)
