from __future__ import annotations

import builtins
from collections.abc import Iterator, Sequence
from datetime import date, datetime
from typing import Any, Literal, TypedDict, Unpack

from ..constants import SLOW_REQUEST_TIMEOUT
from ..enums import ReportFormat
from ..exceptions import NoResultError, UnexpectedResponseError
from ..http import HTTPClient
from ..models.comparison import ScanComparison
from ..models.crawl import parse_result
from ..models.fields import required_list, tags
from ..models.history import (
    DeleteScanResult,
    FindingTracking,
    HistoryList,
    HistoryScan,
    Report,
    ScanSettings,
    Screenshot,
    ShareLink,
)
from ..models.scan_result import ScanResult
from ..replies import read_reply, require
from ..utils.scan_id import finding_id_segment, scan_id_segment, tag_segment

_PAGE_SIZE = 100  # the most the server returns at once
_MAX_NOTES = 2000
_MAX_IDLE_PAGES = 3  # pages in a row with nothing new


class ShareOptions(TypedDict, total=False):
    """Optional settings of a share link. An existing link keeps what is left out."""

    expires_in_days: Literal[7, 30, 90] | None
    """When a link stops working. None, and a new link without this, never expires."""
    publicly_listed: bool
    """List the scan on the Public Scans page. A new link is not listed."""


_SHARE_FIELDS = {"expires_in_days": "expiresInDays", "publicly_listed": "publiclyListed"}


class FindingOptions(TypedDict, total=False):
    """Optional details of what you did about a finding. None clears one, and one that is
    left out stays as it is."""

    note: str | None
    """At most 2000 characters. Private: showing it on shared pages is done on the website."""
    assignee: str | None
    """Whoever takes care of it, at most 120 characters."""
    due_at: date | None
    """A date, or a datetime with a time zone."""


_FINDING_FIELDS = {"note": "note", "assignee": "assignee", "due_at": "dueAt"}


def _scan_path(scan_id: str) -> str:
    return f"/history/{scan_id_segment(scan_id)}"


class HistoryService:
    """Your past scans. GitHub repository scans are not included."""

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def list(
        self,
        *,
        limit: int | None = None,
        offset: int = 0,
        query: str | None = None,
        tag: str | None = None,
    ) -> HistoryList:
        """One page of history, newest first.

        Args:
            limit: Scans per page, 1 to 100. The server's default is 100.
            offset: Scans to skip.
            query: Only scans whose address contains this.
            tag: Only scans with this tag.
        """
        if limit is not None and not 1 <= limit <= _PAGE_SIZE:
            raise ValueError(f"limit must be between 1 and {_PAGE_SIZE}.")
        if offset < 0:
            raise ValueError("offset cannot be negative.")
        wanted = {"limit": limit, "offset": offset or None, "q": query, "tag": tag}
        params = {name: str(value) for name, value in wanted.items() if value is not None}
        return read_reply(HistoryList.from_dict, self._http.get("/history", params=params))

    def iterate(self, *, query: str | None = None, tag: str | None = None) -> Iterator[HistoryScan]:
        """Every matching scan, newest first, fetching pages as they are needed.

        Each page uses one request of the key's quota. The server orders scans by
        when they finished, so a scan can be missed if one finishes or is deleted
        while you iterate.

        Raises:
            UnexpectedResponseError: If the server keeps sending the same page.
        """
        offset = idle = 0
        seen: set[str] = set()
        while True:
            page = self.list(limit=_PAGE_SIZE, offset=offset, query=query, tag=tag)
            if not page.scans:
                return
            # A scan made in the meantime pushes one onto the next page again.
            new = [scan for scan in page.scans if scan.id not in seen]
            idle = 0 if new else idle + 1
            # A server without paging answers with another offset, or never moves on.
            if page.offset != offset or idle >= _MAX_IDLE_PAGES:
                # Carrying on would spend the key's quota on one page for ever.
                raise UnexpectedResponseError(
                    f"The server is not moving through the history (asked for scans from {offset})."
                )
            for scan in new:
                seen.add(scan.id)
                yield scan
            # A full page means there may be more, whatever the server's count says.
            if not page.truncated and len(page.scans) < page.limit:
                return
            offset += len(page.scans)

    def get(self, scan_id: str) -> ScanResult:
        """The full result of a past scan.

        Args:
            scan_id: The id of the scan.

        Returns:
            A ScanResult, or a CrawlResult for a crawl.

        Raises:
            NotFoundError: If no scan with the given id exists.
            NoResultError: If the scan is still running or failed.
        """
        data = self._http.get(_scan_path(scan_id))
        if data.get("summary") == {}:
            raise NoResultError(scan_id, body=data)
        return read_reply(parse_result, data)

    def compare(self, scan_id: str, other_id: str | None = None) -> ScanComparison:
        """What changed between two finished scans of yours.

        This, screenshot() and set_finding_status() need a server on 4.2 or newer.

        Args:
            scan_id: The id of a scan.
            other_id: The id of the other one. If None, the finished scan of the same
                address before this one.

        Raises:
            NotFoundError: If a scan does not exist, or there is no earlier one.
            VulnRadarError: With the ``status_code`` 409 if one of them did not finish.
        """
        params = None if other_id is None else {"with": scan_id_segment(other_id)}
        reply = self._http.get(f"{_scan_path(scan_id)}/compare", params=params)
        return read_reply(ScanComparison.from_dict, reply)

    def screenshot(self, scan_id: str) -> Screenshot:
        """The picture of the page taken with a scan.

        Only a scan started with ``capture_screenshot=True`` can have one.

        Raises:
            NotFoundError: If the scan does not exist or has no picture.
        """
        content, headers = self._http.get_file(f"{_scan_path(scan_id)}/screenshot")
        return Screenshot(content, headers.get("Content-Type", ""))

    def set_finding_status(
        self,
        scan_id: str,
        finding_id: str,
        status: Literal["open", "in_progress", "fixed", "accepted_risk", "wont_fix"],
        **options: Unpack[FindingOptions],
    ) -> FindingTracking:
        """Record what you did about a finding.

        It holds on every scan of the same address and does not change the grade.
        ``accepted_risk`` and ``wont_fix`` also stop alerts about the finding there.
        ``open`` clears it, with its note, assignee and date.

        The key needs the ``finding:write`` permission.

        Args:
            scan_id: The id of a scan of yours that has the finding.
            finding_id: The ``id`` of the finding.
            status: What you did about it.
            **options: See FindingOptions.
        """
        unknown = options.keys() - _FINDING_FIELDS.keys()
        if unknown:
            raise TypeError(f"Unknown finding option: {', '.join(sorted(unknown))}")
        if status == "open" and options:
            # The server would drop them without a word.
            raise ValueError("An open finding keeps no note, assignee or date.")
        changes: dict[str, Any] = {_FINDING_FIELDS[name]: v for name, v in options.items()}
        due_at = options.get("due_at")
        if due_at is not None:
            if isinstance(due_at, datetime) and due_at.utcoffset() is None:
                raise ValueError("due_at needs a time zone, or give a date without a time.")
            changes["dueAt"] = due_at.isoformat()
        path = f"{_scan_path(scan_id)}/findings/{finding_id_segment(finding_id)}"
        reply = self._http.patch(path, {"status": status, **changes})
        return read_reply(FindingTracking.from_dict, reply)

    def update(
        self,
        scan_id: str,
        *,
        notes: str | None = None,
        public: bool | None = None,
        team_ids: Sequence[int] | None = None,
    ) -> ScanSettings:
        """Change a stored scan. Anything left as None stays as it is.

        Args:
            scan_id: The id of the scan.
            notes: Your notes, at most 2000 characters. An empty text clears them.
            public: List the result publicly or not. False also ends its share link.
            team_ids: The teams that can see it. An empty list removes them all.
        """
        changes: dict[str, Any] = {}
        if notes is not None:
            # The server cuts longer notes without saying so, counting as JavaScript does.
            if len(notes.encode("utf-16-le", "surrogatepass")) // 2 > _MAX_NOTES:
                raise ValueError(f"notes can be at most {_MAX_NOTES} characters.")
            changes["notes"] = notes
        if public is not None:
            changes["isPublic"] = public
        if team_ids is not None:
            changes["teamIds"] = [*team_ids]
        if not changes:
            raise ValueError("Nothing to change: give notes, public or team_ids.")
        reply = self._http.patch(_scan_path(scan_id), changes)
        return read_reply(ScanSettings.from_dict, reply)

    def share(self, scan_id: str, **options: Unpack[ShareOptions]) -> ShareLink:
        """Make a link that shows a finished scan to anyone who has it.

        A scan has one link: asking again returns it, changed as you say. Sharing and
        tags need a server on 4.1 or newer. The key needs the ``share:write`` permission.

        Args:
            scan_id: The id of the scan. It must be your own.
            **options: See ShareOptions.
        """
        unknown = options.keys() - _SHARE_FIELDS.keys()
        if unknown:
            raise TypeError(f"Unknown share option: {', '.join(sorted(unknown))}")
        changes = {_SHARE_FIELDS[name]: value for name, value in options.items()}
        reply = self._http.post(f"{_scan_path(scan_id)}/share", changes)
        return read_reply(ShareLink.from_dict, reply)

    def unshare(self, scan_id: str) -> None:
        """End a scan's share link. Sharing it again makes a new one."""
        reply = self._http.delete(f"{_scan_path(scan_id)}/share")
        read_reply(require("message", str), reply)

    def add_tag(self, scan_id: str, tag: str) -> builtins.list[str]:
        """Add a tag to a scan. The key needs the ``tag:write`` permission.

        The server stores it in lower case and cuts one that is too long.

        Returns:
            All the scan's tags.
        """
        return read_reply(_tags, self._http.post(f"{_scan_path(scan_id)}/tags", {"tag": tag}))

    def remove_tag(self, scan_id: str, tag: str) -> builtins.list[str]:
        """Remove a tag from a scan, whether you or the server added it.

        Returns:
            The tags the scan still has.
        """
        path = f"{_scan_path(scan_id)}/tags/{tag_segment(tag)}"
        return read_reply(_tags, self._http.delete(path))

    def summary(self, scan_id: str, *, regenerate: bool = False) -> str:
        """A short written summary of a scan by the server's AI.

        Args:
            scan_id: The id of the scan.
            regenerate: Write it again instead of returning the stored one.
        """
        reply = self._http.post(
            f"{_scan_path(scan_id)}/summary",
            {},
            params={"regenerate": "true"} if regenerate else None,
            timeout=SLOW_REQUEST_TIMEOUT,
        )
        return read_reply(require("summary", str), reply)["summary"]  # type: ignore[no-any-return]

    def delete(self, scan_id: str) -> DeleteScanResult:
        """Delete one scan. The key needs the ``scan:delete`` permission.

        Raises:
            NotFoundError: If no scan with the given id exists.
            ForbiddenError: If the key may not delete it.
        """
        return read_reply(DeleteScanResult.from_dict, self._http.delete(_scan_path(scan_id)))

    def delete_all(self, *, confirm: bool = False) -> str:
        """Delete every scan in your history. It cannot be undone.

        Args:
            confirm: Must be True, so this cannot happen by accident.

        Returns:
            The server's message.
        """
        if confirm is not True:
            raise ValueError(
                "delete_all removes every scan in your history. Pass confirm=True to do it."
            )
        return read_reply(_message, self._http.delete("/history"))

    def report(
        self,
        scan_id: str,
        format: ReportFormat | str = ReportFormat.JSON,
        *,
        include_suppressed: bool = False,
        apply_triage: bool = False,
    ) -> Report:
        """Download a report of a finished scan.

        The scan is read first, using a second request of the key's quota, because
        the report itself may not say what the scan did not check.

        Args:
            scan_id: The id of the scan.
            format: A ReportFormat.
            include_suppressed: Keep findings marked as false positives.
            apply_triage: Apply your triage of the findings.

        Returns:
            The report. Check its ``incomplete`` before calling the scan clean.

        Raises:
            NoResultError: If the scan is still running or failed.
        """
        params = {"format": ReportFormat(format).value}
        if include_suppressed:
            params["includeSuppressed"] = "true"
        if apply_triage:
            params["applyTriage"] = "true"
        incomplete = self.get(scan_id).incomplete
        content, headers = self._http.get_file(f"{_scan_path(scan_id)}/report", params=params)
        return Report.from_headers(content, headers, incomplete)


def _tags(data: dict[str, Any]) -> list[str]:
    return tags(required_list(data, "tags"))


def _message(data: dict[str, Any]) -> str:
    return str(data["message"])
