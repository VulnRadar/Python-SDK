from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

from ..constants import SLOW_REQUEST_TIMEOUT
from ..enums import ReportFormat
from ..exceptions import NoResultError, UnexpectedResponseError
from ..http import HTTPClient
from ..models.crawl import parse_result
from ..models.history import DeleteScanResult, HistoryList, HistoryScan, Report, ScanSettings
from ..models.scan_result import ScanResult
from ..replies import read_reply, require
from ..utils.scan_id import scan_id_segment

_PAGE_SIZE = 100  # the most the server returns at once
_MAX_NOTES = 2000
_MAX_IDLE_PAGES = 3  # pages in a row with nothing new


def _scan_path(scan_id: int | str) -> str:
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

    def get(self, scan_id: int | str) -> ScanResult:
        """The full result of a past scan.

        Args:
            scan_id: The numeric or the text id.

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

    def update(
        self,
        scan_id: int | str,
        *,
        notes: str | None = None,
        public: bool | None = None,
        team_ids: Sequence[int] | None = None,
    ) -> ScanSettings:
        """Change a stored scan. Anything left as None stays as it is.

        Args:
            scan_id: The numeric or the text id.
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

    def summary(self, scan_id: int | str, *, regenerate: bool = False) -> str:
        """A short written summary of a scan by the server's AI.

        Args:
            scan_id: The numeric or the text id.
            regenerate: Write it again instead of returning the stored one.
        """
        reply = self._http.post(
            f"{_scan_path(scan_id)}/summary",
            {},
            params={"regenerate": "true"} if regenerate else None,
            timeout=SLOW_REQUEST_TIMEOUT,
        )
        return read_reply(require("summary", str), reply)["summary"]  # type: ignore[no-any-return]

    def delete(self, scan_id: int | str) -> DeleteScanResult:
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
        scan_id: int | str,
        format: ReportFormat | str = ReportFormat.JSON,
        *,
        include_suppressed: bool = False,
        apply_triage: bool = False,
    ) -> Report:
        """Download a report of a finished scan.

        The scan is read first, using a second request of the key's quota: the
        server also makes reports of scans that are running or failed, and those
        list no findings.

        Args:
            scan_id: The numeric or the text id.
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


def _message(data: dict[str, Any]) -> str:
    return str(data["message"])
