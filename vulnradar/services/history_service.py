from __future__ import annotations

from ..http import HTTPClient
from ..models.history import DeleteScanResult, HistoryList
from ..models.scan_result import ScanResult
from ..replies import read_reply
from ..utils.scan_id import scan_id_segment


def _scan_path(scan_id: int | str) -> str:
    return f"/history/{scan_id_segment(scan_id)}"


class HistoryService:
    """Access and retrieve past scan history."""

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def list(self) -> HistoryList:
        """Retrieve the last 100 scans.

        Returns:
            A HistoryList containing scan summaries.
        """
        return read_reply(HistoryList.from_dict, self._http.get("/history"))

    def get(self, scan_id: int | str) -> ScanResult:
        """Retrieve the full details of a specific scan.

        Args:
            scan_id: The unique identifier of the scan in history.

        Returns:
            A ScanResult with complete findings and metadata.

        Raises:
            NotFoundError: If no scan with the given ID exists.
        """
        return read_reply(ScanResult.from_dict, self._http.get(_scan_path(scan_id)))

    def delete(self, scan_id: int | str) -> DeleteScanResult:
        """Delete a scan from history.

        Args:
            scan_id: The identifier of the scan to delete.

        Returns:
            A DeleteScanResult confirming deletion.

        Raises:
            AuthenticationError: If the API key is invalid.
            NotFoundError: If no scan with the given ID exists.
            VulnRadarError: If permission is denied or request fails.
        """
        return read_reply(DeleteScanResult.from_dict, self._http.delete(_scan_path(scan_id)))
