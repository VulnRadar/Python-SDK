from __future__ import annotations

from ..http import HTTPClient
from ..models.scan_result import ScanResult
from ..replies import read_scan_reply
from ..utils.url_validation import validate_url


class ScanService:
    """Handles single-URL security scans."""

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def scan(self, url: str, scanners: list[str] | None = None) -> ScanResult:
        """Run a security scan against a single URL.

        Args:
            url: The target URL to scan. Must be a valid supported URL.
            scanners: Optional list of scanner IDs to run. If omitted, all scanners run.

        Returns:
            A ScanResult containing findings, summary, and metadata.

        Raises:
            InvalidURLError: If the URL is malformed.
            AuthenticationError: If the API key is invalid.
            RateLimitError: If the rate limit is exceeded.
        """
        validate_url(url)
        payload: dict[str, object] = {"url": url}
        if scanners is not None:
            payload["scanners"] = scanners
        data = self._http.post("/scan", payload)
        return read_scan_reply(ScanResult.from_dict, data)
