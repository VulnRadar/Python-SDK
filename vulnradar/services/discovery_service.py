from __future__ import annotations

from typing import Any

from ..constants import SLOW_REQUEST_TIMEOUT
from ..http import HTTPClient
from ..models.crawl import DiscoveryResult
from ..replies import read_reply, require
from ..utils.scan_id import scan_id_segment
from ..utils.url_validation import with_scheme


class DiscoveryService:
    """Discovers crawlable URLs for a given target domain."""

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def discover_urls(self, url: str) -> DiscoveryResult:
        """Discover all crawlable URLs for a target.

        Args:
            url: The root URL to run discovery on.

        Returns:
            A DiscoveryResult with a list of discovered URLs and their count.

        Raises:
            InvalidURLError: If the URL is malformed.
            AuthenticationError: If the API key is invalid.
        """
        data = self._http.post("/scan/crawl/discover", {"url": with_scheme(url)})
        return read_reply(DiscoveryResult.from_dict, data)

    def subdomains(
        self, url: str, *, force_refresh: bool = False, request_id: str | None = None
    ) -> dict[str, Any]:
        """Find a domain's subdomains. Returns when the search is done.

        Args:
            url: An address of the domain.
            force_refresh: Ignore the cached answer. Needs a paid plan and costs a scan.
            request_id: An id of your choosing, to ask subdomain_progress() about the
                search from another thread.

        Returns:
            The server's reply, with the names in ``subdomains``.
        """
        payload: dict[str, Any] = {"url": with_scheme(url)}
        if force_refresh:
            payload["forceRefresh"] = True
        if request_id is not None:
            payload["requestId"] = scan_id_segment(request_id, "request id")
        reply = self._http.post("/scan/discover", payload, timeout=SLOW_REQUEST_TIMEOUT)
        return read_reply(require("subdomains", list), reply)

    def subdomain_progress(self, request_id: str) -> dict[str, Any]:
        """How far a subdomain search is. An unknown id reads as ``queued``."""
        segment = scan_id_segment(request_id, "request id")
        reply = self._http.get(f"/scan/discover/progress/{segment}")
        return read_reply(require("stage", str), reply)
