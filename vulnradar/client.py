from __future__ import annotations

import os

from .config import VulnRadarConfig
from .constants import (
    API_KEY_ENV,
    BASE_URL,
    BASE_URL_ENV,
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT,
)
from .http import HTTPClient
from .models.crawl import CrawlResult, DiscoveryResult
from .models.scan_result import ScanResult
from .models.version import VersionInfo
from .replies import read_reply
from .services.crawl_service import CrawlService
from .services.discovery_service import DiscoveryService
from .services.history_service import HistoryService
from .services.metadata_service import MetadataService
from .services.scan_service import ScanService


class VulnRadar:
    """The main VulnRadar SDK client.

    Provides access to all VulnRadar API capabilities through a clean,
    typed interface.

    Args:
        api_key: Your VulnRadar API key. Read from VULNRADAR_TOKEN if not given.
        base_url: The API address. Read from VULNRADAR_API_BASE if not given, else
            https://vulnradar.dev/api/v3. It must use https unless it points at this
            computer.
        timeout: Seconds to wait for the server. Default: 30.
        retries: Extra attempts for a read that fails on the network or with a server
            error. Requests that change something are never repeated. Default: 2.

    Raises:
        ValueError: If there is no usable key or address.

    Example:
        >>> from vulnradar import VulnRadar
        >>> client = VulnRadar(api_key="your-api-key")
        >>> result = client.scan("https://example.com")
        >>> print(result.summary.total)
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = DEFAULT_RETRIES,
    ) -> None:
        if api_key is None:
            api_key = os.environ.get(API_KEY_ENV, "")
        if base_url is None:
            base_url = os.environ.get(BASE_URL_ENV) or BASE_URL
        self._config = VulnRadarConfig(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            retries=retries,
        )
        self._http = HTTPClient(self._config)

        self._scan_service = ScanService(self._http)
        self._history_service = HistoryService(self._http)
        self._crawl_service = CrawlService(self._http)
        self._discovery_service = DiscoveryService(self._http)
        self._metadata_service = MetadataService(self._http)

    @property
    def history(self) -> HistoryService:
        """Access scan history operations."""
        return self._history_service

    @property
    def metadata(self) -> MetadataService:
        """Access API metadata such as finding type definitions."""
        return self._metadata_service

    def scan(self, url: str, scanners: list[str] | None = None) -> ScanResult:
        """Run a security scan against a single URL.

        Args:
            url: The target URL to scan.
            scanners: Optional list of scanner IDs to run. If omitted, all scanners run.

        Returns:
            A ScanResult containing findings, summary, and scan metadata.

        Raises:
            InvalidURLError: If the URL is malformed.
            AuthenticationError: If the API key is invalid.
            RateLimitError: If the rate limit is exceeded.
        """
        return self._scan_service.scan(url, scanners=scanners)

    def scan_crawl(self, url: str, urls: list[str] | None = None) -> CrawlResult:
        """Run a deep crawl scan across multiple pages of a target.

        Args:
            url: The root URL to crawl.
            urls: Optional additional URLs to include in the crawl.

        Returns:
            A CrawlResult with per-page findings and aggregate crawl info.
        """
        return self._crawl_service.scan_crawl(url, urls=urls)

    def discover_urls(self, url: str) -> DiscoveryResult:
        """Discover all crawlable URLs for a given target.

        Args:
            url: The root URL to discover pages from.

        Returns:
            A DiscoveryResult with a list of discovered URLs.
        """
        return self._discovery_service.discover_urls(url)

    def version(self) -> VersionInfo:
        """Retrieve the current API version and engine status.

        Returns:
            A VersionInfo object with version strings and status fields.
        """
        return read_reply(VersionInfo.from_dict, self._http.get_version())
