from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any, Unpack

from .config import VulnRadarConfig
from .constants import (
    API_KEY_ENV,
    BASE_URL,
    BASE_URL_ENV,
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT,
    DEFAULT_WAIT_TIMEOUT,
    SLOW_REQUEST_TIMEOUT,
)
from .exceptions import UnexpectedResponseError
from .http import HTTPClient
from .models.account import Account
from .models.crawl import CrawlResult, DiscoveryResult
from .models.scan_result import ScanResult
from .models.version import VersionInfo
from .replies import read_reply, require
from .services.badge_service import BadgeService
from .services.discovery_service import DiscoveryService
from .services.domain_service import DomainService
from .services.history_service import HistoryService
from .services.metadata_service import MetadataService
from .services.scan_service import ScanOptions, ScanService, check_positive
from .services.schedule_service import ScheduleService
from .services.webhook_service import WebhookService
from .utils.url_validation import with_scheme


class VulnRadar:
    """The main VulnRadar SDK client.

    Provides access to all VulnRadar API capabilities through a clean,
    typed interface.

    Args:
        api_key: Your VulnRadar API key. Read from VULNRADAR_TOKEN if not given.
        base_url: The API address. Read from VULNRADAR_API_BASE if not given, else
            https://vulnradar.dev/api/v4. It must use https unless it points at this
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
        >>> print(result.summary.total, result.incomplete)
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
        self._discovery_service = DiscoveryService(self._http)
        self._metadata_service = MetadataService(self._http)
        self._badge_service = BadgeService(self._http)
        self._schedule_service = ScheduleService(self._http)
        self._domain_service = DomainService(self._http)
        self._webhook_service = WebhookService(self._http)

    @property
    def scans(self) -> ScanService:
        """Start, follow and cancel scans."""
        return self._scan_service

    @property
    def history(self) -> HistoryService:
        """Access scan history operations."""
        return self._history_service

    @property
    def metadata(self) -> MetadataService:
        """Access API metadata such as finding type definitions."""
        return self._metadata_service

    @property
    def badges(self) -> BadgeService:
        """Make and change the badges of your sites."""
        return self._badge_service

    @property
    def schedules(self) -> ScheduleService:
        """Set up scans that run by themselves."""
        return self._schedule_service

    @property
    def domains(self) -> DomainService:
        """Add domains and verify that they are yours."""
        return self._domain_service

    @property
    def webhooks(self) -> WebhookService:
        """Set up addresses that are told about finished scans."""
        return self._webhook_service

    def scan(
        self,
        url: str,
        scanners: Sequence[str] | None = None,
        *,
        timeout: float = DEFAULT_WAIT_TIMEOUT,
        **options: Unpack[ScanOptions],
    ) -> ScanResult:
        """Scan one address and wait for the result.

        Use ``scans.start`` instead to return as soon as the scan has begun.

        Args:
            url: The target, with or without a scheme.
            scanners: Scanner names to run; see Scanner. All the default ones if None.
            timeout: Seconds to wait for the result. The scan keeps running afterwards.
            **options: See ScanOptions.

        Returns:
            The finished result. Check ``incomplete`` before calling it clean.

        Raises:
            InvalidURLError: If the target cannot be scanned.
            ValueError: If a scanner name or the timeout is unusable.
            ScanFailedError: If the scan failed.
            ScanTimeoutError: If it did not finish in time.
            RateLimitError: If a limit or quota is used up.
        """
        check_positive(timeout=timeout)  # before a scan is started and counted
        job = self.scans.start(url, scanners, **options)
        return self.scans.wait(job.id, timeout=timeout)

    def scan_crawl(
        self,
        url: str,
        urls: Sequence[str] | None = None,
        *,
        scanners: Sequence[str] | None = None,
        timeout: float = DEFAULT_WAIT_TIMEOUT,
        **options: Unpack[ScanOptions],
    ) -> CrawlResult:
        """Crawl a site and wait for the result.

        Each page counts as one scan against the daily quota.

        Args:
            url: Where the crawl starts.
            urls: Pages to scan, on the same origin. The server finds them if None.
            scanners: Scanner names to run; see Scanner.
            timeout: Seconds to wait for the result. The crawl keeps running afterwards.
            **options: See ScanOptions.

        Returns:
            The merged result, with each page in ``pages``. A named page that the server
            refused is in ``pages_unreachable`` with the reason, except on servers
            before 4.1, which do not say so. A list longer than the page limit is cut,
            and ``incomplete`` says so, except on servers before 4.1.1.
        """
        check_positive(timeout=timeout)
        job = self.scans.start_crawl(url, urls, scanners, **options)
        result = self.scans.wait(job.id, timeout=timeout)
        if not isinstance(result, CrawlResult):
            error = UnexpectedResponseError("The finished scan carries no crawl details.")
            error.scan_id = job.id
            raise error
        return result

    def discover_urls(self, url: str) -> DiscoveryResult:
        """Discover all crawlable URLs for a given target.

        Args:
            url: The root URL to discover pages from.

        Returns:
            A DiscoveryResult with a list of discovered URLs.
        """
        return self._discovery_service.discover_urls(url)

    @property
    def discovery(self) -> DiscoveryService:
        """Find a site's pages and subdomains."""
        return self._discovery_service

    def reputation(self, host: str, *, url: str | None = None) -> dict[str, Any]:
        """What public scans say about a host.

        Args:
            host: A host name such as ``example.com``.
            url: A page, to look for a scan of exactly that address.

        Returns:
            The server's reply. ``known`` is False if there is nothing to go on,
            which does not mean the host is safe.
        """
        params = {"host": host} if url is None else {"host": host, "url": url}
        return read_reply(require("known", bool), self._http.get("/scan/reputation", params=params))

    def demo_scan(self, url: str) -> ScanResult:
        """The public demo scan, a few per day for each network address.

        ``raw`` holds how many are left in ``remaining``.
        """
        payload = {"url": with_scheme(url)}
        reply = self._http.post("/demo-scan", payload, timeout=SLOW_REQUEST_TIMEOUT)
        return read_reply(ScanResult.from_dict, reply)

    def me(self) -> Account:
        """The account the API key belongs to. A good way to test a key."""
        return read_reply(Account.from_dict, self._http.get("/auth/me"))

    def version(self) -> VersionInfo:
        """The server's version.

        A server on 4.0 tells an API key only its major version, such as ``4``, and
        the API versions it offers. ``engine`` and ``latest`` are then None and
        ``status`` is ``unknown``.
        """
        return read_reply(VersionInfo.from_dict, self._http.get_version())
