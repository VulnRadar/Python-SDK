from __future__ import annotations

import time
from collections.abc import Sequence
from typing import Any, TypedDict, Unpack

from ..constants import (
    ACTIVE_PROBES,
    DEFAULT_POLL_INTERVAL,
    DEFAULT_WAIT_TIMEOUT,
    MAX_FAILED_POLLS,
)
from ..enums import Scanner, ScanState
from ..exceptions import (
    NetworkError,
    RateLimitError,
    ScanFailedError,
    ScanTimeoutError,
    ServerError,
    VulnRadarError,
)
from ..http import HTTPClient
from ..models.scan_result import ScanResult
from ..models.scan_status import ScanJob, ScanStatus
from ..replies import read_reply
from ..utils.scan_id import scan_id_segment
from ..utils.url_validation import validate_url


class ScanOptions(TypedDict, total=False):
    """Optional settings of a scan. Anything left out follows the account's own."""

    public: bool
    """List the result in the public directory, or keep it out."""
    capture_screenshot: bool
    port_scan: bool
    """Needs a verified domain."""
    team_ids: Sequence[int]


_FIELD_NAMES = {
    "public": "isPublic",
    "capture_screenshot": "captureScreenshot",
    "port_scan": "portScan",
    "team_ids": "teamIds",
}

_SCANNER_NAMES = frozenset(
    [scanner.value for scanner in Scanner] + [f"active-probes:{probe}" for probe in ACTIVE_PROBES]
)


class ScanService:
    """Starts scans, follows them and cancels them."""

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def start(
        self,
        url: str,
        scanners: Sequence[str] | None = None,
        **options: Unpack[ScanOptions],
    ) -> ScanJob:
        """Start a scan of one address and return without waiting for it.

        Args:
            url: The target, with or without a scheme.
            scanners: Scanner names to run; see Scanner. All the default ones if None.

        Raises:
            InvalidURLError: If the target cannot be scanned.
            ValueError: If a scanner name is unknown.
            RateLimitError: If a limit or quota is used up.
        """
        return self._start("/scan", _payload(url, scanners, options))

    def start_crawl(
        self,
        url: str,
        urls: Sequence[str] | None = None,
        scanners: Sequence[str] | None = None,
        **options: Unpack[ScanOptions],
    ) -> ScanJob:
        """Start a crawl of a site and return without waiting for it.

        Args:
            url: Where the crawl starts.
            urls: Pages to scan, on the same origin. The server finds them if None.
            scanners: Scanner names to run; see Scanner.
        """
        payload = _payload(url, scanners, options)
        if urls is not None:
            payload["urls"] = [validate_url(page) for page in urls]
        return self._start("/scan/crawl", payload)

    def status(self, scan_id: int | str) -> ScanStatus:
        """Ask where a scan stands. Asking does not use up any quota.

        Servers before 4.0 accept only the numeric id.
        """
        return self._status(scan_id)

    def wait(
        self,
        scan_id: int | str,
        *,
        timeout: float = DEFAULT_WAIT_TIMEOUT,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
    ) -> ScanResult:
        """Wait for a scan to finish and return its result.

        A few failed status requests in a row are tolerated. Every error raised
        here carries the scan's id in ``scan_id``.

        Args:
            scan_id: The scan to follow.
            timeout: Seconds to wait before giving up. The scan keeps running.
            poll_interval: Seconds between status requests.

        Returns:
            A ScanResult, or a CrawlResult for a crawl.

        Raises:
            ScanFailedError: If the scan failed or was cancelled.
            ScanTimeoutError: If it is still unfinished after ``timeout``.
        """
        check_positive(timeout=timeout, poll_interval=poll_interval)
        deadline = time.monotonic() + timeout
        failures = 0
        while True:
            pause = poll_interval
            # This loop does the retrying, so that one poll is one request and
            # none is given longer than the wait has left (but at least a second).
            allowed = min(self._http.timeout, max(deadline - time.monotonic(), 1.0))
            try:
                status = self._status(scan_id, retries=0, timeout=allowed)
            except (NetworkError, ServerError, RateLimitError) as error:
                failures += 1
                asked = error.retry_after or 0
                pause = max(pause, asked)
                if failures >= MAX_FAILED_POLLS or asked > deadline - time.monotonic():
                    error.scan_id = scan_id
                    raise
            except VulnRadarError as error:
                error.scan_id = scan_id
                raise
            else:
                failures = 0
                if status.result is not None:
                    return status.result
                if status.state == ScanState.FAILED:
                    raise ScanFailedError(
                        scan_id,
                        status.error,
                        failure_kind=status.failure_kind,
                        body=status.raw,
                    )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ScanTimeoutError(scan_id, timeout)
            time.sleep(min(pause, remaining))

    def cancel(self, scan_id: int | str) -> None:
        """Stop a running scan.

        Raises:
            VulnRadarError: With status 409 if the scan has already finished.
        """
        read_reply(_confirm_cancelled, self._http.delete(_status_path(scan_id)))

    def _status(
        self, scan_id: int | str, *, retries: int | None = None, timeout: float | None = None
    ) -> ScanStatus:
        reply = self._http.get(_status_path(scan_id), retries=retries, timeout=timeout)
        return read_reply(ScanStatus.from_dict, reply)

    def _start(self, path: str, payload: dict[str, Any]) -> ScanJob:
        return read_reply(ScanJob.from_dict, self._http.post(path, payload))


def check_positive(**settings: float) -> None:
    for name, value in settings.items():
        if value <= 0:
            raise ValueError(f"{name} must be greater than zero.")


def _status_path(scan_id: int | str) -> str:
    return f"/scan/status/{scan_id_segment(scan_id)}"


def _payload(url: str, scanners: Sequence[str] | None, options: ScanOptions) -> dict[str, Any]:
    payload: dict[str, Any] = {"url": validate_url(url)}
    if scanners is not None:
        payload["scanners"] = _check_scanners(scanners)
    for name, value in options.items():
        if name not in _FIELD_NAMES:
            raise TypeError(f"Unknown scan option: {name}")
        if value is not None:
            payload[_FIELD_NAMES[name]] = list(value) if isinstance(value, Sequence) else value
    return payload


def _check_scanners(scanners: Sequence[str]) -> list[str]:
    # Older servers accept an unknown name and then run nothing, which looks clean.
    if isinstance(scanners, str) or not scanners:
        raise ValueError("scanners must be a non-empty list of scanner names, or None.")
    unknown = [name for name in scanners if name not in _SCANNER_NAMES]
    if unknown:
        raise ValueError(
            f"Unknown scanner: {', '.join(map(repr, unknown))}. Valid names are "
            f"{', '.join(scanner.value for scanner in Scanner)} and active-probes:<probe>."
        )
    return [str(name) for name in scanners]


def _confirm_cancelled(data: dict[str, Any]) -> None:
    if data["cancelled"] is not True:
        raise ValueError("cancelled")
