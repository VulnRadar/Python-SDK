from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from contextlib import suppress
from typing import Any, TypedDict, Unpack
from urllib.parse import urlsplit

from ..constants import (
    ACTIVE_PROBES,
    DEFAULT_POLL_INTERVAL,
    DEFAULT_WAIT_TIMEOUT,
    MAX_FAILED_POLLS,
    SLOW_REQUEST_TIMEOUT,
)
from ..enums import Scanner, ScanState
from ..exceptions import (
    InvalidURLError,
    NetworkError,
    RateLimitError,
    ScanFailedError,
    ScanTimeoutError,
    ServerError,
    UnexpectedResponseError,
    VulnRadarError,
)
from ..http import HTTPClient
from ..models.fields import integer, mapping, required_list
from ..models.findings import Finding
from ..models.scan_result import ScanResult
from ..models.scan_status import ScanJob, ScanStatus
from ..replies import read_reply, require
from ..utils.scan_id import scan_id_segment
from ..utils.url_validation import validate_url, with_scheme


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

_LOGIN_METHODS = ("form", "header", "cookie")
_MAX_BULK = 250
_MAX_REVIEW = 50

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

        Raises:
            InvalidURLError: If the target cannot be scanned, or a page is not on
                its origin.
        """
        payload = _payload(url, scanners, options)
        if urls is not None:
            payload["urls"] = [_page_of(url, page) for page in urls]
        return self._start("/scan/crawl", payload)

    def bulk(
        self,
        urls: Sequence[str],
        *,
        public: bool | None = None,
        team_ids: Sequence[int] | None = None,
    ) -> dict[str, Any]:
        """Queue a scan of each address, with the default scanners.

        Args:
            urls: 1 to 250 targets; your plan or the server may allow fewer.

        Returns:
            The server's reply: ``submitted``, ``queued``, ``failed``, ``skipped`` and
            a row for each address in ``results``. A queued row has ``success`` true
            and an ``id``, to pass to wait(). A refused one has ``success`` false,
            ``error`` and a ``code``.
        """
        if isinstance(urls, str) or not 1 <= len(urls) <= _MAX_BULK:
            raise ValueError(f"urls must be a list of 1 to {_MAX_BULK} addresses.")
        payload: dict[str, Any] = {"urls": [with_scheme(url) for url in urls]}
        if public is not None:
            payload["isPublic"] = public
        if team_ids is not None:
            payload["teamIds"] = [*team_ids]
        # The server looks up every address before it answers.
        reply = self._http.post("/scan/bulk", payload, timeout=SLOW_REQUEST_TIMEOUT)
        return read_reply(require("results", list), reply)

    def authenticated(
        self,
        url: str,
        auth: Mapping[str, Any],
        scanners: Sequence[str] | None = None,
        *,
        public: bool | None = None,
        team_ids: Sequence[int] | None = None,
    ) -> ScanResult:
        """Scan one address while signed in. Returns when the scan is done.

        Args:
            url: The target.
            auth: How to sign in, sent to the server as given. ``method`` is ``form``
                (``username``, ``password``), ``header`` (``headerValue``) or
                ``cookie`` (``cookies``).
            scanners: Scanner names to run; see Scanner.

        Returns:
            The result. ``incomplete`` says if the signed-in session was not kept.
        """
        if not isinstance(auth, Mapping) or auth.get("method") not in _LOGIN_METHODS:
            raise ValueError(f"auth needs a method: one of {', '.join(_LOGIN_METHODS)}.")
        options: ScanOptions = {}
        if public is not None:
            options["public"] = public
        if team_ids is not None:
            options["team_ids"] = team_ids
        payload = _payload(with_scheme(url), scanners, options)
        payload["auth"] = dict(auth)
        reply = self._http.post("/scan/authenticated", payload, timeout=SLOW_REQUEST_TIMEOUT)
        return read_reply(ScanResult.from_dict, reply)

    def verify(self, scan_id: str) -> list[Finding]:
        """Have the server's AI review a stored scan's findings.

        A reviewed finding carries the verdict in ``raw`` (``aiVerdict``); one
        without it was not reviewed. If the review covered only some of them, the
        others keep the verdict of an earlier review.

        Raises:
            UnexpectedResponseError: If this review gave no verdict.
        """
        payload = {"scanId": scan_id_segment(scan_id)}
        reply = self._http.post("/scan/verify", payload, timeout=SLOW_REQUEST_TIMEOUT)
        return read_reply(_reviewed, reply)

    def verify_batch(self, url: str, findings: Sequence[Finding]) -> list[Finding]:
        """Have the server's AI review up to 50 findings of one address."""
        if not 1 <= len(findings) <= _MAX_REVIEW:
            raise ValueError(f"findings must hold 1 to {_MAX_REVIEW} findings.")
        payload = {"url": with_scheme(url), "findings": [item.raw for item in findings]}
        reply = self._http.post("/scan/verify-batch", payload, timeout=SLOW_REQUEST_TIMEOUT)
        return read_reply(_reviewed, reply)

    def status(self, scan_id: str) -> ScanStatus:
        """Ask where a scan stands. Asking does not use up any quota."""
        return self._status(scan_id)

    def wait(
        self,
        scan_id: str,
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

    def cancel(self, scan_id: str) -> None:
        """Stop a running scan.

        Raises:
            VulnRadarError: With status 409 if the scan has already finished.
        """
        read_reply(_confirm_cancelled, self._http.delete(_status_path(scan_id)))

    def _status(
        self, scan_id: str, *, retries: int | None = None, timeout: float | None = None
    ) -> ScanStatus:
        reply = self._http.get(_status_path(scan_id), retries=retries, timeout=timeout)
        return read_reply(ScanStatus.from_dict, reply)

    def _start(self, path: str, payload: dict[str, Any]) -> ScanJob:
        return read_reply(ScanJob.from_dict, self._http.post(path, payload))


def check_positive(**settings: float) -> None:
    for name, value in settings.items():
        if value <= 0:
            raise ValueError(f"{name} must be greater than zero.")


def _status_path(scan_id: str) -> str:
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


def _page_of(site: str, page: str) -> str:
    # The server leaves out a page without a scheme or on another origin, and does
    # not say so, which would make the crawl look complete.
    target = with_scheme(page)
    if _origin(target) != _origin(with_scheme(site)):
        raise InvalidURLError(
            page, "Every page of a crawl must have the scheme, host and port of its url."
        )
    return target


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    with suppress(UnicodeError):
        host = host.encode("idna").decode()
    return parts.scheme, host, parts.port or {"http": 80, "https": 443}.get(parts.scheme)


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
    # A cancelled scan is a failed one that says why.
    if data["status"] != "failed" or data["failureKind"] != "cancelled":
        raise ValueError("failureKind")


def _reviewed(data: dict[str, Any]) -> list[Finding]:
    findings = [Finding.from_dict(item) for item in required_list(data, "findings")]
    # A server without working AI hands the findings back untouched, with the
    # verdicts of an earlier review if there was one.
    judged_none = integer(mapping(data.get("ai")).get("verdicts")) == 0
    if findings and (judged_none or not any(i.raw.get("aiVerdict") for i in findings)):
        raise UnexpectedResponseError(
            "The server returned no AI verdicts: its AI is not set up, failed, or had "
            "nothing it could review.",
            body=data,
        )
    return findings
