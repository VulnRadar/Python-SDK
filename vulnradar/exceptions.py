from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .enums import RateLimitKind


class VulnRadarError(Exception):
    """Base exception for all VulnRadar SDK errors.

    Attributes:
        message: What went wrong, as text.
        status_code: The HTTP status, if the server answered.
        code: The server's own error code, if it sent one.
        request_id: The server's id for the request, useful when reporting a problem.
        retry_after: Seconds the server asked the caller to wait.
        body: The server's error reply, for fields without an attribute of their own.
        scan_id: The scan being followed, if the error happened while waiting for one.
    """

    default_message = "The VulnRadar request failed."
    default_status: int | None = None

    def __init__(
        self,
        message: str | None = None,
        status_code: int | None = None,
        *,
        code: str | None = None,
        request_id: str | None = None,
        retry_after: float | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> None:
        self.message = message or self.default_message
        super().__init__(self.message)
        self.status_code = status_code if status_code is not None else self.default_status
        self.code = code
        self.request_id = request_id
        self.retry_after = retry_after
        self.body: dict[str, Any] = dict(body or {})
        self.scan_id: int | str | None = None


class AuthenticationError(VulnRadarError):
    """Raised when the API key is invalid or missing."""

    default_message = "Invalid or missing API key."
    default_status = 401


class BadRequestError(VulnRadarError):
    """Raised when the API rejects the request due to invalid parameters."""

    default_message = "Bad request. Check your parameters."
    default_status = 400


class ForbiddenError(VulnRadarError):
    """Raised when access to a resource is forbidden."""

    default_message = "You do not have permission to access this resource."
    default_status = 403


class NotFoundError(VulnRadarError):
    """Raised when the requested resource does not exist."""

    default_message = "Resource not found."
    default_status = 404


class UnprocessableEntityError(VulnRadarError):
    """Raised when a target is unreachable or request cannot be processed."""

    default_message = "The request could not be processed."
    default_status = 422


class RateLimitError(VulnRadarError):
    """Raised when a rate limit or quota is exceeded.

    ``kind`` says which one. ``retry_after`` and the limit figures are set only
    when the server sends them.
    """

    default_message = "Rate limit exceeded. Please wait before retrying."
    default_status = 429

    def __init__(
        self,
        message: str | None = None,
        rate_limit: RateLimitInfo | None = None,
        *,
        kind: RateLimitKind = RateLimitKind.OTHER,
        code: str | None = None,
        request_id: str | None = None,
        retry_after: float | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message, code=code, request_id=request_id, retry_after=retry_after, body=body
        )
        self.rate_limit = rate_limit
        self.kind = kind

    @property
    def limit(self) -> int | None:
        return self.rate_limit.limit if self.rate_limit else None

    @property
    def used(self) -> int | None:
        return self.rate_limit.used if self.rate_limit else None

    @property
    def remaining(self) -> int | None:
        return self.rate_limit.remaining if self.rate_limit else None

    @property
    def resets_at(self) -> datetime | None:
        return self.rate_limit.resets_at if self.rate_limit else None


class ServerError(VulnRadarError):
    """Raised when the API returns a 5xx server error."""

    default_message = "An internal server error occurred."
    default_status = 500


class NetworkError(VulnRadarError):
    """Raised when no complete reply arrived."""

    default_message = "Could not reach the server."


class RequestTimeoutError(NetworkError):
    """Raised when the server did not answer in time.

    A request that changes something may still have been carried out.
    """

    default_message = "The server did not answer in time."


class UnexpectedResponseError(VulnRadarError):
    """Raised when a reply cannot be understood, including any redirect."""

    default_message = "The server's reply could not be understood."


class ScanFailedError(VulnRadarError):
    """Raised when a scan ends without a result, including when it is cancelled."""

    def __init__(
        self,
        scan_id: int | str,
        reason: str | None = None,
        *,
        failure_kind: str | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(f"Scan {scan_id} failed: {reason or 'no reason was given'}", body=body)
        self.scan_id = scan_id
        self.failure_kind = failure_kind


class ScanTimeoutError(VulnRadarError):
    """Raised when a scan is not finished in the time allowed. It keeps running."""

    def __init__(self, scan_id: int | str, timeout: float) -> None:
        super().__init__(
            f"Scan {scan_id} was not finished after {timeout} seconds. It has not been "
            "cancelled: wait for it again, or cancel it."
        )
        self.scan_id = scan_id


class NoResultError(UnexpectedResponseError):
    """Raised for a stored scan that has no result: it is running, or it failed."""

    def __init__(self, scan_id: int | str, *, body: Mapping[str, Any] | None = None) -> None:
        super().__init__(
            f"Scan {scan_id} has no result: it is still running or it failed. "
            "client.scans.status() says which; servers before 4.0 need the numeric id.",
            body=body,
        )
        self.scan_id = scan_id


# Everything up to the last @ sign: a user name and password, whatever characters
# they hold. It is cut out of what is shown, so a mistyped address does not put it
# into a log. An address that is wrong in another way loses its host's left side
# too only if it has an @ sign at all.
_USERINFO = re.compile(r"^\s*((?:[A-Za-z][A-Za-z0-9+.-]*://)?).*[@\uff20]", re.DOTALL)


class InvalidURLError(VulnRadarError):
    """Raised when a provided URL fails validation.

    ``url`` and the message leave out any user name and password.
    """

    def __init__(
        self, url: str, reason: str = "Give an address such as https://example.com."
    ) -> None:
        shown = _USERINFO.sub(r"\1", url)
        super().__init__(f"Invalid URL: {shown!r}. {reason}")
        self.url = shown


@dataclass(frozen=True)
class RateLimitInfo:
    """Rate limit figures exposed through RateLimitError. Unknown ones are None."""

    limit: int | None
    used: int | None
    remaining: int | None
    resets_at: datetime | None
