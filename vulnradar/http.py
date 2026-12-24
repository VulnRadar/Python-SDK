from __future__ import annotations

import contextlib
import platform
import re
import socket
import threading
import time
import zlib
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

import requests
import urllib3.exceptions
from requests import PreparedRequest, Response, Session
from requests.auth import AuthBase

from ._version import __version__
from .config import VulnRadarConfig
from .constants import (
    BODY_TIME_LIMIT,
    ERROR_BODY_TIME_LIMIT,
    MAX_FILE_BYTES,
    MAX_JSON_BYTES,
    MAX_RETRY_WAIT,
)
from .exceptions import (
    AuthenticationError,
    BadRequestError,
    ForbiddenError,
    NetworkError,
    NotFoundError,
    RateLimitError,
    RequestTimeoutError,
    ServerError,
    UnexpectedResponseError,
    UnprocessableEntityError,
    VulnRadarError,
)
from .utils.rate_limit import parse_rate_limit, parse_retry_after, rate_limit_kind

_ERROR_BY_STATUS: dict[int, type[VulnRadarError]] = {
    400: BadRequestError,
    401: AuthenticationError,
    403: ForbiddenError,
    404: NotFoundError,
    422: UnprocessableEntityError,
}

# What reading a reply as JSON can raise; the last one for absurdly deep nesting.
_BAD_JSON = (ValueError, RecursionError)

# The server records this per key and accepts only these characters.
_CLIENT_NAME = re.sub(r"[^A-Za-z0-9._/-]", "-", f"python-sdk/{__version__}")[:64]


class _BearerAuth(AuthBase):
    """Adds the key to a request.

    Set as the session's auth so that a .netrc entry cannot replace the header.
    """

    def __init__(self, api_key: str) -> None:
        self._api_key = api_key

    def __call__(self, request: PreparedRequest) -> PreparedRequest:
        request.headers["Authorization"] = f"Bearer {self._api_key}"
        return request


class HTTPClient:
    """Sends requests with the key, retries reads and turns failures into exceptions."""

    def __init__(self, config: VulnRadarConfig) -> None:
        self._config = config
        self._session = Session()
        self._session.auth = _BearerAuth(config.api_key)
        self._session.headers.update(
            {
                "Accept": "application/json",
                # Only what _read_body can unpack one piece at a time.
                "Accept-Encoding": "gzip, deflate",
                "User-Agent": (
                    f"vulnradar-python/{__version__} python/{platform.python_version()}"
                ),
                "x-vulnradar-client": _CLIENT_NAME,
            }
        )
        if urlsplit(config.base_url).scheme == "http":
            # Plain http is for this computer only. A proxy from the environment
            # would receive the request, key and all, unencrypted.
            self._session.trust_env = False

    @property
    def timeout(self) -> float:
        """Seconds a request is given by default."""
        return self._config.timeout

    def get(
        self,
        path: str,
        *,
        params: dict[str, str] | None = None,
        retries: int | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Read from an API path such as '/history'.

        ``retries`` and ``timeout`` replace the client's own for this request.
        """
        url = self._config.base_url + path
        reply = self._request("GET", url, params=params, retries=retries, timeout=timeout)
        return _json(reply)

    def get_file(
        self, path: str, *, params: dict[str, str] | None = None
    ) -> tuple[bytes, Mapping[str, str]]:
        """Download what an API path names, with the reply's headers.

        The headers can be looked up in any case.
        """
        url = self._config.base_url + path
        reply = self._request(
            "GET", url, params=params, headers={"Accept": "*/*"}, max_bytes=MAX_FILE_BYTES
        )
        if not reply.content:
            raise _unreadable(reply, "The server sent an empty file.")
        return reply.content, reply.headers

    def get_version(self) -> dict[str, Any]:
        """Read the version endpoint, which sits beside the versioned API.

        For a base address ending in '/api/v4' this is '/api/version'.
        """
        parent = self._config.base_url.rsplit("/", 1)[0]
        return _json(self._request("GET", parent + "/version"))

    def get_v3(self, path: str) -> dict[str, Any]:
        """Read from the version 3 API, which sits beside the configured one.

        Only for what version 4 does not offer. Version 3 answers until its sunset,
        and then with 410 Gone.
        """
        parent = self._config.base_url.rsplit("/", 1)[0]
        return _json(self._request("GET", f"{parent}/v3{path}"))

    def post(
        self,
        path: str,
        json: dict[str, Any],
        *,
        params: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Send a JSON body to an API path. Never retried."""
        url = self._config.base_url + path
        return _json(self._request("POST", url, json=json, params=params, timeout=timeout))

    def patch(self, path: str, json: dict[str, Any]) -> dict[str, Any]:
        """Change what an API path names. Never retried."""
        return _json(self._request("PATCH", self._config.base_url + path, json=json))

    def delete(self, path: str) -> dict[str, Any]:
        """Delete what an API path names. Never retried."""
        return _json(self._request("DELETE", self._config.base_url + path))

    def _request(
        self,
        method: str,
        url: str,
        json: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        retries: int | None = None,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> Response:
        if retries is None:
            retries = self._config.retries
        if timeout is None:
            timeout = self._config.timeout
        # Only reads are repeated: sending a scan twice runs it, and counts it, twice.
        attempts = 1 + (retries if method == "GET" else 0)
        attempt = 1
        while True:
            try:
                return self._send(
                    method,
                    url,
                    json=json,
                    params=params,
                    headers=headers,
                    timeout=timeout,
                    max_bytes=max_bytes,
                )
            except (NetworkError, ServerError) as error:
                wait = error.retry_after
                if wait is None:
                    wait = self._config.retry_backoff * 2 ** (attempt - 1)
                if attempt >= attempts or wait > MAX_RETRY_WAIT:
                    raise
            time.sleep(wait)
            attempt += 1

    def _send(
        self,
        method: str,
        url: str,
        *,
        json: dict[str, Any] | None,
        params: dict[str, str] | None,
        headers: dict[str, str] | None,
        timeout: float,
        max_bytes: int | None,
    ) -> Response:
        try:
            response = self._session.request(
                method,
                url,
                json=json,
                params=params,
                headers=headers,
                timeout=timeout,
                # A redirect could carry the key somewhere it was never meant to go.
                allow_redirects=False,
                # The body is read below, with a limit.
                stream=True,
            )
            _read_body(response, MAX_JSON_BYTES if max_bytes is None else max_bytes)
        except (requests.exceptions.RequestException, urllib3.exceptions.HTTPError) as error:
            failure = _network_failure(method, error, timeout)
        else:
            return _checked(response)
        # Raised outside the except block so the requests error is not attached
        # to it: that error holds the request, and the request holds the key.
        raise failure


def _network_failure(method: str, error: Exception, timeout: float) -> NetworkError:
    name = type(error).__name__
    if not isinstance(error, requests.exceptions.Timeout | urllib3.exceptions.TimeoutError):
        return NetworkError(f"The request did not complete ({name}).")
    message = f"No answer within {timeout:g} seconds ({name})."
    if method != "GET":
        message += " The request may still have been carried out."
    return RequestTimeoutError(message)


def _read_body(response: Response, limit: int) -> None:
    """Read the reply's body into the response, within a size and a time limit.

    A file is allowed ``limit``; the body of a reply that is not a success is
    only ever an error message, so it gets the size of a JSON reply.
    """
    status = response.status_code
    if 300 <= status < 400:
        response.close()  # only its headers are used
        return
    if status < 400:
        response._content = _read_limited(response, limit, BODY_TIME_LIMIT)
        return
    try:
        seconds = min(BODY_TIME_LIMIT, ERROR_BODY_TIME_LIMIT)
        response._content = _read_limited(response, min(limit, MAX_JSON_BYTES), seconds)
    except UnexpectedResponseError:
        # An error reply keeps its status, so it is still retried and its
        # Retry-After still heard; only the text it carried is lost.
        response._content = b""


def _read_limited(response: Response, limit: int, seconds: float) -> bytes:
    too_large = f"The server's reply is too large (over {limit} bytes)."
    too_slow = f"The server's reply is arriving too slow (over {seconds:g} seconds)."
    body = bytearray()
    timer, cut = _watchdog(response, seconds)
    broke = False
    try:
        declared = response.headers.get("Content-Length", "")
        if declared.isdigit() and int(declared) > limit:
            raise _unreadable(response, too_large)
        unpacker = _unpacker(response)
        deadline = time.monotonic() + seconds
        # One network read at a time and no unpacking inside it: a larger read
        # waits until it is full, and unpacking can read on until it has output,
        # so a server sending a little now and then would never let either end.
        while chunk := response.raw.read1(65536, decode_content=False):
            if unpacker is None:
                body += chunk
            else:
                try:
                    body += unpacker.decompress(chunk, limit - len(body) + 1)
                except zlib.error:
                    raise _unreadable(
                        response, "The server's reply could not be unpacked."
                    ) from None
            if len(body) > limit:
                raise _unreadable(response, too_large)
            if time.monotonic() > deadline:
                raise _unreadable(response, too_slow)
        if unpacker is not None and not unpacker.eof:
            raise _unreadable(response, "The server's reply was cut short.")
    except (
        requests.exceptions.RequestException,
        urllib3.exceptions.HTTPError,
        OSError,
        ValueError,
    ):
        # ValueError: an SSL socket that was shut down in the middle of a read.
        if not cut.is_set():
            raise
        broke = True
    finally:
        if timer:
            timer.cancel()
        response.close()
    if broke or cut.is_set():
        raise _unreadable(response, too_slow)
    return bytes(body)


def _watchdog(response: Response, seconds: float) -> tuple[threading.Timer | None, threading.Event]:
    """Cut the connection when the time limit is up, wherever a read is waiting.

    The check between reads cannot help while one read goes on: the standard
    library reads the trailer lines of a chunked body in a loop of its own, and
    a server can keep sending them. ``cut`` is set when the connection was cut.
    """
    cut = threading.Event()
    sock = getattr(getattr(response.raw, "connection", None), "sock", None)
    if sock is None:
        return None, cut

    def close_it() -> None:
        if getattr(response.raw, "connection", None) is None:
            return  # the body ended and the connection went back to the pool
        cut.set()
        shutdown = getattr(sock, "shutdown", None)  # not there over an HTTPS proxy
        with contextlib.suppress(OSError):  # it may be closed already
            if shutdown:
                shutdown(socket.SHUT_RDWR)
            else:
                sock.close()

    timer = threading.Timer(seconds, close_it)
    timer.daemon = True
    timer.start()
    return timer, cut


def _unpacker(response: Response) -> Any:
    """The decompressor for the reply's Content-Encoding, or None if it has none."""
    encoding = response.headers.get("Content-Encoding", "").strip().lower()
    if encoding in ("", "identity"):
        return None
    if encoding in ("gzip", "x-gzip"):
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if encoding == "deflate":
        return zlib.decompressobj()
    raise _unreadable(
        response, f"The server's reply uses an encoding that was not asked for ({encoding[:20]})."
    )


def _checked(response: Response) -> Response:
    """Return a successful reply that carries data, or raise."""
    status = response.status_code
    if status >= 400:
        raise _error(response)
    if status >= 300:
        location = response.headers.get("Location", "")[:200]
        raise _unreadable(
            response,
            f"The server redirected the request to '{location}'. Redirects are not "
            "followed, so that the key stays where it was sent. Check base_url.",
        )
    if "text/html" in response.headers.get("Content-Type", "").lower():
        raise _unreadable(
            response, "The server answered with a web page instead of data. Check base_url."
        )
    return response


def _json(response: Response) -> dict[str, Any]:
    """Return the JSON object a reply holds, or raise."""
    try:
        data = response.json()
    except _BAD_JSON:
        raise _unreadable(response, "The server's reply was empty or was not JSON.") from None
    if not isinstance(data, dict):
        raise _unreadable(response, "The server's reply was not a JSON object.")
    return data


def _unreadable(response: Response, message: str) -> UnexpectedResponseError:
    return UnexpectedResponseError(
        message, response.status_code, request_id=response.headers.get("x-request-id")
    )


def _error(response: Response) -> VulnRadarError:
    """Build the exception for a reply with an error status."""
    status = response.status_code
    try:
        parsed = response.json()
    except _BAD_JSON:
        parsed = None
    body: dict[str, Any] = parsed if isinstance(parsed, dict) else {}

    error = body.get("error")
    if isinstance(error, dict):
        error = error.get("message")
    message = _first_text(error, body.get("message"))
    message = message or f"The server answered with status {status}."
    code = _first_text(body.get("code"))
    request_id = _first_text(body.get("requestId"), response.headers.get("x-request-id"))
    retry_after = parse_retry_after(response.headers.get("Retry-After"))

    if status == 429:
        details = body.get("details")
        rate_limit = parse_rate_limit(
            response.headers, details if isinstance(details, dict) else {}
        )
        return RateLimitError(
            message,
            rate_limit,
            kind=rate_limit_kind(code, rate_limit, retry_after),
            code=code,
            request_id=request_id,
            retry_after=retry_after,
            body=body,
        )
    error_type = ServerError if status >= 500 else _ERROR_BY_STATUS.get(status, VulnRadarError)
    return error_type(
        message,
        status,
        code=code,
        request_id=request_id,
        retry_after=retry_after,
        body=body,
    )


def _first_text(*values: object) -> str | None:
    return next((value for value in values if isinstance(value, str) and value.strip()), None)
