"""A stand-in for the network: records what the client sends and plays back replies."""

from __future__ import annotations

import io
import json
from typing import Any

from requests import PreparedRequest, Response
from requests.adapters import BaseAdapter
from urllib3.response import HTTPResponse


class FakeTransport(BaseAdapter):
    """A requests adapter that never opens a connection.

    Replies are used in the order they were queued, and the last one repeats.
    """

    def __init__(self) -> None:
        super().__init__()
        self.sent: list[PreparedRequest] = []
        self.proxies_used: list[dict[str, str]] = []
        self.timeouts_used: list[float] = []
        self._outcomes: list[Response | Exception] = []
        self._bodies: dict[Response, bytes] = {}

    def reply(
        self,
        status: int = 200,
        body: object = None,
        *,
        raw: bytes | None = None,
        content_type: str = "application/json",
        headers: dict[str, str] | None = None,
    ) -> None:
        response = Response()
        response.status_code = status
        data = raw if raw is not None else json.dumps(body or {}).encode()
        self._bodies[response] = data
        response.headers.update({"Content-Type": content_type, **(headers or {})})
        self._outcomes.append(response)

    def reply_stream(
        self,
        raw: Any,
        status: int = 200,
        *,
        content_type: str = "application/json",
        headers: dict[str, str] | None = None,
    ) -> None:
        """A reply whose body is read from ``raw`` as the client asks for it."""
        response = Response()
        response.status_code = status
        response.raw = raw
        response.headers.update({"Content-Type": content_type, **(headers or {})})
        self._outcomes.append(response)

    def fail(self, error: Exception) -> None:
        self._outcomes.append(error)

    def send(
        self,
        request: PreparedRequest,
        stream: bool = False,
        timeout: Any = None,
        verify: bool | str = True,
        cert: Any = None,
        proxies: Any = None,
    ) -> Response:
        self.sent.append(request)
        self.proxies_used.append(dict(proxies or {}))
        self.timeouts_used.append(timeout)
        assert self._outcomes, f"no reply queued for {request.method} {request.url}"
        outcome = self._outcomes.pop(0) if len(self._outcomes) > 1 else self._outcomes[0]
        if isinstance(outcome, Exception):
            raise outcome
        if outcome in self._bodies:  # a repeated reply is read from the start again
            outcome.raw = HTTPResponse(
                body=io.BytesIO(self._bodies[outcome]), preload_content=False
            )
        outcome.url = request.url or ""
        outcome.request = request
        return outcome

    def close(self) -> None:
        pass

    def sent_json(self, index: int = -1) -> Any:
        body = self.sent[index].body
        assert body is not None, "the request had no body"
        return json.loads(body)
