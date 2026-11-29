"""A stand-in for the network: records what the client sends and plays back replies."""

from __future__ import annotations

import json
from typing import Any

from requests import PreparedRequest, Response
from requests.adapters import BaseAdapter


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
        response._content = raw if raw is not None else json.dumps(body or {}).encode()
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
        outcome.url = request.url or ""
        outcome.request = request
        return outcome

    def close(self) -> None:
        pass

    def sent_json(self, index: int = -1) -> Any:
        body = self.sent[index].body
        assert body is not None, "the request had no body"
        return json.loads(body)
