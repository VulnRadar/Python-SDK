from __future__ import annotations

import socket
from typing import Any, NoReturn

import pytest

from tests.fake import FakeTransport
from vulnradar import VulnRadar

# A made-up address, so these tests do not depend on which API version is current.
BASE_URL = "https://api.example.test/api/vtest"


@pytest.fixture(autouse=True)
def block_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that reaches for the network, unless it is marked live."""
    if request.node.get_closest_marker("live"):
        return

    def refuse(*args: Any, **kwargs: Any) -> NoReturn:
        raise RuntimeError("an offline test tried to open a network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


@pytest.fixture
def transport() -> FakeTransport:
    return FakeTransport()


@pytest.fixture
def client(transport: FakeTransport) -> VulnRadar:
    sdk = VulnRadar(api_key="test-key", base_url=BASE_URL, retries=3)
    sdk._config.retry_backoff = 0
    sdk._http._session.trust_env = False
    sdk._http._session.mount("https://", transport)
    return sdk
