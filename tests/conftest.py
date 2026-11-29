from __future__ import annotations

import socket
from collections.abc import Iterator
from typing import Any, NoReturn

import pytest

from tests.fake import FakeTransport
from vulnradar import VulnRadar

# A made-up address, so these tests do not depend on which API version is current.
BASE_URL = "https://api.example.test/api/vtest"


@pytest.fixture(scope="session", autouse=True)
def block_network(request: pytest.FixtureRequest) -> Iterator[None]:
    """Fail anything that reaches for the network, unless live tests were selected.

    It covers the whole session, so fixtures of any scope are blocked too.
    """
    if any(item.get_closest_marker("live") for item in request.session.items):
        yield
        return

    def refuse(*args: Any, **kwargs: Any) -> NoReturn:
        raise RuntimeError("an offline test tried to open a network connection")

    with pytest.MonkeyPatch.context() as patch:
        for method in ("connect", "connect_ex", "sendto"):
            patch.setattr(socket.socket, method, refuse)
        patch.setattr(socket, "getaddrinfo", refuse)
        yield


@pytest.fixture
def transport() -> FakeTransport:
    return FakeTransport()


@pytest.fixture
def client(transport: FakeTransport) -> VulnRadar:
    sdk = VulnRadar(api_key="test-key", base_url=BASE_URL, retries=2)
    sdk._config.retry_backoff = 0
    sdk._http._session.trust_env = False
    sdk._http._session.mount("https://", transport)
    return sdk
