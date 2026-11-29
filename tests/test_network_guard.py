"""The offline tests rely on the network being blocked, so that is tested too."""

from __future__ import annotations

import socket

import pytest


def test_name_lookups_are_refused() -> None:
    with pytest.raises(RuntimeError, match="offline test"):
        socket.getaddrinfo("example.com", 443)


@pytest.mark.parametrize("method", ["connect", "connect_ex"])
def test_connections_are_refused(method: str) -> None:
    with socket.socket() as sock, pytest.raises(RuntimeError, match="offline test"):
        getattr(sock, method)(("192.0.2.1", 443))
