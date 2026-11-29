"""How requests travel: what is refused, what is retried and what is sent."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
import requests

import vulnradar
from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import (
    NetworkError,
    RequestTimeoutError,
    ServerError,
    UnexpectedResponseError,
    VulnRadar,
    VulnRadarError,
)


@pytest.fixture
def sleeps(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    waited: list[float] = []
    monkeypatch.setattr(time, "sleep", waited.append)
    return waited


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirects_are_refused_and_not_followed(
    client: VulnRadar, transport: FakeTransport, status: int
) -> None:
    transport.reply(status, headers={"Location": "https://elsewhere.example.test/login"})

    with pytest.raises(UnexpectedResponseError) as caught:
        client.history.list()

    assert caught.value.status_code == status
    assert "elsewhere.example.test" in caught.value.message
    assert len(transport.sent) == 1


@pytest.mark.parametrize(
    ("status", "raw", "content_type"),
    [
        (200, b"<!doctype html>", "text/html; charset=utf-8"),
        (200, b"", "application/json"),
        (204, b"", "application/json"),
        (200, b"<<not json>>", "application/json"),
        (200, b"[1, 2]", "application/json"),
        (200, b'"text"', "application/json"),
    ],
)
def test_a_success_reply_that_is_not_a_json_object_is_an_error(
    client: VulnRadar, transport: FakeTransport, status: int, raw: bytes, content_type: str
) -> None:
    transport.reply(status, raw=raw, content_type=content_type)

    with pytest.raises(UnexpectedResponseError):
        client.history.list()

    assert len(transport.sent) == 1


@pytest.mark.parametrize(
    "failure",
    [requests.exceptions.ReadTimeout(), requests.exceptions.ConnectionError()],
)
def test_a_scan_is_never_sent_twice(
    client: VulnRadar, transport: FakeTransport, failure: Exception
) -> None:
    transport.fail(failure)

    with pytest.raises(NetworkError):
        client.scan("https://example.com")

    assert len(transport.sent) == 1


@pytest.mark.parametrize("status", [500, 502, 503, 504])
def test_writes_are_not_retried_after_a_server_error(
    client: VulnRadar, transport: FakeTransport, status: int
) -> None:
    transport.reply(status, {"error": "busy"})

    with pytest.raises(ServerError):
        client.scan("https://example.com")
    with pytest.raises(ServerError):
        client.history.delete(1)

    assert len(transport.sent) == 2


@pytest.mark.parametrize(("retries", "attempts"), [(0, 1), (1, 2), (3, 4)])
def test_retries_counts_the_attempts_after_the_first(
    transport: FakeTransport, sleeps: list[float], retries: int, attempts: int
) -> None:
    sdk = VulnRadar(api_key="test-key", base_url=BASE_URL, retries=retries)
    sdk._http._session.mount("https://", transport)
    transport.reply(502, {"error": "bad gateway"})

    with pytest.raises(ServerError):
        sdk.history.list()

    assert len(transport.sent) == attempts
    assert len(sleeps) == attempts - 1


def test_a_short_retry_after_is_honoured(
    client: VulnRadar, transport: FakeTransport, sleeps: list[float]
) -> None:
    transport.reply(503, {"error": "busy"}, headers={"Retry-After": "7"})
    transport.reply(200, {"scans": []})

    client.history.list()

    assert sleeps == [7.0]


def test_a_long_retry_after_is_left_to_the_caller(
    client: VulnRadar, transport: FakeTransport, sleeps: list[float]
) -> None:
    transport.reply(503, {"error": "paused", "paused": True}, headers={"Retry-After": "300"})

    with pytest.raises(ServerError) as caught:
        client.history.list()

    assert caught.value.retry_after == 300
    assert caught.value.body["paused"] is True
    assert len(transport.sent) == 1
    assert sleeps == []


def test_a_timeout_is_told_apart_from_other_network_failures(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.fail(requests.exceptions.ConnectTimeout())

    with pytest.raises(RequestTimeoutError):
        client.scan("https://example.com")


@pytest.mark.parametrize(
    "failure",
    [
        requests.exceptions.TooManyRedirects(),
        requests.exceptions.ChunkedEncodingError(),
        requests.exceptions.ContentDecodingError(),
        requests.exceptions.SSLError(),
    ],
)
def test_every_requests_failure_becomes_an_sdk_error(
    client: VulnRadar, transport: FakeTransport, failure: Exception
) -> None:
    transport.fail(failure)

    with pytest.raises(VulnRadarError):
        client.history.list()


def test_requests_identify_the_sdk(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"scans": []})

    client.history.list()

    headers = transport.sent[0].headers
    assert headers["User-Agent"].startswith(f"vulnradar-python/{vulnradar.__version__}")
    assert headers["x-vulnradar-client"] == f"python-sdk/{vulnradar.__version__}"
    assert headers["Accept"] == "application/json"
    assert "Content-Type" not in headers
    assert "Origin" not in headers
    assert "Referer" not in headers


def test_a_netrc_entry_cannot_replace_the_key(
    transport: FakeTransport, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    netrc = tmp_path / "netrc"
    netrc.write_text("machine api.example.test login someone password other\n", encoding="utf-8")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))
    sdk = VulnRadar(api_key="test-key", base_url=BASE_URL)
    sdk._http._session.mount("https://", transport)
    transport.reply(body={"scans": []})

    sdk.history.list()

    assert transport.sent[0].headers["Authorization"] == "Bearer test-key"


@pytest.mark.parametrize("scan_id", ["../keys", "1/delete", "1?x=2", "", ".", ".."])
def test_a_scan_id_cannot_change_the_address(
    client: VulnRadar, transport: FakeTransport, scan_id: str
) -> None:
    with pytest.raises(ValueError, match="scan id"):
        client.history.get(scan_id)
    with pytest.raises(ValueError, match="scan id"):
        client.history.delete(scan_id)

    assert transport.sent == []


def test_a_text_scan_id_is_accepted(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"success": True})

    client.history.delete("0123456789abcdef0123456789abcdef")

    assert transport.sent[0].url == f"{BASE_URL}/history/0123456789abcdef0123456789abcdef"


@pytest.mark.parametrize(
    "failure", [requests.exceptions.ConnectionError(), requests.exceptions.ReadTimeout()]
)
def test_a_network_error_does_not_carry_the_request_and_its_key(
    client: VulnRadar, transport: FakeTransport, failure: Exception
) -> None:
    transport.fail(failure)

    with pytest.raises(NetworkError) as caught:
        client.history.list()

    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert type(failure).__name__ in caught.value.message


@pytest.mark.parametrize("status", [200, 400, 500])
def test_a_deeply_nested_reply_raises_an_sdk_error(
    client: VulnRadar, transport: FakeTransport, status: int
) -> None:
    transport.reply(status, raw=b"[" * 200_000)

    with pytest.raises(VulnRadarError):
        client.history.list()
