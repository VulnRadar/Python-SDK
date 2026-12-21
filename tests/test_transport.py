"""How requests travel: what is refused, what is retried and what is sent."""

from __future__ import annotations

import _socket
import gzip
import io
import json
import socket
import threading
import time
import zlib
from collections.abc import Callable, Iterable
from http.client import HTTPResponse as RawReply
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests
from urllib3.exceptions import DecodeError, ProtocolError, ReadTimeoutError
from urllib3.response import HTTPResponse

import vulnradar
from tests import samples
from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import (
    NetworkError,
    RequestTimeoutError,
    ServerError,
    UnexpectedResponseError,
    VulnRadar,
    VulnRadarError,
    http,
)
from vulnradar.constants import ERROR_BODY_TIME_LIMIT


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


def test_a_202_reply_is_a_success(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(202, samples.started())

    assert client.scans.start("https://example.com").id == samples.SCAN_ID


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
        client.history.delete(samples.SCAN_ID)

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


@pytest.mark.parametrize(
    "scan_id", ["../keys", "1/delete", "1?x=2", "", ".", "..", "4711", samples.SCAN_ID.upper()]
)
def test_a_scan_id_cannot_change_the_address(
    client: VulnRadar, transport: FakeTransport, scan_id: str
) -> None:
    with pytest.raises(ValueError, match="scan id"):
        client.history.get(scan_id)
    with pytest.raises(ValueError, match="scan id"):
        client.history.delete(scan_id)

    assert transport.sent == []


def test_a_scan_id_is_accepted(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"success": True})

    client.history.delete(samples.SCAN_ID)

    assert transport.sent[0].url == f"{BASE_URL}/history/{samples.SCAN_ID}"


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


class Pieces:
    """A body that arrives in pieces, like the stream of a real reply."""

    def __init__(self, chunks: Iterable[bytes], on_chunk: Callable[[], None] | None = None) -> None:
        self._chunks = iter(chunks)
        self._on_chunk = on_chunk
        self.served = 0
        self.closed = False

    def read1(self, amt: int | None = None, decode_content: bool | None = None) -> bytes:
        chunk = next(self._chunks, b"")
        self.served += len(chunk)
        if self._on_chunk:
            self._on_chunk()
        return chunk

    def close(self) -> None:
        self.closed = True

    def release_conn(self) -> None:
        pass


def gzipped(data: bytes) -> HTTPResponse:
    return HTTPResponse(body=io.BytesIO(gzip.compress(data)), preload_content=False)


def test_a_reply_that_unpacks_to_far_more_is_dropped(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http, "MAX_JSON_BYTES", 100_000)
    transport.reply_stream(
        gzipped(b"[" + b"0," * 3_000_000 + b"0]"), headers={"Content-Encoding": "gzip"}
    )

    with pytest.raises(UnexpectedResponseError, match="too large"):
        client.history.list()

    assert len(transport.sent) == 1


def test_a_packed_reply_is_unpacked(client: VulnRadar, transport: FakeTransport) -> None:
    packed = gzip.compress(json.dumps(samples.history_entry()).encode())
    transport.reply_stream(
        HTTPResponse(body=io.BytesIO(packed), preload_content=False),
        headers={"Content-Encoding": "gzip"},
    )

    assert client.history.get(samples.SCAN_ID).raw == samples.history_entry()


def test_a_deflate_reply_is_unpacked(client: VulnRadar, transport: FakeTransport) -> None:
    packed = zlib.compress(json.dumps(samples.history_entry()).encode())
    transport.reply_stream(
        HTTPResponse(body=io.BytesIO(packed), preload_content=False),
        headers={"Content-Encoding": "deflate"},
    )

    assert client.history.get(samples.SCAN_ID).raw == samples.history_entry()


def test_an_encoding_that_was_not_asked_for_is_refused(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body={}, headers={"Content-Encoding": "br"})

    with pytest.raises(UnexpectedResponseError, match="br"):
        client.history.list()


def test_a_packed_reply_that_is_cut_short_is_refused(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        raw=gzip.compress(b"{" + b" " * 500 + b"}")[:-12], headers={"Content-Encoding": "gzip"}
    )

    with pytest.raises(UnexpectedResponseError, match="cut short"):
        client.history.list()


def test_packed_pieces_that_unpack_to_nothing_do_not_stop_the_clock(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(http, "BODY_TIME_LIMIT", 5.0)
    empty_blocks = zlib.compressobj()
    pieces = [
        empty_blocks.compress(b"") + empty_blocks.flush(zlib.Z_FULL_FLUSH) for _ in range(100)
    ]
    body = Pieces(pieces, on_chunk=lambda: now.__setitem__(0, now[0] + 1.0))
    transport.reply_stream(body, headers={"Content-Encoding": "deflate"})

    with pytest.raises(UnexpectedResponseError, match="too slow"):
        client.history.list()

    assert now[0] == 106.0


def test_only_encodings_the_client_can_check_are_asked_for(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body={})
    with pytest.raises(UnexpectedResponseError):
        client.history.list()

    assert transport.sent[0].headers["Accept-Encoding"] == "gzip, deflate"


def test_a_reply_declared_too_large_is_not_read(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http, "MAX_JSON_BYTES", 1000)
    body = Pieces([b"{}"])
    transport.reply_stream(body, headers={"Content-Length": "5000"})

    with pytest.raises(UnexpectedResponseError, match="too large"):
        client.history.list()

    assert (body.served, body.closed) == (0, True)


def test_a_large_error_reply_is_dropped_too(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http, "MAX_JSON_BYTES", 1000)
    transport.reply_stream(Pieces([b"x" * 600, b"x" * 600]), status=500)

    with pytest.raises(ServerError) as caught:
        client.history.delete(samples.SCAN_ID)

    assert caught.value.status_code == 500


def test_a_large_error_reply_is_still_retried_and_still_gives_its_wait(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http, "MAX_JSON_BYTES", 1000)
    waits: list[float] = []
    monkeypatch.setattr(time, "sleep", waits.append)
    transport.reply_stream(Pieces([b"<p>" * 600]), status=503, headers={"Retry-After": "2"})
    transport.reply(body=samples.history_page())

    client.history.list()

    assert (len(transport.sent), waits) == (2, [2.0])


def test_an_error_reply_that_trickles_is_given_less_time_than_a_success(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    monkeypatch.setattr(http, "BODY_TIME_LIMIT", 300.0)
    body = Pieces([b" "] * 1000, on_chunk=lambda: now.__setitem__(0, now[0] + 1.0))
    transport.reply_stream(body, status=500)

    with pytest.raises(ServerError):
        client.history.delete(samples.SCAN_ID)

    assert body.served == ERROR_BODY_TIME_LIMIT + 1


def test_a_download_may_be_larger_than_a_json_reply(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http, "MAX_JSON_BYTES", 3000)
    monkeypatch.setattr(http, "MAX_FILE_BYTES", 5000)
    transport.reply(body=samples.history_entry())
    transport.reply_stream(Pieces([b"%PDF" + b"x" * 2000] * 2), content_type="application/pdf")

    assert len(client.history.report(samples.SCAN_ID).content) == 4008


def test_a_download_over_the_file_limit_is_dropped(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http, "MAX_FILE_BYTES", 5000)
    transport.reply(body=samples.history_entry())
    transport.reply_stream(Pieces([b"x" * 3000] * 2), content_type="application/pdf")

    with pytest.raises(UnexpectedResponseError, match="too large"):
        client.history.report(samples.SCAN_ID)


def test_a_reply_that_never_finishes_arriving_is_dropped(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(http, "BODY_TIME_LIMIT", 5.0)
    body = Pieces([b" "] * 1000, on_chunk=lambda: now.__setitem__(0, now[0] + 1.0))
    transport.reply_stream(body)

    with pytest.raises(UnexpectedResponseError, match="too slow"):
        client.history.list()

    assert (body.served, body.closed) == (6, True)


@pytest.mark.parametrize(
    "failure",
    [ProtocolError("cut off"), ReadTimeoutError(None, "", "slow"), DecodeError("bad")],  # type: ignore[arg-type]
)
def test_a_body_that_breaks_off_is_an_sdk_error(
    client: VulnRadar, transport: FakeTransport, failure: Exception
) -> None:
    def broken(*args: object, **kwargs: object) -> bytes:
        raise failure

    transport.reply_stream(SimpleNamespace(read1=broken, close=lambda: None))

    with pytest.raises(VulnRadarError) as caught:
        client.history.list()

    assert caught.value.__context__ is None


def chunked_body_with_endless_trailers(
    stop_after: float, monkeypatch: pytest.MonkeyPatch
) -> HTTPResponse:
    """A real chunked reply over a socket pair: one chunk, then trailer lines for ever.

    It ends the trailers after ``stop_after`` seconds, so a test that fails does not hang.
    """
    # Windows builds a socket pair by connecting to this computer, which the guard refuses.
    with monkeypatch.context() as unguarded:
        unguarded.setattr(socket.socket, "connect", _socket.socket.connect)
        unguarded.setattr(socket.socket, "connect_ex", _socket.socket.connect_ex)
        near, far = socket.socketpair()
    header = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n"

    def serve() -> None:
        try:
            far.sendall(header)
            end = time.monotonic() + stop_after
            while time.monotonic() < end:
                far.sendall(b"X-Pad: 1\r\n")
                time.sleep(0.02)
            far.sendall(b"\r\n")
        except OSError:
            pass
        finally:
            far.close()

    threading.Thread(target=serve, daemon=True).start()
    parsed = RawReply(near)
    parsed.begin()
    connection = SimpleNamespace(sock=near, close=near.close)
    return HTTPResponse(body=parsed, preload_content=False, connection=connection)  # type: ignore[arg-type]


def test_endless_trailers_after_a_chunked_body_do_not_hold_the_call(
    client: VulnRadar, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http, "BODY_TIME_LIMIT", 0.5)
    transport.reply_stream(chunked_body_with_endless_trailers(3.0, monkeypatch))
    started = time.monotonic()

    with pytest.raises(UnexpectedResponseError, match="too slow"):
        client.history.list()

    assert time.monotonic() - started < 2.0


class Transport:
    """What urllib3 uses over an HTTPS proxy: it cannot be shut down, only closed."""

    closed = False

    def close(self) -> None:
        self.closed = True


def test_a_connection_that_can_only_be_closed_is_closed() -> None:
    transport = Transport()
    reply = requests.Response()
    reply.raw = SimpleNamespace(connection=SimpleNamespace(sock=transport))
    timer, cut = http._watchdog(reply, 0.05)
    assert timer is not None
    timer.join(2)

    assert (cut.is_set(), transport.closed) == (True, True)


def test_a_timer_that_fires_after_the_connection_was_given_back_does_nothing() -> None:
    sock = SimpleNamespace(shutdown=lambda how: pytest.fail("a pooled connection was cut"))
    reply = requests.Response()
    reply.raw = SimpleNamespace(connection=SimpleNamespace(sock=sock))
    timer, cut = http._watchdog(reply, 0.05)
    assert timer is not None
    reply.raw.connection = None  # what urllib3 does when it returns the connection
    timer.join(2)

    assert not cut.is_set()
