"""Starting scans, waiting for them and stopping them."""

from __future__ import annotations

import time
from typing import Any

import pytest
import requests

from tests import samples
from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import (
    CrawlResult,
    InvalidURLError,
    NetworkError,
    NotFoundError,
    RateLimitError,
    ScanFailedError,
    Scanner,
    ScanState,
    ScanTimeoutError,
    ServerError,
    UnexpectedResponseError,
    VulnRadar,
    VulnRadarError,
)
from vulnradar.utils.scan_id import request_id_segment, scan_id_segment


class Clock:
    """Time that passes only when someone sleeps."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    fake = Clock()
    monkeypatch.setattr(time, "monotonic", fake.monotonic)
    monkeypatch.setattr(time, "sleep", fake.sleep)
    return fake


def methods(transport: FakeTransport) -> list[str]:
    return [str(request.method) for request in transport.sent]


def test_scan_starts_a_job_and_returns_its_finished_result(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(body=samples.started())
    transport.reply(body=samples.progress("pending", 0))
    transport.reply(body=samples.progress())
    transport.reply(body=samples.completed())

    result = client.scan("https://example.com")

    assert result.id == samples.SCAN_ID
    assert result.summary.high == 1
    assert result.findings[0].title.startswith("Missing HTTP Strict")
    assert methods(transport) == ["POST", "GET", "GET", "GET"]
    assert transport.sent[1].url == f"{BASE_URL}/scan/status/{samples.SCAN_ID}"
    assert clock.sleeps == [3.0, 3.0]


def test_start_sends_only_what_was_chosen(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.started())

    job = client.scans.start("example.com")

    assert job.id == samples.SCAN_ID
    assert transport.sent_json() == {"url": "example.com"}


def test_start_sends_the_chosen_options(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.started())

    client.scans.start(
        "https://example.com",
        scanners=[Scanner.HEADERS, "ssl", "active-probes:graphql-depth"],
        public=False,
        capture_screenshot=True,
        port_scan=True,
        team_ids=[7, 8],
    )

    assert transport.sent_json() == {
        "url": "https://example.com",
        "scanners": ["headers", "ssl", "active-probes:graphql-depth"],
        "isPublic": False,
        "captureScreenshot": True,
        "portScan": True,
        "teamIds": [7, 8],
    }


@pytest.mark.parametrize(
    "probe", ["path-traversal", "sqli-boolean", "crlf-injection", "xss-parameter", "sqli-time"]
)
def test_the_newer_probes_can_be_named(
    client: VulnRadar, transport: FakeTransport, probe: str
) -> None:
    transport.reply(body=samples.started())

    client.scans.start("https://example.com", scanners=[f"active-probes:{probe}"])

    assert transport.sent_json()["scanners"] == [f"active-probes:{probe}"]


def test_a_crawl_returns_its_pages(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(body=samples.started())
    transport.reply(body=samples.crawl())

    result = client.scan_crawl(
        "https://example.com", urls=["https://example.com/login"], scanners=["headers"]
    )

    assert transport.sent[0].url == f"{BASE_URL}/scan/crawl"
    assert transport.sent_json(0) == {
        "url": "https://example.com",
        "urls": ["https://example.com/login"],
        "scanners": ["headers"],
    }
    assert isinstance(result, CrawlResult)
    assert (result.pages_discovered, result.pages_scanned, result.pages_skipped) == (4, 1, 2)
    assert result.incomplete == ["crawl-pages-not-scanned"]
    assert result.pages[0].url == "https://example.com/login"
    assert result.pages[0].summary.medium == 1
    assert result.pages_unreachable[0]["reason"] == "404"
    assert result.summary.medium == 1


@pytest.mark.parametrize(
    ("site", "page", "sent"),
    [
        ("https://example.com", "example.com/login", "https://example.com/login"),
        ("example.com", "https://EXAMPLE.com:443/a", "https://EXAMPLE.com:443/a"),
        ("http://example.com:80", "http://example.com/a", "http://example.com/a"),
        ("https://b\u00fccher.example", "https://xn--bcher-kva.example/", None),
    ],
)
def test_the_pages_of_a_crawl_are_sent_with_their_scheme(
    client: VulnRadar, transport: FakeTransport, site: str, page: str, sent: str | None
) -> None:
    transport.reply(body=samples.started())

    client.scans.start_crawl(site, urls=[page])

    assert transport.sent_json()["urls"] == [sent or page]


@pytest.mark.parametrize(
    "page",
    [
        "https://www.example.com/login",
        "http://example.com/login",
        "https://example.com:8443/login",
    ],
)
def test_a_page_the_server_would_silently_leave_out_is_refused(
    client: VulnRadar, transport: FakeTransport, page: str
) -> None:
    with pytest.raises(InvalidURLError, match="scheme, host and port"):
        client.scan_crawl("https://example.com", urls=["https://example.com/", page])

    assert transport.sent == []


def test_a_crawl_without_crawl_details_is_an_error(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(body=samples.started())
    transport.reply(body=samples.completed())

    with pytest.raises(UnexpectedResponseError) as caught:
        client.scan_crawl("https://example.com")

    assert caught.value.scan_id == samples.SCAN_ID


@pytest.mark.parametrize(
    "scanners",
    [["header"], ["headers", "Headers"], ["active-probes:nope"], [], "headers", [5]],
)
def test_an_unknown_scanner_is_refused_before_anything_is_sent(
    client: VulnRadar, transport: FakeTransport, scanners: Any
) -> None:
    with pytest.raises(ValueError, match="scanner"):
        client.scan("https://example.com", scanners=scanners)
    with pytest.raises(ValueError, match="scanner"):
        client.scan_crawl("https://example.com", scanners=scanners)

    assert transport.sent == []


def test_every_listed_scanner_is_accepted(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.started())

    client.scans.start("https://example.com", scanners=list(Scanner))

    assert len(transport.sent_json()["scanners"]) == len(Scanner) == 18


def test_a_failed_scan_raises_with_the_reason(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(body=samples.started())
    transport.reply(body=samples.failed())

    with pytest.raises(ScanFailedError) as caught:
        client.scan("https://example.com")

    error = caught.value
    assert error.scan_id == samples.SCAN_ID
    assert "The target did not answer." in error.message
    assert error.failure_kind == "target_unreachable"


def test_a_scan_still_running_at_the_deadline_is_not_cancelled(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(body=samples.progress())

    with pytest.raises(ScanTimeoutError) as caught:
        client.scans.wait(samples.SCAN_ID, timeout=10, poll_interval=4)

    assert caught.value.scan_id == samples.SCAN_ID
    assert clock.sleeps == [4, 4, 2]
    assert set(methods(transport)) == {"GET"}


def test_an_unknown_state_keeps_the_wait_going(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(body=samples.progress("queued"))
    transport.reply(body=samples.completed())

    assert client.scans.wait(samples.SCAN_ID).summary.high == 1


def test_a_few_failed_polls_are_tolerated(transport: FakeTransport, clock: Clock) -> None:
    sdk = VulnRadar(api_key="test-key", base_url=BASE_URL, retries=0)
    sdk._http._session.mount("https://", transport)
    transport.fail(requests.exceptions.ConnectionError())
    transport.reply(502, {"error": "bad gateway"})
    transport.reply(429, {"error": "slow down"}, headers={"Retry-After": "20"})
    transport.reply(body=samples.completed())

    assert sdk.scans.wait(samples.SCAN_ID).summary.high == 1
    assert clock.sleeps == [3.0, 3.0, 20.0]


@pytest.mark.parametrize(("status", "error"), [(502, ServerError), (None, NetworkError)])
def test_polls_that_keep_failing_end_the_wait_with_the_scan_id(
    transport: FakeTransport,
    clock: Clock,
    status: int | None,
    error: type[VulnRadarError],
) -> None:
    sdk = VulnRadar(api_key="test-key", base_url=BASE_URL, retries=0)
    sdk._http._session.mount("https://", transport)
    if status is None:
        transport.fail(requests.exceptions.ConnectionError())
    else:
        transport.reply(status, {"error": "bad gateway"})

    with pytest.raises(error) as caught:
        sdk.scans.wait(samples.SCAN_ID)

    assert caught.value.scan_id == samples.SCAN_ID
    assert len(transport.sent) == 5


def test_a_wait_longer_than_the_deadline_is_reported_at_once(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(429, {"error": "slow down"}, headers={"Retry-After": "600"})

    with pytest.raises(RateLimitError) as caught:
        client.scans.wait(samples.SCAN_ID, timeout=60)

    assert caught.value.scan_id == samples.SCAN_ID
    assert clock.sleeps == []


def test_a_poll_the_server_refuses_ends_the_wait(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(404, {"error": "Scan not found"})

    with pytest.raises(NotFoundError) as caught:
        client.scans.wait(samples.SCAN_ID)

    assert caught.value.scan_id == samples.SCAN_ID
    assert len(transport.sent) == 1


@pytest.mark.parametrize(
    "body",
    [
        {"status": "completed"},
        {"status": "completed", "result": None},
        {"status": "completed", "result": {"url": "https://example.com"}},
        {"status": "completed", "result": {"findings": [], "summary": {}}},
        {"status": None},
    ],
)
def test_a_completed_scan_without_a_result_is_never_clean(
    client: VulnRadar, transport: FakeTransport, clock: Clock, body: dict[str, object]
) -> None:
    transport.reply(body=body)

    with pytest.raises(UnexpectedResponseError) as caught:
        client.scans.wait(samples.SCAN_ID)

    assert caught.value.scan_id == samples.SCAN_ID


@pytest.mark.parametrize(("timeout", "poll_interval"), [(0, 1), (-1, 1), (10, 0), (10, -1)])
def test_impossible_waiting_settings_are_refused(
    client: VulnRadar, transport: FakeTransport, timeout: float, poll_interval: float
) -> None:
    with pytest.raises(ValueError, match="greater than zero"):
        client.scans.wait(samples.SCAN_ID, timeout=timeout, poll_interval=poll_interval)

    assert transport.sent == []


@pytest.mark.parametrize("method", ["scan", "scan_crawl"])
def test_an_impossible_timeout_starts_no_scan(
    client: VulnRadar, transport: FakeTransport, method: str
) -> None:
    with pytest.raises(ValueError, match="greater than zero"):
        getattr(client, method)("https://example.com", timeout=0)

    assert transport.sent == []


def test_an_unknown_option_starts_no_scan(client: VulnRadar, transport: FakeTransport) -> None:
    with pytest.raises(TypeError, match="verbose"):
        client.scans.start("https://example.com", verbose=True)  # type: ignore[call-arg]

    assert transport.sent == []


def test_status_reports_progress(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.progress())

    status = client.scans.status(samples.SCAN_ID)

    assert status.state == ScanState.RUNNING
    assert not status.finished
    assert (status.categories_completed, status.categories_total) == (3, 17)
    assert status.current_category == "headers"
    assert status.elapsed_ms == 1200
    assert status.partial_findings[0]["title"] == "Missing HSTS"
    assert status.result is None


def test_cancel_stops_a_scan(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"id": samples.SCAN_ID, "status": "failed", "failureKind": "cancelled"})

    client.scans.cancel(samples.SCAN_ID)

    assert (methods(transport), transport.sent[0].url) == (
        ["DELETE"],
        f"{BASE_URL}/scan/status/{samples.SCAN_ID}",
    )


@pytest.mark.parametrize(
    "body",
    [
        {"id": samples.SCAN_ID, "status": "failed"},
        {"id": samples.SCAN_ID, "status": "failed", "failureKind": "target_unreachable"},
        {"id": samples.SCAN_ID, "status": "completed", "failureKind": "cancelled"},
        {"status": "failed", "cancelled": True},
        {},
    ],
)
def test_a_reply_that_is_not_a_cancellation_is_an_error(
    client: VulnRadar, transport: FakeTransport, body: dict[str, object]
) -> None:
    transport.reply(body=body)

    with pytest.raises(UnexpectedResponseError):
        client.scans.cancel(samples.SCAN_ID)


def test_cancelling_a_finished_scan_raises(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(409, {"error": "This scan has already finished.", "code": "scan_finished"})

    with pytest.raises(VulnRadarError) as caught:
        client.scans.cancel(samples.SCAN_ID)

    assert caught.value.status_code == 409


@pytest.mark.parametrize(
    "scan_id",
    [
        "../" + samples.SCAN_ID,
        samples.SCAN_ID + "?x=1",
        "",
        "4711",
        samples.SCAN_ID.upper(),
        samples.SCAN_ID[:-1],
        samples.SCAN_ID + "0",
    ],
)
def test_a_scan_id_cannot_change_the_status_address(
    client: VulnRadar, transport: FakeTransport, scan_id: str
) -> None:
    for call in (client.scans.status, client.scans.wait, client.scans.cancel):
        with pytest.raises(ValueError, match="scan id"):
            call(scan_id)

    assert transport.sent == []


@pytest.mark.parametrize(
    "body",
    [{"scanId": samples.SCAN_ID}, {"id": 4711}, {"id": True}, {"id": ""}, {"status": "pending"}],
)
def test_a_start_reply_without_a_scan_id_is_an_error(
    client: VulnRadar, transport: FakeTransport, body: dict[str, object]
) -> None:
    transport.reply(body=body)

    with pytest.raises(UnexpectedResponseError):
        client.scans.start("https://example.com")


@pytest.mark.parametrize(
    "failure",
    [
        requests.exceptions.ConnectionError(),
        requests.exceptions.ReadTimeout(),
    ],
)
def test_a_poll_is_not_retried_underneath_the_wait(
    client: VulnRadar, transport: FakeTransport, clock: Clock, failure: Exception
) -> None:
    transport.fail(failure)

    with pytest.raises(NetworkError):
        client.scans.wait(samples.SCAN_ID, timeout=600)

    assert len(transport.sent) == 5


def test_a_busy_server_is_asked_once_per_poll(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(503, {"error": "paused"}, headers={"Retry-After": "30"})

    with pytest.raises(ServerError):
        client.scans.wait(samples.SCAN_ID, timeout=600)

    assert len(transport.sent) == 5
    assert clock.sleeps == [30.0, 30.0, 30.0, 30.0]


def test_a_request_is_not_given_longer_than_the_wait_has_left(
    client: VulnRadar, transport: FakeTransport, clock: Clock
) -> None:
    transport.reply(body=samples.progress())

    with pytest.raises(ScanTimeoutError):
        client.scans.wait(samples.SCAN_ID, timeout=40, poll_interval=15)

    # 40, 25 and 10 seconds were left; the last look happens at the deadline.
    assert transport.timeouts_used == [30.0, 25.0, 10.0, 1.0]


def test_asking_for_status_directly_still_retries(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(502, {"error": "bad gateway"})
    transport.reply(body=samples.progress())

    assert client.scans.status(samples.SCAN_ID).state == ScanState.RUNNING
    assert len(transport.sent) == 2


def test_a_scan_id_is_32_lowercase_hex_characters() -> None:
    assert scan_id_segment(samples.SCAN_ID) == samples.SCAN_ID
    for scan_id in ("4711", "a" * 31, "A" * 32, "g" * 32, " " + samples.SCAN_ID, 4711):
        with pytest.raises(ValueError, match="scan id"):
            scan_id_segment(scan_id)  # type: ignore[arg-type]


def test_a_request_id_of_your_own_is_checked_more_loosely() -> None:
    assert request_id_segment("req_7-A") == "req_7-A"
    for request_id in ("../x", "a b", "", "x?y=1"):
        with pytest.raises(ValueError, match="request id"):
            request_id_segment(request_id)
