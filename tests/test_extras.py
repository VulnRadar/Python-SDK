"""Bulk and signed-in scans, subdomains, reputation, AI review, the demo scan."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
import requests

from tests import samples
from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import (
    AuthenticationError,
    Finding,
    InvalidURLError,
    RequestTimeoutError,
    Severity,
    UnexpectedResponseError,
    VulnRadar,
)

LOGIN = {"method": "form", "username": "demo", "password": "hunter2-secret"}


def sent(transport: FakeTransport) -> tuple[str, str]:
    return str(transport.sent[-1].method), str(transport.sent[-1].url).removeprefix(BASE_URL)


def test_bulk_scans_are_queued(client: VulnRadar, transport: FakeTransport) -> None:
    reply = {
        "submitted": 2,
        "queued": 1,
        "failed": 1,
        "skipped": 0,
        "results": [
            {
                "url": "https://example.com/",
                "success": True,
                "id": samples.SCAN_ID,
                "status": "pending",
            },
            {
                "url": "https://example.org/",
                "success": False,
                "error": "Not allowed.",
                "code": "forbidden",
            },
        ],
    }
    transport.reply(body=reply)

    queued = client.scans.bulk([" example.com ", "example.org"], public=False, team_ids=[3])

    assert queued == reply
    assert sent(transport) == ("POST", "/scan/bulk")
    assert transport.sent_json() == {
        "urls": ["https://example.com", "https://example.org"],
        "isPublic": False,
        "teamIds": [3],
    }


def test_the_largest_bulk_request_gets_time_to_answer(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body={"results": []})

    client.scans.bulk(["example.com"] * 250)

    assert len(transport.sent_json()["urls"]) == 250
    assert transport.timeouts_used == [330.0]


@pytest.mark.parametrize("urls", [[], "https://example.com", ["a.com"] * 251])
def test_an_impossible_bulk_request_is_not_sent(
    client: VulnRadar, transport: FakeTransport, urls: Any
) -> None:
    with pytest.raises(ValueError, match="urls"):
        client.scans.bulk(urls)
    with pytest.raises(InvalidURLError):
        client.scans.bulk(["not a url"])

    assert transport.sent == []


def signed_in(status: str, **extra: Any) -> dict[str, Any]:
    report = {"status": status, "method": "form"}
    return samples.result(authReport=report, persisted=True, **extra)


def test_a_signed_in_scan_returns_its_result_at_once(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=signed_in("authenticated"))

    result = client.scans.authenticated("https://example.com", LOGIN, scanners=["headers"])

    assert sent(transport) == ("POST", "/scan/authenticated")
    assert transport.sent_json() == {
        "url": "https://example.com",
        "auth": LOGIN,
        "scanners": ["headers"],
    }
    assert result.incomplete == []
    assert result.raw["authReport"]["status"] == "authenticated"
    assert transport.timeouts_used == [330.0]


@pytest.mark.parametrize("status", ["lost", "failed"])
def test_a_scan_that_lost_its_session_is_incomplete(
    client: VulnRadar, transport: FakeTransport, status: str
) -> None:
    transport.reply(body=signed_in(status))

    result = client.scans.authenticated("https://example.com", LOGIN)

    assert result.incomplete == ["authenticated-session"]


def test_a_signed_in_scan_is_sent_once_and_keeps_the_password_to_itself(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.fail(requests.exceptions.ReadTimeout())

    with pytest.raises(RequestTimeoutError) as caught:
        client.scans.authenticated("https://example.com", LOGIN)

    assert len(transport.sent) == 1
    assert "hunter2" not in f"{caught.value!r} {caught.value.body}"
    assert caught.value.__context__ is None


@pytest.mark.parametrize("auth", [{}, {"method": "magic"}, None])
def test_a_login_without_a_known_method_is_not_sent(
    client: VulnRadar, transport: FakeTransport, auth: Any
) -> None:
    with pytest.raises(ValueError, match="method"):
        client.scans.authenticated("https://example.com", auth)

    assert transport.sent == []


def test_findings_can_be_reviewed_by_scan(client: VulnRadar, transport: FakeTransport) -> None:
    ai = {"configured": True, "verdicts": 1, "attempted": 1}
    transport.reply(body={"findings": [samples.finding(aiVerdict="confirmed")], "ai": ai})

    findings = client.scans.verify(samples.SCAN_ID)

    assert sent(transport) == ("POST", "/scan/verify")
    assert transport.sent_json() == {"scanId": samples.SCAN_ID}
    assert findings[0].raw["aiVerdict"] == "confirmed"


def test_a_review_that_judged_nothing_is_an_error_despite_older_verdicts(
    client: VulnRadar, transport: FakeTransport
) -> None:
    ai = {"configured": True, "verdicts": 0, "attempted": 1}
    transport.reply(body={"findings": [samples.finding(aiVerdict="confirmed")], "ai": ai})

    with pytest.raises(UnexpectedResponseError, match="no AI verdicts"):
        client.scans.verify(samples.SCAN_ID)


def test_findings_can_be_reviewed_on_their_own(client: VulnRadar, transport: FakeTransport) -> None:
    finding = Finding.from_dict(samples.finding())
    transport.reply(body={"findings": [samples.finding("low", aiVerdict="possible_fp")]})

    reviewed = client.scans.verify_batch("https://example.com", [finding])

    assert transport.sent_json() == {"url": "https://example.com", "findings": [finding.raw]}
    assert reviewed[0].severity is Severity.LOW


@pytest.mark.parametrize("count", [0, 51])
def test_a_review_of_none_or_too_many_findings_is_not_sent(
    client: VulnRadar, transport: FakeTransport, count: int
) -> None:
    findings = [Finding.from_dict(samples.finding())] * count

    with pytest.raises(ValueError, match="findings"):
        client.scans.verify_batch("https://example.com", findings)

    assert transport.sent == []


@pytest.mark.parametrize(("regenerate", "query"), [(False, ""), (True, "?regenerate=true")])
def test_a_scan_can_be_summarised(
    client: VulnRadar, transport: FakeTransport, regenerate: bool, query: str
) -> None:
    transport.reply(body={"success": True, "summary": "Two problems."})

    assert client.history.summary(samples.SCAN_ID, regenerate=regenerate) == "Two problems."
    assert sent(transport) == ("POST", f"/history/{samples.SCAN_ID}/summary{query}")


def test_subdomains_and_their_progress(client: VulnRadar, transport: FakeTransport) -> None:
    found = {"domain": "example.com", "subdomains": [], "total": 0}
    transport.reply(body=found)
    transport.reply(body={"stage": "done", "stageIndex": 4, "stagesTotal": 4})

    assert (
        client.discovery.subdomains("https://example.com", force_refresh=True, request_id="job-1")
        == found
    )
    assert transport.sent_json(0) == {
        "url": "https://example.com",
        "forceRefresh": True,
        "requestId": "job-1",
    }
    assert client.discovery.subdomain_progress("job-1")["stage"] == "done"
    assert sent(transport) == ("GET", "/scan/discover/progress/job-1")


@pytest.mark.parametrize(
    ("url", "query"),
    [
        (None, "?host=example.com"),
        ("https://example.com/a", "?host=example.com&url=https%3A%2F%2Fexample.com%2Fa"),
    ],
)
def test_reputation(
    client: VulnRadar, transport: FakeTransport, url: str | None, query: str
) -> None:
    transport.reply(body={"known": False, "host": "example.com"})

    assert client.reputation("example.com", url=url)["known"] is False
    assert sent(transport) == ("GET", f"/scan/reputation{query}")


def test_the_demo_scan(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.result() | {"remaining": 4, "limit": 5})

    result = client.demo_scan("example.com")

    assert sent(transport) == ("POST", "/demo-scan")
    assert (result.summary.high, result.raw["remaining"]) == (1, 4)


CALLS: dict[str, Callable[[VulnRadar], object]] = {
    "bulk": lambda sdk: sdk.scans.bulk(["example.com"]),
    "authenticated": lambda sdk: sdk.scans.authenticated("example.com", LOGIN),
    "verify": lambda sdk: sdk.scans.verify(samples.SCAN_ID),
    "verify batch": lambda sdk: sdk.scans.verify_batch(
        "example.com", [Finding.from_dict(samples.finding())]
    ),
    "summary": lambda sdk: sdk.history.summary(samples.SCAN_ID),
    "subdomains": lambda sdk: sdk.discovery.subdomains("https://example.com"),
    "progress": lambda sdk: sdk.discovery.subdomain_progress("a"),
    "reputation": lambda sdk: sdk.reputation("example.com"),
    "demo": lambda sdk: sdk.demo_scan("example.com"),
}


@pytest.mark.parametrize("call", CALLS.values(), ids=CALLS.keys())
def test_an_empty_reply_is_never_a_result(
    client: VulnRadar, transport: FakeTransport, call: Callable[[VulnRadar], object]
) -> None:
    transport.reply(body={})

    with pytest.raises(UnexpectedResponseError):
        call(client)


@pytest.mark.parametrize(
    "call",
    [
        lambda sdk: sdk.scans.authenticated("example.com", LOGIN),
        lambda sdk: sdk.discovery.subdomains("example.com"),
        lambda sdk: sdk.discover_urls("example.com"),
        lambda sdk: sdk.demo_scan("example.com"),
    ],
)
def test_a_scheme_is_added_where_the_server_needs_one(
    client: VulnRadar, transport: FakeTransport, call: Callable[[VulnRadar], object]
) -> None:
    transport.reply(401, {"error": "stop here", "code": "unauthorized", "requestId": "req-1"})

    with pytest.raises(AuthenticationError):
        call(client)

    assert transport.sent_json()["url"] == "https://example.com"


def test_a_progress_id_cannot_change_the_address(
    client: VulnRadar, transport: FakeTransport
) -> None:
    with pytest.raises(ValueError, match="request id"):
        client.discovery.subdomain_progress("../keys")

    assert transport.sent == []


@pytest.mark.parametrize("call", ["verify", "verify batch"])
@pytest.mark.parametrize("extra", [{}, {"ai": {"configured": False, "verdicts": 0}}])
def test_a_review_that_never_ran_is_not_a_pass(
    client: VulnRadar, transport: FakeTransport, call: str, extra: dict[str, object]
) -> None:
    transport.reply(body={"success": True, "findings": [samples.finding()], **extra})

    with pytest.raises(UnexpectedResponseError, match="no AI verdicts"):
        CALLS[call](client)


def test_a_scan_with_nothing_to_review(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"success": True, "findings": []})

    assert client.scans.verify(samples.SCAN_ID) == []


@pytest.mark.parametrize("scan_id", [4711, "4711", "../keys"])
def test_a_review_of_a_scan_that_is_not_a_hex_id_is_not_sent(
    client: VulnRadar, transport: FakeTransport, scan_id: Any
) -> None:
    with pytest.raises(ValueError, match="scan id"):
        client.scans.verify(scan_id)

    assert transport.sent == []
