"""How replies that are not a success reach the caller."""

from __future__ import annotations

from datetime import UTC, datetime
from email.utils import format_datetime

import pytest
import requests

from tests import samples
from tests.fake import FakeTransport
from vulnradar import (
    AuthenticationError,
    BadRequestError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
    RateLimitKind,
    ServerError,
    UnprocessableEntityError,
    VulnRadar,
    VulnRadarError,
)


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (400, BadRequestError),
        (401, AuthenticationError),
        (402, VulnRadarError),
        (403, ForbiddenError),
        (404, NotFoundError),
        (409, VulnRadarError),
        (413, VulnRadarError),
        (418, VulnRadarError),
        (422, UnprocessableEntityError),
        (500, ServerError),
        (503, ServerError),
    ],
)
def test_status_codes_map_to_exceptions(
    client: VulnRadar,
    transport: FakeTransport,
    status: int,
    error: type[VulnRadarError],
) -> None:
    transport.reply(status, {"error": "the server said no"})

    with pytest.raises(error) as caught:
        client.history.delete(samples.SCAN_ID)

    assert type(caught.value) is error
    assert caught.value.status_code == status
    assert caught.value.message == "the server said no"
    assert str(caught.value) == "the server said no"
    assert caught.value.code is None


def test_the_code_request_id_and_body_are_kept(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(
        403,
        {"error": "Missing scope", "code": "SCOPE_MISSING", "requestId": "req-1", "extra": 5},
        headers={"x-request-id": "req-from-header"},
    )

    with pytest.raises(ForbiddenError) as caught:
        client.history.list()

    assert caught.value.code == "SCOPE_MISSING"
    assert caught.value.request_id == "req-1"
    assert caught.value.body["extra"] == 5


def test_the_header_id_is_read_but_the_older_status_code_field_is_not(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        403,
        {"error": "Blocked", "statusCode": "BLOCKED"},
        headers={"x-request-id": "req-2"},
    )

    with pytest.raises(ForbiddenError) as caught:
        client.history.list()

    assert (caught.value.code, caught.value.request_id) == (None, "req-2")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ({"error": {"message": "nested"}}, "nested"),
        ({"message": "plain"}, "plain"),
        ({}, "The server answered with status 404."),
        ({"error": 5}, "The server answered with status 404."),
    ],
)
def test_the_message_is_always_text(
    client: VulnRadar, transport: FakeTransport, body: dict[str, object], message: str
) -> None:
    transport.reply(404, body)

    with pytest.raises(NotFoundError) as caught:
        client.history.list()

    assert caught.value.message == message


def test_an_error_page_is_not_copied_into_the_message(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(404, raw=b"<!doctype html><p>nope</p>", content_type="text/html")

    with pytest.raises(NotFoundError) as caught:
        client.history.list()

    assert caught.value.message == "The server answered with status 404."
    assert caught.value.body == {}


def test_client_errors_are_not_retried(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(404, {"error": "Scan not found"})

    with pytest.raises(NotFoundError):
        client.history.get(samples.SCAN_ID)

    assert len(transport.sent) == 1


def test_a_read_is_retried_after_a_server_error(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(502, {"error": "bad gateway"})
    transport.reply(200, samples.history_page())

    assert client.history.list().scans == []
    assert len(transport.sent) == 2


@pytest.mark.parametrize(
    "failure", [requests.exceptions.ConnectionError(), requests.exceptions.ReadTimeout()]
)
def test_a_read_is_retried_after_a_network_failure(
    client: VulnRadar, transport: FakeTransport, failure: Exception
) -> None:
    transport.fail(failure)

    with pytest.raises(VulnRadarError):
        client.history.list()

    assert len(transport.sent) == 3


LIMIT_HEADERS = {
    "X-RateLimit-Limit": "25",
    "X-RateLimit-Remaining": "0",
    "X-RateLimit-Used": "25",
    "X-RateLimit-Reset": "2026-11-28T12:00:00.000Z",
    "X-RateLimit-Policy": "daily",
}


@pytest.mark.parametrize(
    ("body", "headers", "kind"),
    [
        # A reply without a code (its body was dropped, say) is guessed from the figures;
        # only the key's own budget comes with Retry-After.
        ({"error": "x"}, {**LIMIT_HEADERS, "Retry-After": "3600"}, RateLimitKind.API_QUOTA),
        ({"error": "x"}, LIMIT_HEADERS, RateLimitKind.DAILY_SCANS),
        ({"error": "x", "code": "DAILY_LIMIT"}, {}, RateLimitKind.DAILY_SCANS),
        (
            {"error": "x", "code": "CONCURRENT_SCAN_LIMIT"},
            {},
            RateLimitKind.CONCURRENT_SCANS,
        ),
        ({"error": "x", "code": "TARGET_RATE_LIMIT"}, {}, RateLimitKind.TARGET),
        ({"error": "x"}, {}, RateLimitKind.OTHER),
        # Any reply with a code is told apart by it alone.
        ({"error": "x", "code": "API_QUOTA_EXCEEDED"}, {}, RateLimitKind.API_QUOTA),
        ({"error": "x", "code": "BULK_RATE_LIMIT"}, {}, RateLimitKind.BULK),
        ({"error": "x", "code": "RATE_LIMITED"}, {"Retry-After": "9"}, RateLimitKind.OTHER),
    ],
)
def test_each_rate_limit_is_told_apart(
    client: VulnRadar,
    transport: FakeTransport,
    body: dict[str, object],
    headers: dict[str, str],
    kind: RateLimitKind,
) -> None:
    transport.reply(429, body, headers=headers)

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    assert caught.value.kind is kind
    assert len(transport.sent) == 1


def test_rate_limit_details_come_from_the_headers(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        429, {"error": "Rate limit exceeded"}, headers={**LIMIT_HEADERS, "Retry-After": "60"}
    )

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    limit = caught.value
    assert (limit.limit, limit.used, limit.remaining) == (25, 25, 0)
    assert limit.resets_at == datetime(2026, 11, 28, 12, tzinfo=UTC)
    assert limit.retry_after == 60


def test_rate_limit_details_fall_back_to_the_body(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        429,
        {
            "error": "Rate limit exceeded",
            "code": "DAILY_LIMIT",
            "requestId": "req-3",
            "details": {
                "limit": 100,
                "used": 100,
                "remaining": 0,
                "resetsAt": "2026-11-29T00:00:00Z",
            },
        },
    )

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    assert (caught.value.limit, caught.value.used) == (100, 100)
    assert caught.value.resets_at == datetime(2026, 11, 29, tzinfo=UTC)
    assert caught.value.request_id == "req-3"


def test_a_null_limit_in_the_details_means_unlimited(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        429,
        {
            "error": "Too many requests",
            "code": "RATE_LIMITED",
            "details": {"limit": None, "used": 12, "remaining": None, "resetsAt": None},
        },
    )

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    assert (caught.value.limit, caught.value.used, caught.value.remaining) == (None, 12, None)
    assert caught.value.resets_at is None


def test_retry_after_alone_is_enough(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(429, {"error": "slow down"}, headers={"Retry-After": "60"})

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    assert caught.value.retry_after == 60
    assert caught.value.rate_limit is None
    assert caught.value.resets_at is None


def test_retry_after_may_be_a_date(client: VulnRadar, transport: FakeTransport) -> None:
    past = format_datetime(datetime(2020, 1, 1, tzinfo=UTC), usegmt=True)
    transport.reply(429, {"error": "slow down"}, headers={"Retry-After": past})

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    assert caught.value.retry_after == 0


@pytest.mark.parametrize("value", ["soon", "-5", "nan", "inf", ""])
def test_a_useless_retry_after_is_ignored(
    client: VulnRadar, transport: FakeTransport, value: str
) -> None:
    transport.reply(429, {"error": "slow down"}, headers={"Retry-After": value})

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    assert caught.value.retry_after is None


def test_unreadable_limit_values_do_not_hide_the_error(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        429,
        {"error": "slow down", "details": {"used": "many"}},
        headers={
            "X-RateLimit-Limit": "unlimited",
            "X-RateLimit-Remaining": "3",
            "X-RateLimit-Reset": "later",
        },
    )

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    limit = caught.value
    assert (limit.limit, limit.used, limit.remaining, limit.resets_at) == (None, None, 3, None)


@pytest.mark.parametrize("header", ["X-RateLimit-Limit", "X-RateLimit-Reset", "Retry-After"])
def test_an_enormous_limit_header_does_not_hide_the_error(
    client: VulnRadar, transport: FakeTransport, header: str
) -> None:
    transport.reply(429, {"error": "slow down"}, headers={header: "9" * 5000})

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    assert caught.value.message == "slow down"
    assert (caught.value.limit, caught.value.resets_at, caught.value.retry_after) == (
        None,
        None,
        None,
    )
