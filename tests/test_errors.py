"""How replies that are not a success reach the caller."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
import requests

from tests.fake import FakeTransport
from vulnradar import (
    AuthenticationError,
    BadRequestError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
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
        (403, ForbiddenError),
        (404, NotFoundError),
        (422, UnprocessableEntityError),
        (418, VulnRadarError),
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
        client.history.list()

    assert type(caught.value) is error
    assert caught.value.status_code == status
    assert caught.value.message == "the server said no"


def test_client_errors_are_not_retried(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(404, {"error": "Scan not found"})

    with pytest.raises(NotFoundError):
        client.history.get(1)

    assert len(transport.sent) == 1


def test_a_read_is_retried_after_a_server_error(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(502, {"error": "bad gateway"})
    transport.reply(200, {"scans": []})

    assert client.history.list().scans == []
    assert len(transport.sent) == 2


@pytest.mark.parametrize(
    "failure", [requests.exceptions.ConnectionError(), requests.exceptions.ReadTimeout()]
)
def test_network_failures_become_sdk_errors(
    client: VulnRadar, transport: FakeTransport, failure: Exception
) -> None:
    transport.fail(failure)

    with pytest.raises(VulnRadarError):
        client.history.list()

    assert len(transport.sent) == 3


def test_a_sign_in_page_is_reported_as_an_authentication_error(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(raw=b"<!doctype html>", content_type="text/html; charset=utf-8")

    with pytest.raises(AuthenticationError):
        client.history.list()


def test_rate_limit_details_come_from_the_headers(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        429,
        {"error": "Rate limit exceeded"},
        headers={
            "X-RateLimit-Limit": "25",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": "2026-11-28T12:00:00.000Z",
        },
    )

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    limit = caught.value
    assert (limit.limit, limit.used, limit.remaining) == (25, 25, 0)
    assert limit.resets_at == datetime(2026, 11, 28, 12, tzinfo=UTC)
    assert len(transport.sent) == 1


def test_a_rate_limit_without_headers_still_raises(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(429, {"error": "slow down"})

    with pytest.raises(RateLimitError) as caught:
        client.history.list()

    assert caught.value.rate_limit is None
    assert caught.value.resets_at is None
