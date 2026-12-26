"""The account, plan limits, finding types and version."""

from __future__ import annotations

import pytest

from tests import samples
from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import RateLimitError, Severity, UnexpectedResponseError, VulnRadar


def test_the_account_behind_the_key(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.account())

    account = client.me()

    assert transport.sent[0].url == f"{BASE_URL}/auth/me"
    assert (account.user_id, account.email, account.plan) == (
        7,
        "owner@example.com",
        "pro_supporter",
    )
    assert (account.scans_private_by_default, account.bulk_scan_urls) == (True, 25)
    assert account.scopes == ["scan:read", "scan:write"]
    assert account.quota == samples.quota()


def test_no_bulk_limit_and_unlimited_quota_stay_as_null(
    client: VulnRadar, transport: FakeTransport
) -> None:
    unlimited = {"limit": None, "used": 9, "remaining": None, "resetsAt": None}
    body = samples.account() | {
        "bulkScanUrls": None,
        "quota": {"scans": unlimited, "requests": None},
    }
    transport.reply(body=body)

    account = client.me()

    assert account.bulk_scan_urls is None
    assert account.quota == {"scans": unlimited, "requests": None}


def test_an_account_reply_without_a_quota_has_none(
    client: VulnRadar, transport: FakeTransport
) -> None:
    body = samples.account()
    del body["quota"]
    transport.reply(body=body)

    assert client.me().quota is None


def test_printing_the_account_shows_no_email(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.account())

    assert "owner@example.com" not in repr(client.me())


def test_plan_limits_are_listed_by_plan(client: VulnRadar, transport: FakeTransport) -> None:
    limits = {"free": {"dailyScans": 20, "teams": 0}, "business": {"dailyScans": None}}
    transport.reply(body={"plans": limits})

    assert client.metadata.plan_limits() == limits
    assert [request.url for request in transport.sent] == [f"{BASE_URL}/billing/plan-limits"]


def test_plan_limits_of_an_older_server_look_the_same(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(404, {"error": "Not here.", "code": "NOT_IN_V4", "requestId": "req-1"})
    transport.reply(body={"free": {"dailyScans": 20, "teams": 0}, "business": {"dailyScans": -1}})

    assert client.metadata.plan_limits() == {
        "free": {"dailyScans": 20, "teams": 0},
        "business": {"dailyScans": None},
    }
    assert transport.sent[1].url == "https://api.example.test/api/v3/billing/plan-limits"


def test_only_a_missing_address_is_looked_for_in_version_3(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(429, {"error": "Slow down.", "code": "RATE_LIMITED", "requestId": "req-1"})

    with pytest.raises(RateLimitError):
        client.metadata.plan_limits()

    assert len(transport.sent) == 1


@pytest.mark.parametrize("body", [{}, {"plans": []}, {"plans": {"free": 20}}])
def test_unreadable_plan_limits_are_an_error(
    client: VulnRadar, transport: FakeTransport, body: dict[str, object]
) -> None:
    transport.reply(body=body)

    with pytest.raises(UnexpectedResponseError):
        client.metadata.plan_limits()


def test_finding_types(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.finding_types())

    catalog = client.metadata.finding_types()

    assert (catalog.count, catalog.categories) == (2, {"headers": 2})
    first, second = catalog.types
    assert (first.id, first.type, first.severity) == (
        "hsts-missing",
        "header-missing",
        Severity.HIGH,
    )
    assert first.description == "No Strict-Transport-Security header."
    assert first != second
    assert len({first, second, first}) == 2


def test_extra_fields_of_a_finding_type_are_kept(
    client: VulnRadar, transport: FakeTransport
) -> None:
    body = samples.finding_types()
    body["data"][0] |= {"type": "async-probe", "idPrefix": "async-x", "severity": "new"}
    transport.reply(body=body)

    kind = client.metadata.finding_types().types[0]

    assert (kind.raw["idPrefix"], kind.severity) == ("async-x", Severity.UNKNOWN)


def test_version_without_a_known_latest_release(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        body={
            "current": "4.0.0",
            "engine": "4.0.0",
            "latest": None,
            "status": "unknown",
            "release_url": "https://example.com/release",
        }
    )

    info = client.version()

    assert (info.latest, info.status, info.api) == (None, "unknown", None)
    assert info.release_url == "https://example.com/release"


def test_the_server_lists_its_api_versions(client: VulnRadar, transport: FakeTransport) -> None:
    api = {"current": "v4", "supported": ["v3", "v4"], "deprecated": {"v3": "2027-06-30"}}
    transport.reply(body={"current": "4.0.0", "api": api})

    assert client.version().api == api


def test_a_key_without_listed_scopes_is_not_shown_as_having_none(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.account() | {"key": {"id": 3, "scopes": None}})

    assert client.me().scopes is None


def test_category_counts_are_numbers(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.finding_types() | {"categories": {"headers": 2, "dns": "many"}})

    assert client.metadata.finding_types().categories == {"headers": 2}
