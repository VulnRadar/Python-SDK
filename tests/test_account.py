"""The account, plan limits, finding types and version."""

from __future__ import annotations

import pytest

from tests import samples
from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import Severity, VulnRadar


@pytest.mark.parametrize("version", ["3.9.2", "4.0.0"])
def test_the_account_behind_the_key(
    client: VulnRadar, transport: FakeTransport, version: str
) -> None:
    transport.reply(body=samples.account(version))

    account = client.me()

    assert transport.sent[0].url == f"{BASE_URL}/auth/me"
    assert (account.user_id, account.email, account.plan) == (
        7,
        "owner@example.com",
        "pro_supporter",
    )
    assert (account.scans_private_by_default, account.bulk_scan_urls) == (True, 25)
    expected = ["scan:read", "scan:write"] if version == "4.0.0" else None
    assert account.scopes == expected
    assert (account.quota is None) == (version == "3.9.2")


def test_printing_the_account_shows_no_email(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.account())

    assert "owner@example.com" not in repr(client.me())


def test_plan_limits_are_returned_as_sent(client: VulnRadar, transport: FakeTransport) -> None:
    limits = {"free": {"dailyScans": 25}}
    transport.reply(body=limits)

    assert client.metadata.plan_limits() == limits
    assert transport.sent[0].url == f"{BASE_URL}/billing/plan-limits"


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
            "current": "3.9.2",
            "engine": "3.3.2",
            "latest": None,
            "status": "unknown",
            "release_url": "https://example.com/release",
        }
    )

    info = client.version()

    assert (info.latest, info.status, info.api) == (None, "unknown", None)
    assert info.release_url == "https://example.com/release"


def test_newer_servers_list_their_api_versions(client: VulnRadar, transport: FakeTransport) -> None:
    api = {"current": "v3", "supported": ["v3"], "deprecated": {}}
    transport.reply(body={"current": "4.0.0", "api": api})

    assert client.version().api == api


def test_a_key_without_listed_scopes_is_not_shown_as_having_none(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.account("4.0.0") | {"key": {"id": 3, "scopes": None}})

    assert client.me().scopes is None


def test_category_counts_are_numbers(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.finding_types() | {"categories": {"headers": 2, "dns": "many"}})

    assert client.metadata.finding_types().categories == {"headers": 2}
