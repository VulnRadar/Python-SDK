"""Badges, schedules, domains, share links and tags."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from tests import samples
from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import Badge, Domain, Schedule, ShareLink, UnexpectedResponseError, VulnRadar

TOKEN = "ab" * 32
SCAN = f"/history/{samples.SCAN_ID}"


def sent(transport: FakeTransport) -> tuple[str, str]:
    request = transport.sent[-1]
    return str(request.method), str(request.url).removeprefix(BASE_URL)


def day(number: int) -> datetime:
    return datetime(2027, 1, number, tzinfo=UTC)


def sent_day(number: int) -> str:
    return f"2027-01-{number:02}T00:00:00.000Z"


# Every value differs from the others and from what a missing field would give.
def test_every_field_of_a_schedule_is_read() -> None:
    data = samples.schedule(
        id=31,
        active=True,
        frequency="monthly",
        preferredHourUtc=21,
        preferredDayOfWeek=5,
        preferredDayOfMonth=17,
        isPublic=True,
        mode="deep",
        scanners=["headers", "dns"],
        lastRunAt=sent_day(1),
        nextRunAt=sent_day(2),
        lastOutcome="failed",
        lastOutcomeReason="No answer.",
        createdAt=sent_day(3),
    )

    assert Schedule.from_dict(data) == Schedule(
        id=31,
        url="https://example.com",
        active=True,
        frequency="monthly",
        hour_utc=21,
        day_of_week=5,
        day_of_month=17,
        is_public=True,
        mode="deep",
        scanners=["headers", "dns"],
        port_scan=False,
        capture_screenshot=False,
        keep_latest_only=False,
        ai_review=False,
        owned=True,
        last_run_at=day(1),
        next_run_at=day(2),
        last_outcome="failed",
        last_outcome_reason="No answer.",
        created_at=day(3),
        raw=data,
    )


@pytest.mark.parametrize(
    ("key", "name"),
    [
        ("active", "active"),
        ("isPublic", "is_public"),
        ("portScan", "port_scan"),
        ("captureScreenshot", "capture_screenshot"),
        ("keepLatestOnly", "keep_latest_only"),
        ("aiReview", "ai_review"),
        ("owned", "owned"),
    ],
)
def test_each_switch_of_a_schedule_is_its_own(key: str, name: str) -> None:
    keys = ("active", "isPublic", "portScan", "captureScreenshot", "keepLatestOnly", "aiReview")
    off: dict[str, Any] = dict.fromkeys((*keys, "owned"), False)

    schedule = Schedule.from_dict(samples.schedule(**(off | {key: True})))

    switches = {
        "active": schedule.active,
        "is_public": schedule.is_public,
        "port_scan": schedule.port_scan,
        "capture_screenshot": schedule.capture_screenshot,
        "keep_latest_only": schedule.keep_latest_only,
        "ai_review": schedule.ai_review,
        "owned": schedule.owned,
    }
    assert [switch for switch, on in switches.items() if on] == [name]


def test_a_server_that_ignores_ai_review_does_not_look_like_one_that_turned_it_off() -> None:
    data = samples.schedule()
    del data["aiReview"]

    assert Schedule.from_dict(data).ai_review is None


def test_every_field_of_a_domain_is_read() -> None:
    data = samples.domain(
        status="reverify_failed",
        verifiedAt=sent_day(1),
        lastCheckedAt=sent_day(2),
        lastCheckError="Not found.",
        createdAt=sent_day(3),
    )

    assert Domain.from_dict(data) == Domain(
        id=7,
        domain="example.com",
        status="reverify_failed",
        owned=True,
        usable_for_scanning=False,
        record_name="_vulnradar.example.com",
        record_value="vulnradar-verify=abc",
        verified_at=day(1),
        last_checked_at=day(2),
        last_check_error="Not found.",
        created_at=day(3),
        raw=data,
    )


def test_every_field_of_a_badge_is_read() -> None:
    data = samples.badge(scope="global", createdAt=sent_day(1))

    assert Badge.from_dict(data) == Badge(
        token=TOKEN,
        url="https://example.com/",
        scope="global",
        options=data["options"],
        preset="custom",
        image_url="https://example.test/badge.svg",
        report_url="https://example.test/shared/abab",
        created_at=day(1),
        raw=data,
    )


def test_every_field_of_a_share_link_is_read() -> None:
    data = samples.share_link(expiresAt=sent_day(1), publiclyListed=True)

    assert ShareLink.from_dict(data) == ShareLink(
        url="https://example.test/shared/abab",
        token="abab",
        expires_at=day(1),
        publicly_listed=True,
    )


def test_badges_are_listed(client: VulnRadar, transport: FakeTransport) -> None:
    old = samples.badge(options=None, preset=None)
    transport.reply(body={"badges": [samples.badge(), old], "limit": 200, "truncated": True})

    page = client.badges.list()

    assert sent(transport) == ("GET", "/badges")
    assert (page.limit, page.truncated) == (200, True)
    assert page.badges[0].options is not None
    assert (page.badges[1].options, page.badges[1].preset) == (None, None)


def test_a_badge_is_made_for_a_site(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(201, samples.badge())

    badge = client.badges.create("example.com")

    assert sent(transport) == ("POST", "/badges")
    assert transport.sent_json() == {"url": "https://example.com"}
    assert (badge.token, badge.image_url) == (TOKEN, "https://example.test/badge.svg")


def test_the_scope_of_a_badge_is_changed(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.badge(scope="global"))

    assert client.badges.set_scope(TOKEN, "global").scope == "global"

    assert sent(transport) == ("PATCH", f"/badges/{TOKEN}")
    assert transport.sent_json() == {"scope": "global"}


# None is a request of its own: back to the original look.
@pytest.mark.parametrize("look", [samples.badge()["options"], None])
def test_the_look_of_a_badge_is_changed(
    client: VulnRadar, transport: FakeTransport, look: dict[str, Any] | None
) -> None:
    transport.reply(body=samples.badge(options=look))

    assert client.badges.set_options(TOKEN, look).options == look

    assert transport.sent_json() == {"options": look}


def test_a_badge_is_turned_off(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"success": True, "message": "Badge turned off."})

    client.badges.revoke(TOKEN)

    assert sent(transport) == ("DELETE", f"/badges/{TOKEN}")


def test_schedules_are_listed(client: VulnRadar, transport: FakeTransport) -> None:
    shared = samples.schedule(id=13, owned=False, scanners=["headers"])
    transport.reply(body={"schedules": [samples.schedule(), shared]})

    mine, theirs = client.schedules.list()

    assert sent(transport) == ("GET", "/schedules")
    assert (mine.id, mine.scanners, mine.day_of_week, mine.last_run_at) == (12, None, 0, None)
    assert mine.next_run_at is not None
    assert (theirs.owned, theirs.scanners) == (False, ["headers"])


def test_a_schedule_is_made_with_its_options(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(201, samples.schedule())

    client.schedules.create(
        "example.com",
        frequency="6hourly",
        hour_utc=0,
        day_of_week=6,
        day_of_month=28,
        public=False,
        mode="deep",
        scanners=["headers"],
        port_scan=True,
        capture_screenshot=True,
        keep_latest_only=False,
        ai_review=True,
    )

    assert sent(transport) == ("POST", "/schedules")
    assert transport.sent_json() == {
        "url": "https://example.com",
        "frequency": "6hourly",
        "preferredHourUtc": 0,
        "preferredDayOfWeek": 6,
        "preferredDayOfMonth": 28,
        "isPublic": False,
        "mode": "deep",
        "scanners": ["headers"],
        "portScan": True,
        "captureScreenshot": True,
        "keepLatestOnly": False,
        "aiReview": True,
    }


@pytest.mark.parametrize(
    ("changes", "body"),
    [
        ({"active": False}, {"active": False}),
        ({"scanners": None}, {"scanners": None}),
        (
            {"url": "example.org", "hour_utc": 5},
            {"url": "https://example.org", "preferredHourUtc": 5},
        ),
    ],
)
def test_only_what_changes_about_a_schedule_is_sent(
    client: VulnRadar, transport: FakeTransport, changes: Any, body: dict[str, object]
) -> None:
    transport.reply(body=samples.schedule())

    client.schedules.update(12, **changes)

    assert sent(transport) == ("PATCH", "/schedules/12")
    assert transport.sent_json() == body


# The server would quietly pick a value of its own instead of refusing these.
@pytest.mark.parametrize(
    "options",
    [
        {"frequency": "biweekly"},
        {"hour_utc": 24},
        {"hour_utc": True},
        {"day_of_week": 7},
        {"day_of_month": 0},
        {"day_of_month": 29},
        {"public": None},
        {"scanners": []},
        {"scanners": ["nonsense"]},
    ],
)
def test_a_wrong_schedule_option_is_not_sent(
    client: VulnRadar, transport: FakeTransport, options: Any
) -> None:
    with pytest.raises(ValueError, match=next(iter(options)).removesuffix("s")):
        client.schedules.create("example.com", **options)
    with pytest.raises(ValueError, match=next(iter(options)).removesuffix("s")):
        client.schedules.update(12, **options)

    assert transport.sent == []


def test_an_unknown_option_or_an_empty_change_is_not_sent(
    client: VulnRadar, transport: FakeTransport
) -> None:
    wrong: Any = {"hour": 3}
    with pytest.raises(TypeError, match="hour"):
        client.schedules.create("example.com", **wrong)
    with pytest.raises(TypeError, match="hour"):
        client.history.share(samples.SCAN_ID, **wrong)
    with pytest.raises(ValueError, match="Nothing to change"):
        client.schedules.update(12)

    assert transport.sent == []


def test_a_schedule_is_deleted(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"success": True, "message": "Schedule deleted."})

    client.schedules.delete(12)

    assert sent(transport) == ("DELETE", "/schedules/12")


def test_a_domain_is_added(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(201, samples.domain())

    domain = client.domains.add("example.com")

    assert sent(transport) == ("POST", "/domains")
    assert transport.sent_json() == {"domain": "example.com"}
    assert (domain.record_name, domain.record_value) == (
        "_vulnradar.example.com",
        "vulnradar-verify=abc",
    )


def test_a_missing_record_is_an_answer(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(
        body={"verified": False, "status": "reverify_failed", "error": "No TXT record."}
    )

    check = client.domains.verify(7)

    assert sent(transport) == ("POST", "/domains/7/verify")
    assert (check.verified, check.error) == (False, "No TXT record.")


def test_domains_are_listed(client: VulnRadar, transport: FakeTransport) -> None:
    ready = samples.domain(status="verified", verificationRecordValue=None, usableForScanning=True)
    transport.reply(body={"domains": [ready]})

    listed = client.domains.list()

    assert sent(transport) == ("GET", "/domains")
    assert (listed[0].usable_for_scanning, listed[0].record_value) == (True, None)


@pytest.mark.parametrize(
    ("options", "body"),
    [
        # Nothing said about the expiry, so that an existing link keeps its own.
        ({}, {}),
        ({"expires_in_days": None}, {"expiresInDays": None}),
        (
            {"expires_in_days": 7, "publicly_listed": False},
            {"expiresInDays": 7, "publiclyListed": False},
        ),
    ],
)
def test_a_scan_is_shared(
    client: VulnRadar, transport: FakeTransport, options: Any, body: dict[str, object]
) -> None:
    transport.reply(body=samples.share_link(expiresAt="2027-01-01T00:00:00.000Z"))

    link = client.history.share(samples.SCAN_ID, **options)

    assert sent(transport) == ("POST", f"{SCAN}/share")
    assert transport.sent_json() == body
    assert link.expires_at == datetime(2027, 1, 1, tzinfo=UTC)


def test_a_link_can_last_for_ever(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.share_link())

    assert client.history.share(samples.SCAN_ID).expires_at is None


def test_a_share_link_is_removed(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"success": True, "message": "Share link removed."})

    client.history.unshare(samples.SCAN_ID)

    assert sent(transport) == ("DELETE", f"{SCAN}/share")


@pytest.mark.parametrize("expires", ["soon", 7])
def test_an_unreadable_expiry_is_not_a_link_that_never_expires(
    client: VulnRadar, transport: FakeTransport, expires: object
) -> None:
    transport.reply(body=samples.share_link(expiresAt=expires))

    with pytest.raises(UnexpectedResponseError):
        client.history.share(samples.SCAN_ID)


def test_a_tag_is_added(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"tags": [{"tag": "WordPress", "source": "auto"}]})

    assert client.history.add_tag(samples.SCAN_ID, "wordpress") == ["WordPress"]

    assert sent(transport) == ("POST", f"{SCAN}/tags")
    assert transport.sent_json() == {"tag": "wordpress"}


def test_a_tag_is_removed(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"tags": []})

    assert client.history.remove_tag(samples.SCAN_ID, " a/b c?d#e ") == []

    assert sent(transport) == ("DELETE", f"{SCAN}/tags/a%2Fb%20c%3Fd%23e")


# "tags/.." is the address of the scan, so removing that tag would delete it.
@pytest.mark.parametrize("tag", ["", " ", ".", "..", " .. ", "../..", "a/../..", "a\\..\\.."])
def test_a_tag_cannot_lead_to_another_address(
    client: VulnRadar, transport: FakeTransport, tag: str
) -> None:
    with pytest.raises(ValueError, match="tag"):
        client.history.remove_tag(samples.SCAN_ID, tag)

    assert transport.sent == []


@pytest.mark.parametrize("wrong", ["../history", "12", 0, -1, True])
def test_an_id_cannot_lead_to_another_address(
    client: VulnRadar, transport: FakeTransport, wrong: Any
) -> None:
    calls: list[Callable[[], object]] = [
        lambda: client.schedules.delete(wrong),
        lambda: client.schedules.update(wrong, active=False),
        lambda: client.domains.verify(wrong),
        lambda: client.badges.revoke(f"../{wrong}"),
        lambda: client.webhooks.update(wrong, active=False),
        lambda: client.webhooks.delete(wrong),
        lambda: client.webhooks.deliveries(wrong),
        lambda: client.history.compare(samples.SCAN_ID, wrong),
    ]
    for call in calls:
        with pytest.raises(ValueError, match="Not a valid"):
            call()

    assert transport.sent == []
