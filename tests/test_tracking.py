"""Webhooks, comparisons, screenshots and what was done about a finding."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta, timezone
from typing import Any

import pytest

from tests import samples
from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import (
    BadRequestError,
    ComparedFinding,
    ComparedScan,
    CrawlResult,
    FindingTracking,
    ScanComparison,
    ScanResult,
    Severity,
    UnexpectedResponseError,
    VulnRadar,
    VulnRadarError,
    Webhook,
    WebhookDelivery,
)

SCAN = f"/history/{samples.SCAN_ID}"
OTHER = "f" * 32
HOOK = "https://discord.com/api/webhooks/1/very-secret"


def sent(transport: FakeTransport) -> tuple[str, str]:
    request = transport.sent[-1]
    return str(request.method), str(request.url).removeprefix(BASE_URL)


def test_every_field_of_a_webhook_is_read() -> None:
    data = samples.webhook(
        type="slack",
        active=False,
        events=["scan.regressed"],
        minSeverity="high",
        owned=False,
        consecutiveFailures=5,
        lastFailureAt="2027-01-01T00:00:00.000Z",
        pausedBySystem=True,
        createdAt="2027-01-02T00:00:00.000Z",
    )

    assert Webhook.from_dict(data) == Webhook(
        id=5,
        name="Default",
        type="slack",
        url_host="hooks.example.com",
        active=False,
        events=["scan.regressed"],
        min_severity=Severity.HIGH,
        owned=False,
        consecutive_failures=5,
        last_failure_at=datetime(2027, 1, 1, tzinfo=UTC),
        paused_by_system=True,
        created_at=datetime(2027, 1, 2, tzinfo=UTC),
        secret=None,
        raw=data,
    )


@pytest.mark.parametrize("key", ["active", "owned", "pausedBySystem"])
def test_each_switch_of_a_webhook_is_its_own(key: str) -> None:
    off: dict[str, Any] = {"active": False, "owned": False, "pausedBySystem": False}

    hook = Webhook.from_dict(samples.webhook(**(off | {key: True})))

    assert (hook.active, hook.owned, hook.paused_by_system) == (
        key == "active",
        key == "owned",
        key == "pausedBySystem",
    )


def test_a_missing_severity_does_not_read_as_every_scan(
    client: VulnRadar, transport: FakeTransport
) -> None:
    data = samples.webhook()
    del data["minSeverity"]
    transport.reply(body={"webhooks": [data]})

    with pytest.raises(UnexpectedResponseError):
        client.webhooks.list()


def test_webhooks_are_listed(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"webhooks": [samples.webhook(), samples.webhook(id=6)]})

    assert [hook.id for hook in client.webhooks.list()] == [5, 6]

    assert sent(transport) == ("GET", "/webhooks")


def test_a_webhook_is_made_and_keeps_its_secret_out_of_logs(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(201, samples.webhook(secret="5ec2e7"))

    hook = client.webhooks.create(
        HOOK, name="CI", type="auto", events=["scan.completed"], min_severity=Severity.LOW
    )

    assert sent(transport) == ("POST", "/webhooks")
    assert transport.sent_json() == {
        "url": HOOK,
        "name": "CI",
        "type": "auto",
        "events": ["scan.completed"],
        "minSeverity": "low",
    }
    assert hook.secret == "5ec2e7"
    assert "5ec2e7" not in repr(hook)


def test_a_new_webhook_without_its_secret_is_an_error(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(201, samples.webhook())

    with pytest.raises(UnexpectedResponseError):
        client.webhooks.create(HOOK)


def test_a_refused_address_is_not_repeated(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(400, {"error": "Invalid URL", "code": "BAD_REQUEST"})

    with pytest.raises(BadRequestError) as caught:
        client.webhooks.create("discord.com/api/webhooks/1/very-secret")

    assert "very-secret" not in f"{caught.value} {caught.value!r} {caught.value.body}"


@pytest.mark.parametrize(
    ("changes", "body"),
    [
        ({"active": True}, {"active": True}),
        ({"active": False}, {"active": False}),
        ({"min_severity": None}, {"minSeverity": None}),
        ({"url": HOOK, "type": "generic"}, {"url": HOOK, "type": "generic"}),
    ],
)
def test_only_what_changes_about_a_webhook_is_sent(
    client: VulnRadar, transport: FakeTransport, changes: Any, body: dict[str, object]
) -> None:
    transport.reply(body=samples.webhook())

    client.webhooks.update(5, **changes)

    assert sent(transport) == ("PATCH", "/webhooks/5")
    assert transport.sent_json() == body


def test_a_wrong_webhook_change_is_not_sent(client: VulnRadar, transport: FakeTransport) -> None:
    wrong: Any = {"team_id": 3}
    empty: Any = {"events": None}
    with pytest.raises(TypeError, match="team_id"):
        client.webhooks.create(HOOK, **wrong)
    with pytest.raises(ValueError, match="events"):
        client.webhooks.update(5, **empty)
    with pytest.raises(ValueError, match="Nothing to change"):
        client.webhooks.update(5)
    # Without an address there is nothing to read the type from.
    with pytest.raises(ValueError, match="auto"):
        client.webhooks.update(5, type="auto", name="CI")

    assert transport.sent == []


def test_a_webhook_is_deleted(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"success": True, "message": "Webhook deleted."})

    client.webhooks.delete(5)

    assert sent(transport) == ("DELETE", "/webhooks/5")


def test_the_deliveries_of_a_webhook_are_listed(
    client: VulnRadar, transport: FakeTransport
) -> None:
    row = {"id": 9, "event": "scan.completed", "attemptedAt": "2027-01-01T00:00:00.000Z"}
    transport.reply(body={"deliveries": [row | {"httpStatus": 500}, row | {"httpStatus": None}]})

    answered, silent = client.webhooks.deliveries(5)

    assert sent(transport) == ("GET", "/webhooks/5/deliveries")
    assert answered == WebhookDelivery(9, "scan.completed", 500, datetime(2027, 1, 1, tzinfo=UTC))
    assert silent.http_status is None


def test_a_delivery_without_a_status_does_not_read_as_unanswered(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body={"deliveries": [{"id": 9, "event": "scan.completed"}]})

    with pytest.raises(UnexpectedResponseError):
        client.webhooks.deliveries(5)


def test_two_scans_are_compared(client: VulnRadar, transport: FakeTransport) -> None:
    data = samples.comparison()
    transport.reply(body=data)

    result = client.history.compare(samples.SCAN_ID, OTHER)

    assert sent(transport) == ("GET", f"{SCAN}/compare?with={OTHER}")
    when = datetime(2027, 1, 1, tzinfo=UTC)
    assert result == ScanComparison(
        before=ComparedScan("a" * 32, "https://example.com/a", when, 3, False),
        after=ComparedScan("b" * 32, "https://example.com/b", when, 3, True),
        added=[ComparedFinding("new--1", "New", Severity.HIGH, None)],
        removed=[ComparedFinding(None, "Gone", Severity.LOW, None)],
        changed=[ComparedFinding("c--1", "Worse", Severity.CRITICAL, Severity.INFO)],
        unchanged=[ComparedFinding("s--1", "Same", Severity.MEDIUM, None)],
        raw=data,
    )


def test_a_scan_is_compared_with_the_one_before(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.comparison())

    client.history.compare(samples.SCAN_ID)

    assert sent(transport) == ("GET", f"{SCAN}/compare")


@pytest.mark.parametrize("key", ["before", "after", "added", "removed", "changed", "unchanged"])
def test_a_comparison_with_a_part_missing_is_not_a_result(
    client: VulnRadar, transport: FakeTransport, key: str
) -> None:
    transport.reply(body=samples.comparison(**{key: None}))

    with pytest.raises(UnexpectedResponseError):
        client.history.compare(samples.SCAN_ID)


def test_an_unfinished_scan_cannot_be_compared(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(409, {"error": "That scan did not finish", "code": "CONFLICT"})

    with pytest.raises(VulnRadarError, match="did not finish") as caught:
        client.history.compare(samples.SCAN_ID)

    assert caught.value.status_code == 409


def test_a_screenshot_is_downloaded(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(raw=b"\xff\xd8picture", content_type="image/jpeg")

    picture = client.history.screenshot(samples.SCAN_ID)

    assert sent(transport) == ("GET", f"{SCAN}/screenshot")
    assert (picture.content, picture.content_type) == (b"\xff\xd8picture", "image/jpeg")


def test_the_status_of_a_finding_is_set(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.tracking(note="Done", assignee="Sam", dueAt="2027-01-31T00:00Z"))

    result = client.history.set_finding_status(samples.SCAN_ID, "csp--1a2b", "fixed")

    assert sent(transport) == ("PATCH", f"{SCAN}/findings/csp--1a2b")
    assert transport.sent_json() == {"status": "fixed"}
    assert result == FindingTracking(
        finding_id="csp--1a2b",
        status="fixed",
        note="Done",
        assignee="Sam",
        due_at=datetime(2027, 1, 31, tzinfo=UTC),
        updated_at=datetime(2027, 1, 2, tzinfo=UTC),
    )


@pytest.mark.parametrize(
    ("options", "body"),
    [
        ({"note": "Later", "assignee": "Sam"}, {"note": "Later", "assignee": "Sam"}),
        (
            {"note": None, "assignee": None, "due_at": None},
            {"note": None, "assignee": None, "dueAt": None},
        ),
        ({"due_at": date(2027, 1, 31)}, {"dueAt": "2027-01-31"}),
        (
            {"due_at": datetime(2027, 1, 31, 9, tzinfo=timezone(timedelta(hours=-6)))},
            {"dueAt": "2027-01-31T09:00:00-06:00"},
        ),
    ],
)
def test_the_details_of_a_finding_are_sent(
    client: VulnRadar, transport: FakeTransport, options: Any, body: dict[str, object]
) -> None:
    transport.reply(body=samples.tracking())

    client.history.set_finding_status(samples.SCAN_ID, "a--1", "in_progress", **options)

    assert transport.sent_json() == {"status": "in_progress", **body}


@pytest.mark.parametrize(
    ("finding", "status", "options", "error"),
    [
        ("a--1", "open", {"note": "Lost"}, ValueError),
        ("a--1", "fixed", {"due_at": datetime.fromisoformat("2027-01-31T09:00")}, ValueError),
        ("a--1", "fixed", {"notes": "Typo"}, TypeError),
        # "findings/.." would change the scan instead of the finding.
        ("..", "fixed", {}, ValueError),
        ("a/../..", "fixed", {}, ValueError),
        ("", "fixed", {}, ValueError),
    ],
)
def test_a_wrong_finding_status_is_not_sent(
    client: VulnRadar,
    transport: FakeTransport,
    finding: str,
    status: Any,
    options: Any,
    error: type[Exception],
) -> None:
    with pytest.raises(error):
        client.history.set_finding_status(samples.SCAN_ID, finding, status, **options)

    assert transport.sent == []


def test_a_port_scan_that_did_not_run_makes_a_scan_incomplete() -> None:
    crawl = samples.crawl()["result"] | {"portScanSkipped": True}

    assert ScanResult.from_dict(samples.result(portScanSkipped=True)).incomplete == ["port-scan"]
    assert "port-scan" in CrawlResult.from_dict(crawl).incomplete
    assert ScanResult.from_dict(samples.result(portScanSkipped=False)).incomplete == []
