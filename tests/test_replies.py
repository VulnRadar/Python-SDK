"""A reply that cannot be understood must never pass for a clean result."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from tests import samples
from tests.fake import FakeTransport
from vulnradar import CrawlResult, UnexpectedResponseError, VulnRadar
from vulnradar.replies import read_reply

Call = Callable[[VulnRadar], Any]

CALLS: dict[str, Call] = {
    "scan": lambda sdk: sdk.scan("https://example.com"),
    "crawl": lambda sdk: sdk.scan_crawl("https://example.com"),
    "discover": lambda sdk: sdk.discover_urls("https://example.com"),
    "history list": lambda sdk: sdk.history.list(),
    "history get": lambda sdk: sdk.history.get(samples.SCAN_ID),
    "history delete": lambda sdk: sdk.history.delete(samples.SCAN_ID),
    "finding types": lambda sdk: sdk.metadata.finding_types(),
    "version": lambda sdk: sdk.version(),
    "me": lambda sdk: sdk.me(),
    "history update": lambda sdk: sdk.history.update(samples.SCAN_ID, public=True),
    "delete all": lambda sdk: sdk.history.delete_all(confirm=True),
    "start": lambda sdk: sdk.scans.start("https://example.com"),
    "status": lambda sdk: sdk.scans.status(samples.SCAN_ID),
    "cancel": lambda sdk: sdk.scans.cancel(samples.SCAN_ID),
    "badges": lambda sdk: sdk.badges.list(),
    "badge create": lambda sdk: sdk.badges.create("example.com"),
    "badge scope": lambda sdk: sdk.badges.set_scope("ab", "user"),
    "badge options": lambda sdk: sdk.badges.set_options("ab", None),
    "schedule update": lambda sdk: sdk.schedules.update(1, active=False),
    "badge revoke": lambda sdk: sdk.badges.revoke("ab"),
    "schedules": lambda sdk: sdk.schedules.list(),
    "schedule create": lambda sdk: sdk.schedules.create("example.com"),
    "schedule delete": lambda sdk: sdk.schedules.delete(1),
    "domains": lambda sdk: sdk.domains.list(),
    "domain add": lambda sdk: sdk.domains.add("example.com"),
    "domain verify": lambda sdk: sdk.domains.verify(1),
    "share": lambda sdk: sdk.history.share(samples.SCAN_ID),
    "unshare": lambda sdk: sdk.history.unshare(samples.SCAN_ID),
    "add tag": lambda sdk: sdk.history.add_tag(samples.SCAN_ID, "a"),
    "webhooks": lambda sdk: sdk.webhooks.list(),
    "webhook create": lambda sdk: sdk.webhooks.create("https://example.com/hook"),
    "webhook update": lambda sdk: sdk.webhooks.update(1, active=False),
    "webhook delete": lambda sdk: sdk.webhooks.delete(1),
    "webhook deliveries": lambda sdk: sdk.webhooks.deliveries(1),
    "compare": lambda sdk: sdk.history.compare(samples.SCAN_ID),
    "finding status": lambda sdk: sdk.history.set_finding_status(samples.SCAN_ID, "a", "fixed"),
    "remove tag": lambda sdk: sdk.history.remove_tag(samples.SCAN_ID, "a"),
}


@pytest.mark.parametrize("call", CALLS.values(), ids=CALLS.keys())
def test_an_empty_object_is_not_a_result(
    client: VulnRadar, transport: FakeTransport, call: Call
) -> None:
    transport.reply(body={})

    with pytest.raises(UnexpectedResponseError):
        call(client)


@pytest.mark.parametrize(
    "body",
    [
        {"findings": [], "summary": {}},
        {"findings": [], "summary": None},
        {"findings": None, "summary": {"total": 0}},
        {"summary": {"total": 0}},
        {"findings": []},
    ],
)
def test_an_unfinished_scan_is_not_a_clean_one(
    client: VulnRadar, transport: FakeTransport, body: dict[str, object]
) -> None:
    transport.reply(body=body)

    with pytest.raises(UnexpectedResponseError):
        client.history.get(samples.SCAN_ID)


def test_a_finished_scan_without_findings_is_still_a_result(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.history_entry(findings=[], summary=samples.summary()))

    assert client.history.get(samples.SCAN_ID).summary.total == 0


@pytest.mark.parametrize(
    "body",
    [
        {"scans": [{"summary": {}}]},
        {"scans": [{"id": None}]},
        {"scans": "none"},
        {"scans": [5]},
    ],
)
def test_a_reply_of_the_wrong_shape_raises_an_sdk_error(
    client: VulnRadar, transport: FakeTransport, body: dict[str, object]
) -> None:
    transport.reply(body=body)

    with pytest.raises(UnexpectedResponseError):
        client.history.list()


def test_an_impossible_number_raises_an_sdk_error(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(raw=b'{"scans": [{"id": 1e999, "summary": {}}]}')

    with pytest.raises(UnexpectedResponseError):
        client.history.list()


def test_an_impossible_duration_is_read_as_missing(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(raw=b'{"findings": [], "summary": {"total": 0}, "duration": 1e999}')

    assert client.history.get(samples.SCAN_ID).duration_ms is None


@pytest.mark.parametrize(
    "page",
    [
        {"url": "https://example.com/a"},
        {"url": "https://example.com/a", "findings": []},
        {"url": "https://example.com/a", "findings": [], "summary": {}},
    ],
)
def test_a_crawled_page_without_a_result_is_not_a_clean_one(page: dict[str, object]) -> None:
    body = {"findings": [], "summary": {"total": 0}, "crawl": {"pages": [page]}}

    with pytest.raises(UnexpectedResponseError):
        read_reply(CrawlResult.from_dict, body)
