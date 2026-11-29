"""A reply that cannot be understood must never pass for a clean result."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from tests.fake import FakeTransport
from vulnradar import UnexpectedResponseError, VulnRadar

Call = Callable[[VulnRadar], Any]

CALLS: dict[str, Call] = {
    "scan": lambda sdk: sdk.scan("https://example.com"),
    "crawl": lambda sdk: sdk.scan_crawl("https://example.com"),
    "discover": lambda sdk: sdk.discover_urls("https://example.com"),
    "history list": lambda sdk: sdk.history.list(),
    "history get": lambda sdk: sdk.history.get(1),
    "history delete": lambda sdk: sdk.history.delete(1),
    "finding types": lambda sdk: sdk.metadata.finding_types(),
    "version": lambda sdk: sdk.version(),
}


@pytest.mark.parametrize("call", CALLS.values(), ids=CALLS.keys())
def test_an_empty_object_is_not_a_result(
    client: VulnRadar, transport: FakeTransport, call: Call
) -> None:
    transport.reply(body={})

    with pytest.raises(UnexpectedResponseError):
        call(client)


@pytest.mark.parametrize("method", ["scan", "scan_crawl"])
def test_a_scan_started_in_the_background_names_its_id(
    client: VulnRadar, transport: FakeTransport, method: str
) -> None:
    transport.reply(body={"scanId": 4711, "status": "running"})

    with pytest.raises(UnexpectedResponseError, match="4711"):
        getattr(client, method)("https://example.com")

    assert len(transport.sent) == 1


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
        client.history.get(1)


def test_a_finished_scan_without_findings_is_still_a_result(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body={"url": "https://example.com", "findings": [], "summary": {"total": 0}})

    assert client.history.get(1).summary.total == 0


@pytest.mark.parametrize(
    "page",
    [
        {"url": "https://example.com/a"},
        {"url": "https://example.com/a", "findings": []},
        {"url": "https://example.com/a", "findings": [], "summary": {}},
    ],
)
def test_a_crawled_page_without_a_result_is_not_a_clean_one(
    client: VulnRadar, transport: FakeTransport, page: dict[str, object]
) -> None:
    transport.reply(body={"crawl": {"pages": [page]}})

    with pytest.raises(UnexpectedResponseError):
        client.scan_crawl("https://example.com")


@pytest.mark.parametrize(
    "body",
    [
        {"scans": [{"id": "0123abcd", "summary": {}}]},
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


@pytest.mark.parametrize(
    "raw",
    [
        b'{"scans": [{"id": 1e999, "summary": {}}]}',
        b'{"scans": [{"id": 1, "findings_count": 1e999, "summary": {}}]}',
    ],
)
def test_an_impossible_number_raises_an_sdk_error(
    client: VulnRadar, transport: FakeTransport, raw: bytes
) -> None:
    transport.reply(raw=raw)

    with pytest.raises(UnexpectedResponseError):
        client.history.list()


def test_an_impossible_history_id_is_read_as_missing(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(raw=b'{"findings": [], "summary": {"total": 0}, "scanHistoryId": 1e999}')

    assert client.history.get(1).scan_history_id is None
