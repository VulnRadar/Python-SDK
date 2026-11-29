"""What the client sends."""

from __future__ import annotations

import pytest

from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import InvalidURLError, Severity, VulnRadar


def test_requests_carry_the_key(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"scans": []})

    client.history.list()

    headers = transport.sent[0].headers
    assert headers["Authorization"] == "Bearer test-key"


def test_version_is_read_from_the_unversioned_path(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        body={"current": "3.9.2", "latest": "3.9.2", "engine": "3.3.2", "status": "up-to-date"}
    )

    info = client.version()

    assert transport.sent[0].method == "GET"
    assert transport.sent[0].url == "https://api.example.test/api/version"
    assert (info.current, info.engine, info.status) == ("3.9.2", "3.3.2", "up-to-date")
    assert info.message is None


@pytest.mark.parametrize(
    ("scanners", "expected"),
    [
        (None, {"url": "https://example.com"}),
        (["headers", "ssl"], {"url": "https://example.com", "scanners": ["headers", "ssl"]}),
    ],
)
def test_scan_posts_the_target_and_chosen_scanners(
    client: VulnRadar,
    transport: FakeTransport,
    scanners: list[str] | None,
    expected: dict[str, object],
) -> None:
    transport.reply(body={"url": "https://example.com", "findings": [], "summary": {"total": 0}})

    client.scan("https://example.com", scanners=scanners)

    assert transport.sent[0].method == "POST"
    assert transport.sent[0].url == f"{BASE_URL}/scan"
    assert transport.sent_json() == expected
    assert transport.sent[0].headers["Content-Type"] == "application/json"


def test_crawl_posts_the_target_and_extra_pages(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body={"crawl": {"pages": []}})

    client.scan_crawl("https://example.com", urls=["https://example.com/login"])

    assert transport.sent[0].url == f"{BASE_URL}/scan/crawl"
    assert transport.sent_json() == {
        "url": "https://example.com",
        "urls": ["https://example.com/login"],
    }


def test_discover_posts_the_target(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"urls": ["https://example.com/"]})

    found = client.discover_urls("https://example.com")

    assert transport.sent[0].url == f"{BASE_URL}/scan/crawl/discover"
    assert transport.sent_json() == {"url": "https://example.com"}
    assert (found.urls, found.total) == (["https://example.com/"], 1)


def test_history_get_and_delete_address_one_scan(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body={"url": "https://example.com", "findings": [], "summary": {"total": 0}})
    transport.reply(body={"success": True})

    client.history.get(123)
    client.history.delete(123)

    assert [(sent.method, sent.url) for sent in transport.sent] == [
        ("GET", f"{BASE_URL}/history/123"),
        ("DELETE", f"{BASE_URL}/history/123"),
    ]


def test_finding_types_are_read_from_the_data_list(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(
        body={
            "success": True,
            "count": 1,
            "data": [
                {
                    "id": "hsts-missing",
                    "type": "header-missing",
                    "title": "Missing HSTS",
                    "category": "headers",
                    "severity": "high",
                }
            ],
        }
    )

    catalog = client.metadata.finding_types()

    assert transport.sent[0].url == f"{BASE_URL}/finding-types"
    assert catalog.count == 1
    assert [(kind.id, kind.severity) for kind in catalog.types] == [("hsts-missing", Severity.HIGH)]


@pytest.mark.parametrize("method", ["scan", "scan_crawl", "discover_urls"])
def test_an_invalid_target_is_rejected_before_anything_is_sent(
    client: VulnRadar, transport: FakeTransport, method: str
) -> None:
    with pytest.raises(InvalidURLError):
        getattr(client, method)("not a url")

    assert transport.sent == []
