"""What the client sends."""

from __future__ import annotations

import pytest

from tests import samples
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
        body={"current": "4.0.0", "latest": "4.0.0", "engine": "4.0.0", "status": "up-to-date"}
    )

    info = client.version()

    assert transport.sent[0].method == "GET"
    assert transport.sent[0].url == "https://api.example.test/api/version"
    assert (info.current, info.engine, info.status) == ("4.0.0", "4.0.0", "up-to-date")
    assert info.message is None


def test_discover_posts_the_target(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"urls": ["https://example.com/"]})

    found = client.discover_urls("https://example.com")

    assert transport.sent[0].url == f"{BASE_URL}/scan/crawl/discover"
    assert transport.sent_json() == {"url": "https://example.com"}
    assert (found.urls, found.total) == (["https://example.com/"], 1)


def test_history_get_and_delete_address_one_scan(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.history_entry())
    transport.reply(body={"success": True})

    client.history.get(samples.SCAN_ID)
    client.history.delete(samples.SCAN_ID)

    assert [(sent.method, sent.url) for sent in transport.sent] == [
        ("GET", f"{BASE_URL}/history/{samples.SCAN_ID}"),
        ("DELETE", f"{BASE_URL}/history/{samples.SCAN_ID}"),
    ]


def test_a_numeric_scan_id_is_refused_before_anything_is_sent(
    client: VulnRadar, transport: FakeTransport
) -> None:
    with pytest.raises(ValueError, match="scan id"):
        client.history.get(123)  # type: ignore[arg-type]

    assert transport.sent == []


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


def test_the_trimmed_target_is_what_gets_sent(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"urls": []})

    client.discover_urls("  https://example.com  ")

    assert transport.sent_json() == {"url": "https://example.com"}
