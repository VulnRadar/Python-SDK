from __future__ import annotations

from datetime import datetime

import pytest

from vulnradar import (
    CrawlResult,
    NotFoundError,
    ReportFormat,
    ScanFailedError,
    Scanner,
    ScanResult,
    Severity,
    VulnRadar,
)

pytestmark = pytest.mark.live

SCANNERS = [Scanner.HEADERS, Scanner.SSL]


def _assert_finished(result: ScanResult) -> None:
    assert result.url
    assert isinstance(result.scanned_at, datetime)
    assert result.duration_ms is not None
    assert result.summary.total >= 0
    for finding in result.findings:
        assert finding.id
        assert finding.title
        assert finding.severity is not Severity.UNKNOWN


@pytest.fixture(scope="module")
def finished_scan(client: VulnRadar, target_url: str, created_scan_ids: list[int]) -> ScanResult:
    job = client.scans.start(target_url, scanners=SCANNERS, public=False)
    created_scan_ids.append(job.id)
    return client.scans.wait(job.id, timeout=360)


def test_version(client: VulnRadar) -> None:
    result = client.version()

    assert result.current
    assert result.engine


def test_the_key_has_an_account(client: VulnRadar) -> None:
    assert client.me().user_id > 0


def test_plan_limits(client: VulnRadar) -> None:
    assert client.metadata.plan_limits()


def test_finding_types(client: VulnRadar) -> None:
    catalog = client.metadata.finding_types()

    assert catalog.count >= 1
    assert catalog.types


def test_a_scan_finishes_with_a_result(finished_scan: ScanResult) -> None:
    _assert_finished(finished_scan)
    assert finished_scan.scan_history_id is not None


def test_a_finished_scan_is_in_the_history(client: VulnRadar, finished_scan: ScanResult) -> None:
    assert finished_scan.scan_history_id is not None

    stored = client.history.get(finished_scan.scan_history_id)

    assert stored.scan_history_id == finished_scan.scan_history_id
    assert stored.summary.total == finished_scan.summary.total


def test_a_finished_scan_is_listed(client: VulnRadar, finished_scan: ScanResult) -> None:
    page = client.history.list(limit=20)

    listed = {scan.id: scan for scan in page.scans}
    assert finished_scan.public_id in listed
    assert listed[finished_scan.public_id].summary is not None


def test_a_report_can_be_downloaded(client: VulnRadar, finished_scan: ScanResult) -> None:
    assert finished_scan.scan_history_id is not None

    report = client.history.report(finished_scan.scan_history_id, ReportFormat.JSON)

    assert report.content.startswith(b"{")


def test_discover_urls(client: VulnRadar, target_url: str) -> None:
    result = client.discover_urls(target_url)

    assert result.total == len(result.urls)


def test_a_crawl_finishes_with_pages(
    client: VulnRadar, target_url: str, created_scan_ids: list[int]
) -> None:
    result = client.scan_crawl(target_url, urls=[target_url], scanners=SCANNERS, public=False)

    assert isinstance(result, CrawlResult)
    _assert_finished(result)
    assert result.pages
    created_scan_ids.extend(
        page.scan_history_id for page in result.pages if page.scan_history_id is not None
    )
    if result.scan_history_id is not None:
        created_scan_ids.append(result.scan_history_id)


def test_a_cancelled_scan_ends_as_failed(
    client: VulnRadar, target_url: str, created_scan_ids: list[int]
) -> None:
    job = client.scans.start(target_url, public=False)
    created_scan_ids.append(job.id)

    client.scans.cancel(job.id)

    with pytest.raises(ScanFailedError):
        client.scans.wait(job.id, timeout=60)


def test_a_deleted_scan_is_gone(
    client: VulnRadar, target_url: str, created_scan_ids: list[int]
) -> None:
    result = client.scan(target_url, scanners=[Scanner.HEADERS], public=False)
    assert result.scan_history_id is not None
    created_scan_ids.append(result.scan_history_id)

    assert client.history.delete(result.scan_history_id).success

    created_scan_ids.remove(result.scan_history_id)
    with pytest.raises(NotFoundError):
        client.history.get(result.scan_history_id)
