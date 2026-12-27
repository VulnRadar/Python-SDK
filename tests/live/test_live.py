from __future__ import annotations

from datetime import datetime

import pytest

from vulnradar import (
    CrawlResult,
    ForbiddenError,
    NotFoundError,
    ReportFormat,
    ScanFailedError,
    Scanner,
    ScanResult,
    Severity,
    VulnRadar,
    VulnRadarError,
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
def finished_scan(client: VulnRadar, target_url: str, created_scan_ids: list[str]) -> ScanResult:
    job = client.scans.start(target_url, scanners=SCANNERS, public=False)
    created_scan_ids.append(job.id)
    return client.scans.wait(job.id, timeout=360)


def test_version(client: VulnRadar) -> None:
    result = client.version()

    assert result.current
    assert result.api


def test_the_key_has_an_account(client: VulnRadar) -> None:
    assert client.me().user_id > 0


def test_plan_limits(client: VulnRadar) -> None:
    assert client.metadata.plan_limits()


def test_badges_schedules_and_domains_can_be_listed(client: VulnRadar) -> None:
    try:
        client.badges.list()
        client.schedules.list()
        client.domains.list()
    except (ForbiddenError, NotFoundError) as error:
        pytest.skip(f"The key or the server does not offer them: {error}")


def test_webhooks_can_be_listed(client: VulnRadar) -> None:
    try:
        client.webhooks.list()
    except (ForbiddenError, NotFoundError) as error:
        pytest.skip(f"The key or the server does not offer them: {error}")


def test_finding_types(client: VulnRadar) -> None:
    catalog = client.metadata.finding_types()

    assert catalog.count >= 1
    assert catalog.types


def test_a_scan_finishes_with_a_result(finished_scan: ScanResult) -> None:
    _assert_finished(finished_scan)
    assert finished_scan.id is not None


def test_a_scan_can_be_tagged_and_shared(client: VulnRadar, finished_scan: ScanResult) -> None:
    assert finished_scan.id is not None
    try:
        assert "sdk-test" in client.history.add_tag(finished_scan.id, "sdk-test")
        assert "sdk-test" not in client.history.remove_tag(finished_scan.id, "sdk-test")
        link = client.history.share(finished_scan.id, expires_in_days=7)
        client.history.unshare(finished_scan.id)
    except (ForbiddenError, NotFoundError) as error:
        pytest.skip(f"The key or the server does not offer it: {error}")

    assert link.expires_at is not None
    assert not link.publicly_listed


def test_a_finished_scan_is_in_the_history(client: VulnRadar, finished_scan: ScanResult) -> None:
    assert finished_scan.id is not None

    stored = client.history.get(finished_scan.id)

    assert stored.id == finished_scan.id
    assert stored.summary.total == finished_scan.summary.total


def test_a_finished_scan_is_listed(client: VulnRadar, finished_scan: ScanResult) -> None:
    page = client.history.list(limit=20)

    listed = {scan.id: scan for scan in page.scans}
    assert finished_scan.id in listed
    assert listed[finished_scan.id].summary is not None


def test_a_report_can_be_downloaded(client: VulnRadar, finished_scan: ScanResult) -> None:
    assert finished_scan.id is not None

    report = client.history.report(finished_scan.id, ReportFormat.JSON)

    assert report.content.startswith(b"{")


def test_discover_urls(client: VulnRadar, target_url: str) -> None:
    result = client.discover_urls(target_url)

    assert result.total == len(result.urls)


def test_a_crawl_finishes_with_pages(
    client: VulnRadar, target_url: str, created_scan_ids: list[str]
) -> None:
    result = client.scan_crawl(target_url, urls=[target_url], scanners=SCANNERS, public=False)

    assert isinstance(result, CrawlResult)
    _assert_finished(result)
    assert result.pages
    if result.id is not None:
        created_scan_ids.append(result.id)


def test_a_cancelled_scan_ends_as_failed(
    client: VulnRadar, target_url: str, created_scan_ids: list[str]
) -> None:
    job = client.scans.start(target_url, public=False)
    created_scan_ids.append(job.id)

    try:
        client.scans.cancel(job.id)
    except VulnRadarError as error:
        if error.status_code != 409:
            raise
        pytest.skip(f"The scan was faster: {error}")

    with pytest.raises(ScanFailedError):
        client.scans.wait(job.id, timeout=60)


def test_a_deleted_scan_is_gone(
    client: VulnRadar, target_url: str, created_scan_ids: list[str]
) -> None:
    result = client.scan(target_url, scanners=[Scanner.HEADERS], public=False)
    assert result.id is not None
    created_scan_ids.append(result.id)

    assert client.history.delete(result.id).success

    created_scan_ids.remove(result.id)
    with pytest.raises(NotFoundError):
        client.history.get(result.id)
