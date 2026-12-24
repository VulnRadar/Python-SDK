"""How reply bodies become objects."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tests import samples
from vulnradar import CrawlResult, DeleteScanResult, Finding, ScanResult, Severity


def test_a_finished_scan_is_parsed() -> None:
    result = ScanResult.from_dict(samples.result())

    assert result.url == "https://example.com"
    assert result.scanned_at == datetime(2026, 11, 28, 12, tzinfo=UTC)
    assert result.duration_ms == 8450
    assert (result.summary.total, result.summary.high, result.summary.critical) == (1, 1, 0)
    assert result.id == samples.SCAN_ID
    assert result.tags == ["nginx"]
    assert result.response_headers == {"server": "nginx"}
    assert result.incomplete == []
    assert result.raw["siteGrade"] == "B"


def test_a_finding_keeps_what_the_server_said() -> None:
    finding = Finding.from_dict(
        samples.finding(
            suppressed=True,
            remediation={"status": "accepted_risk", "note": "known"},
            cvssScore=5.3,
        )
    )

    assert finding.id == "hsts-missing--1a2b3c"
    assert finding.severity is Severity.HIGH
    assert finding.category == "headers"
    assert finding.risk_impact == "Connections can be downgraded."
    assert finding.fix_steps == ["Send the header.", "Include subdomains."]
    assert finding.references == ["https://developer.mozilla.org/docs/Web/HTTP"]
    assert finding.suppressed is True
    assert finding.remediation_status == "accepted_risk"
    assert finding.raw["cvssScore"] == 5.3


def test_a_sparse_finding_is_still_read() -> None:
    finding = Finding.from_dict({"title": "Something"})

    assert (finding.title, finding.id, finding.description) == ("Something", "", "")
    assert (finding.fix_steps, finding.suppressed, finding.remediation_status) == ([], False, None)


@pytest.mark.parametrize("value", ["urgent", "", None, 5])
def test_an_unfamiliar_severity_is_not_passed_off_as_harmless(value: object) -> None:
    assert Finding.from_dict({"severity": value}).severity is Severity.UNKNOWN


def test_severity_is_read_without_regard_to_case() -> None:
    assert Finding.from_dict({"severity": " Critical "}).severity is Severity.CRITICAL


def test_severity_prints_as_its_value() -> None:
    assert str(Severity.MEDIUM) == "medium"
    assert Severity("low") is Severity.LOW


def test_areas_that_were_not_checked_are_listed() -> None:
    result = ScanResult.from_dict(samples.result(incomplete=["dns", "bot-challenge"]))

    assert result.incomplete == ["dns", "bot-challenge"]


def test_an_unfamiliar_incomplete_marker_is_not_dropped() -> None:
    assert ScanResult.from_dict(samples.result(incomplete="tls")).incomplete == ["tls"]


def test_missing_details_stay_missing() -> None:
    result = ScanResult.from_dict({"findings": [], "summary": samples.summary()})

    assert (result.scanned_at, result.duration_ms, result.id) == (None, None, None)
    assert (result.url, result.tags, result.notes) == ("", [], None)


def test_a_history_entry_names_the_scan_by_its_id() -> None:
    entry = samples.history_entry(id="a" * 32)

    assert ScanResult.from_dict(entry).id == "a" * 32


@pytest.mark.parametrize("value", [99, True])
def test_an_id_that_is_not_text_is_not_kept(value: object) -> None:
    body = {"id": value, "findings": [], "summary": samples.summary()}

    assert ScanResult.from_dict(body).id is None


def test_a_crawl_result_is_a_scan_result_with_pages() -> None:
    result = CrawlResult.from_dict(samples.crawl()["result"])

    assert isinstance(result, ScanResult)
    assert len(result.pages) == 1
    assert result.pages_unreachable == [{"url": "https://example.com/gone", "reason": "404"}]


def test_a_delete_without_a_message_gets_one() -> None:
    assert DeleteScanResult.from_dict({"success": True}).message == "Scan deleted successfully"
    assert DeleteScanResult.from_dict({"success": False}).message == ""


def crawled(**counts: object) -> CrawlResult:
    body = samples.crawl()["result"]
    body["crawl"] |= counts
    return CrawlResult.from_dict(body)


@pytest.mark.parametrize(
    "counts",
    [
        # The daily quota cut the page list short before the crawl began.
        {"pagesDiscovered": 10, "pagesScanned": 2, "pagesSkipped": 8},
        # It ran out partway: the dropped pages are counted nowhere.
        {"pagesDiscovered": 10, "pagesScanned": 2, "pagesSkipped": 0},
        {"pagesDiscovered": 1, "pagesScanned": 1, "pagesSkipped": 1},
        {
            "pagesDiscovered": 1,
            "pagesScanned": 1,
            "pagesSkipped": 0,
            "pagesUnreachable": [{"url": "https://example.com/gone", "reason": "404"}],
        },
    ],
)
def test_a_crawl_that_left_pages_out_is_incomplete(counts: dict[str, object]) -> None:
    assert crawled(**counts).incomplete == ["crawl-pages-not-scanned"]


def test_a_crawl_that_refused_a_named_page_is_incomplete() -> None:
    refused = {
        "url": "https://example.com/admin",
        "reason": "This server's access rules do not allow scanning it.",
    }

    result = crawled(pagesDiscovered=2, pagesScanned=1, pagesSkipped=0, pagesUnreachable=[refused])

    assert result.incomplete == ["crawl-pages-not-scanned"]
    assert result.pages_unreachable == [refused]


def test_a_crawl_of_every_page_is_complete() -> None:
    assert (
        crawled(pagesDiscovered=1, pagesScanned=1, pagesSkipped=0, pagesUnreachable=[]).incomplete
        == []
    )


def test_the_servers_own_crawl_marker_is_enough() -> None:
    body = samples.crawl()["result"] | {"incomplete": ["crawl-quota-limit"]}

    assert CrawlResult.from_dict(body).incomplete == ["crawl-quota-limit"]


@pytest.mark.parametrize(
    ("extra", "incomplete"),
    [
        ({"checksErrored": 3}, ["page-checks"]),
        ({"checksErrored": 0}, []),
        ({"checksErrored": 2, "incomplete": ["dns", "page-checks"]}, ["dns", "page-checks"]),
        ({"checksErrored": 1, "incomplete": ["dns"]}, ["dns", "page-checks"]),
    ],
)
def test_checks_that_failed_to_run_make_a_scan_incomplete(
    extra: dict[str, object], incomplete: list[str]
) -> None:
    assert ScanResult.from_dict(samples.result() | extra).incomplete == incomplete


@pytest.mark.parametrize(
    "counts",
    [
        {"total": None},
        {"total": "many"},
        {"total": 1, "critical": "one"},
        {"total": 1, "high": None},
    ],
)
def test_a_summary_with_unreadable_counts_is_refused(counts: dict[str, object]) -> None:
    with pytest.raises(TypeError):
        ScanResult.from_dict(samples.result(summary=counts))


def test_counts_written_as_text_become_numbers() -> None:
    result = ScanResult.from_dict(samples.result(summary={"total": "2", "high": "2"}))

    assert (result.summary.total, result.summary.high, result.summary.low) == (2, 2, 0)
