"""How reply bodies become objects."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tests import samples
from vulnradar import CrawlResult, DeleteScanResult, Finding, ScanResult, Severity


@pytest.mark.parametrize("version", ["3.9.2", "4.0.0"])
def test_a_finished_scan_is_parsed(version: str) -> None:
    result = ScanResult.from_dict(samples.result(version))

    assert result.url == "https://example.com"
    assert result.scanned_at == datetime(2026, 11, 28, 12, tzinfo=UTC)
    assert result.duration_ms == 8450
    assert (result.summary.total, result.summary.high, result.summary.critical) == (1, 1, 0)
    assert result.scan_history_id == 4711
    assert result.public_id == "0123456789abcdef0123456789abcdef"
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

    assert (result.scanned_at, result.duration_ms, result.scan_history_id) == (None, None, None)
    assert (result.public_id, result.url, result.tags, result.notes) == (None, "", [], None)


def test_a_history_entry_names_the_scan_by_its_id() -> None:
    result = ScanResult.from_dict({"id": 99, "findings": [], "summary": samples.summary()})

    assert result.scan_history_id == 99


def test_a_crawl_result_is_a_scan_result_with_pages() -> None:
    result = CrawlResult.from_dict(samples.crawl()["result"])

    assert isinstance(result, ScanResult)
    assert len(result.pages) == 1
    assert result.pages_unreachable == []


def test_a_delete_without_a_message_gets_one() -> None:
    assert DeleteScanResult.from_dict({"success": True}).message == "Scan deleted successfully"
    assert DeleteScanResult.from_dict({"success": False}).message == ""
