"""How reply bodies become objects."""

from __future__ import annotations

from datetime import UTC, datetime

from vulnradar import DeleteScanResult, Finding, ScanResult, Severity


def test_a_finished_scan_is_parsed() -> None:
    result = ScanResult.from_dict(
        {
            "url": "https://example.com",
            "scannedAt": "2026-11-28T12:00:00.000Z",
            "duration": 1500,
            "findings": [
                {
                    "id": "hsts-missing--abc",
                    "title": "Missing HSTS",
                    "severity": "high",
                    "description": "No Strict-Transport-Security header.",
                    "fixSteps": ["Send the header.", "Include subdomains."],
                }
            ],
            "summary": {"total": 1, "high": 1},
            "scanHistoryId": 42,
        }
    )

    assert result.scanned_at == datetime(2026, 11, 28, 12, tzinfo=UTC)
    assert (result.summary.total, result.summary.high, result.summary.critical) == (1, 1, 0)
    assert result.scan_history_id == 42
    finding = result.findings[0]
    assert finding.type == "hsts-missing--abc"
    assert finding.severity is Severity.HIGH
    assert finding.remediation == "Send the header. Include subdomains."


def test_severity_is_read_without_regard_to_case() -> None:
    assert Finding.from_dict({"severity": " Critical "}).severity is Severity.CRITICAL


def test_severity_prints_as_its_value() -> None:
    assert str(Severity.MEDIUM) == "medium"
    assert Severity("low") is Severity.LOW


def test_a_delete_without_a_message_gets_one() -> None:
    assert DeleteScanResult.from_dict({"success": True}).message == "Scan deleted successfully"
    assert DeleteScanResult.from_dict({"success": False}).message == ""
