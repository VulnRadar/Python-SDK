"""Reply bodies shaped like API version 4 of the server."""

from __future__ import annotations

from typing import Any


def finding(severity: str = "high", **extra: Any) -> dict[str, Any]:
    return {
        "id": "hsts-missing--1a2b3c",
        "title": "Missing HTTP Strict Transport Security (HSTS)",
        "severity": severity,
        "category": "headers",
        "description": "The Strict-Transport-Security header is not set.",
        "evidence": "No Strict-Transport-Security header in the response.",
        "riskImpact": "Connections can be downgraded.",
        "explanation": "HSTS tells browsers to use HTTPS only.",
        "fixSteps": ["Send the header.", "Include subdomains."],
        "codeExamples": [{"label": "nginx", "language": "nginx", "code": "add_header ..."}],
        "references": ["https://developer.mozilla.org/docs/Web/HTTP"],
        **extra,
    }


def summary(**counts: int) -> dict[str, int]:
    base = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    base.update(counts)
    return {**base, "total": sum(base.values())}


SCAN_ID = "0123456789abcdef0123456789abcdef"


def quota(**scans: Any) -> dict[str, Any]:
    window = {"limit": 150, "used": 2, "remaining": 148, "resetsAt": "2026-12-22T00:00:00.000Z"}
    return {"scans": window | scans, "requests": window}


def started(scan_id: str = SCAN_ID) -> dict[str, Any]:
    """What starting a scan answers (202). The status address is in the Location header."""
    return {"id": scan_id, "status": "pending", "quota": quota()}


def progress(status: str = "running", done: int = 3) -> dict[str, Any]:
    return {
        "id": SCAN_ID,
        "status": status,
        "currentCategory": "headers",
        "categoriesCompleted": done,
        "categoriesTotal": 17,
        "elapsedMs": 1200,
        "partialFindings": [{"severity": "high", "title": "Missing HSTS"}],
    }


def result(**extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": SCAN_ID,
        "url": "https://example.com",
        "scannedAt": "2026-11-28T12:00:00.000Z",
        "duration": 8450,
        "findings": [finding()],
        "summary": summary(high=1),
        "responseHeaders": {"server": "nginx"},
        "tags": [{"tag": "nginx", "source": "auto"}],
        "dangerScore": 42,
        "siteGrade": "B",
        "outcome": "complete",
    }
    return body | extra


def completed(**extra: Any) -> dict[str, Any]:
    return {
        "id": SCAN_ID,
        "status": "completed",
        "currentCategory": None,
        "categoriesCompleted": 17,
        "categoriesTotal": 17,
        "elapsedMs": 8450,
        "result": result(**extra),
        "outcome": "complete",
    }


def failed(message: str = "The target did not answer.") -> dict[str, Any]:
    body: dict[str, Any] = {**progress("failed"), "currentCategory": None}
    del body["partialFindings"]
    return body | {
        "errorMessage": message,
        "failureKind": "target_unreachable",
        "outcome": "unreachable",
        "outcomeReason": message,
    }


def crawl() -> dict[str, Any]:
    page = {
        "url": "https://example.com/login",
        "findings": [finding("medium")],
        "findingsCount": 1,
        "summary": summary(medium=1),
        "duration": 900,
    }
    details: dict[str, Any] = {
        "pagesDiscovered": 4,
        "pagesScanned": 1,
        "pagesSkipped": 2,
        "pagesUnreachable": [{"url": "https://example.com/gone", "reason": "404"}],
        "pages": [page],
    }
    return completed(crawl=details, findings=[finding("medium")], summary=summary(medium=1))


def history_row(scan_id: str = "a" * 32, status: str = "completed", **extra: Any) -> dict[str, Any]:
    """A row of the history list."""
    done = status == "completed"
    return {
        "id": scan_id,
        "url": "https://example.com",
        "summary": summary(high=1) if done else {},
        "findingsCount": 1 if done else 0,
        "duration": 8450 if done else 0,
        "scannedAt": "2026-11-28T12:00:00.000Z",
        "source": "api",
        "status": status,
        "errorMessage": None,
        "incomplete": False,
        "tags": [{"tag": "nginx", "source": "auto"}],
        "targetType": None,
        "crawlPage": False,
        **extra,
    }


def history_page(
    *rows: dict[str, Any], offset: int = 0, matched: int | None = None
) -> dict[str, Any]:
    matched = offset + len(rows) if matched is None else matched
    return {
        "scans": list(rows),
        "total": matched,
        "matched": matched,
        "q": None,
        "tag": None,
        "limit": 100,
        "offset": offset,
        "maxLimit": 100,
        "truncated": offset + len(rows) < matched,
        "type": None,
    }


def history_entry(**extra: Any) -> dict[str, Any]:
    """One scan read back from history, which also tells its notes and who may see it."""
    return result(**extra) | {
        "notes": "",
        "authenticated": False,
        "isPublic": False,
        "teamIds": [],
    }


def account() -> dict[str, Any]:
    return {
        "userId": 7,
        "email": "owner@example.com",
        "name": "Sam",
        "plan": "pro_supporter",
        "role": "user",
        "totpEnabled": True,
        "twoFactorMethod": "app",
        "avatarUrl": None,
        "scansPrivateByDefault": True,
        "bulkScanUrls": 25,
        "key": {"id": 3, "name": "ci", "scopes": ["scan:read", "scan:write"]},
        "quota": quota(),
    }


def finding_types() -> dict[str, Any]:
    row = {
        "id": "hsts-missing",
        "type": "header-missing",
        "title": "Missing HSTS",
        "category": "headers",
        "severity": "high",
        "description": "No Strict-Transport-Security header.",
    }
    other = row | {"id": "csp-missing", "title": "Missing CSP", "severity": "medium"}
    return {"success": True, "count": 2, "categories": {"headers": 2}, "data": [row, other]}


def badge(**extra: Any) -> dict[str, Any]:
    look = {
        "v": 1,
        "label": "secured",
        "parts": ["grade", "date"],
        "date": "short",
        "style": "flat",
        "size": "default",
        "theme": "dark",
    }
    return {
        "token": "ab" * 32,
        "url": "https://example.com/",
        "scope": "user",
        "options": look,
        "preset": "custom",
        "imageUrl": "https://example.test/badge.svg",
        "reportUrl": "https://example.test/shared/abab",
        "createdAt": "2026-12-24T10:00:00.000Z",
    } | extra


def schedule(**extra: Any) -> dict[str, Any]:
    return {
        "id": 12,
        "url": "https://example.com",
        "active": True,
        "frequency": "weekly",
        "preferredHourUtc": 3,
        "preferredDayOfWeek": 0,
        "preferredDayOfMonth": 1,
        "isPublic": False,
        "mode": "quick",
        "scanners": None,
        "portScan": False,
        "captureScreenshot": False,
        "keepLatestOnly": False,
        "aiReview": False,
        "owned": True,
        "lastRunAt": None,
        "nextRunAt": "2026-12-27T03:00:00.000Z",
        "lastOutcome": None,
        "lastOutcomeReason": None,
        "createdAt": "2026-12-24T10:00:00.000Z",
    } | extra


def domain(**extra: Any) -> dict[str, Any]:
    return {
        "id": 7,
        "domain": "example.com",
        "status": "pending",
        "owned": True,
        "usableForScanning": False,
        "verificationRecordName": "_vulnradar.example.com",
        "verificationRecordValue": "vulnradar-verify=abc",
        "verifiedAt": None,
        "lastCheckedAt": None,
        "lastCheckError": None,
        "createdAt": "2026-12-24T10:00:00.000Z",
    } | extra


def webhook(**extra: Any) -> dict[str, Any]:
    return {
        "id": 5,
        "name": "Default",
        "type": "generic",
        "urlHost": "hooks.example.com",
        "active": True,
        "events": ["scan.completed", "scan.regressed"],
        "minSeverity": None,
        "owned": True,
        "consecutiveFailures": 0,
        "lastFailureAt": None,
        "pausedBySystem": False,
        "createdAt": "2026-12-26T10:00:00.000Z",
    } | extra


def comparison(**extra: Any) -> dict[str, Any]:
    def scan(letter: str, incomplete: bool) -> dict[str, Any]:
        return {
            "id": letter * 32,
            "url": f"https://example.com/{letter}",
            "scannedAt": "2027-01-01T00:00:00.000Z",
            "findingsCount": 3,
            "incomplete": incomplete,
        }

    return {
        "before": scan("a", False),
        "after": scan("b", True),
        "counts": {"added": 1, "removed": 1, "changed": 1, "unchanged": 1},
        "added": [{"id": "new--1", "title": "New", "severity": "high"}],
        "removed": [{"title": "Gone", "severity": "low"}],
        "changed": [
            {"id": "c--1", "title": "Worse", "severity": "critical", "previousSeverity": "info"}
        ],
        "unchanged": [{"id": "s--1", "title": "Same", "severity": "medium"}],
    } | extra


def tracking(**extra: Any) -> dict[str, Any]:
    return {
        "findingId": "csp--1a2b",
        "status": "fixed",
        "note": None,
        "assignee": None,
        "dueAt": None,
        "updatedAt": "2027-01-02T00:00:00.000Z",
    } | extra


def share_link(**extra: Any) -> dict[str, Any]:
    return {
        "url": "https://example.test/shared/abab",
        "token": "abab",
        "expiresAt": None,
        "publiclyListed": False,
    } | extra
