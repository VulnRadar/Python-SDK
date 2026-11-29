"""Reply bodies shaped like the server's, for versions 3.9.2 and 4.0."""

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


def started(version: str = "3.9.2", scan_id: int = 4711) -> dict[str, Any]:
    body: dict[str, Any] = {"scanId": scan_id, "status": "running"}
    if version == "4.0.0":
        body |= {"publicId": "0123456789abcdef0123456789abcdef", "quota": {"scans": None}}
    return body


def progress(status: str = "running", done: int = 3) -> dict[str, Any]:
    return {
        "status": status,
        "currentCategory": "headers",
        "categoriesCompleted": done,
        "categoriesTotal": 17,
        "elapsedMs": 1200,
        "partialFindings": [{"severity": "high", "title": "Missing HSTS"}],
    }


def result(version: str = "3.9.2", **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "url": "https://example.com",
        "scannedAt": "2026-11-28T12:00:00.000Z",
        "duration": 8450,
        "findings": [finding()],
        "summary": summary(high=1),
        "responseHeaders": {"server": "nginx"},
        "scanHistoryId": 4711,
        "scanPublicId": "0123456789abcdef0123456789abcdef",
        "tags": [{"tag": "nginx", "source": "auto"}],
        "dangerScore": 42,
        "siteGrade": "B",
    }
    if version == "4.0.0":
        body |= {"safetyRating": "caution", "erroredChecks": [], "somethingNew": {"a": 1}}
    return body | extra


def completed(version: str = "3.9.2", **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "status": "completed",
        "currentCategory": None,
        "categoriesCompleted": 17,
        "categoriesTotal": 17,
        "elapsedMs": 8450,
        "result": result(version, **extra),
    }
    if version == "4.0.0":
        body["publicId"] = "0123456789abcdef0123456789abcdef"
    return body


def failed(version: str = "3.9.2", message: str = "The target did not answer.") -> dict[str, Any]:
    body: dict[str, Any] = {**progress("failed"), "currentCategory": None, "error": message}
    del body["partialFindings"]
    if version == "4.0.0":
        body |= {"errorMessage": message, "failureKind": "unreachable"}
    return body


def crawl(version: str = "3.9.2") -> dict[str, Any]:
    page = {
        "url": "https://example.com/login",
        "scanHistoryId": 4712,
        "findings": [finding("medium")],
        "findings_count": 1,
        "summary": summary(medium=1),
        "duration": 900,
    }
    details: dict[str, Any] = {
        "pagesDiscovered": 4,
        "pagesScanned": 1,
        "pagesSkipped": 2,
        "pages": [page],
    }
    if version == "4.0.0":
        details["pagesUnreachable"] = [{"url": "https://example.com/gone", "reason": "404"}]
    return completed(
        version, crawl=details, findings=[finding("medium")], summary=summary(medium=1)
    )


def history_row(scan_id: str = "a" * 32, status: str = "completed", **extra: Any) -> dict[str, Any]:
    """A row of the history list. Rows use snake_case, unlike the rest of the API."""
    done = status == "completed"
    return {
        "id": scan_id,
        "url": "https://example.com",
        "summary": summary(high=1) if done else {},
        "findings_count": 1 if done else 0,
        "duration": 8450 if done else 0,
        "scanned_at": "2026-11-28T12:00:00.000Z",
        "source": "api",
        "status": status,
        "tags": [{"tag": "nginx", "source": "auto"}],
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
    }


def history_entry(**extra: Any) -> dict[str, Any]:
    """One scan read back from history. Its numeric id is called ``id``."""
    body = result(**extra)
    del body["scanHistoryId"], body["scanPublicId"]
    return {"id": 4711, "notes": "", "userId": 7, "isPublic": False, "teamIds": [], **body}


def account(version: str = "3.9.2") -> dict[str, Any]:
    body: dict[str, Any] = {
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
    }
    if version == "4.0.0":
        body["key"] = {"id": 3, "name": "ci", "scopes": ["scan:read", "scan:write"]}
        body["quota"] = {"scans": {"limit": 150, "used": 2}, "requests": None}
    return body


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
