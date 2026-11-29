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
