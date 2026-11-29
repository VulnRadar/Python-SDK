from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .fields import integer, mapping, objects, required_list, text
from .findings import Finding
from .scan_result import ScanResult
from .summary import Summary


@dataclass
class CrawlPage:
    """Result of scanning a single page during a crawl."""

    url: str
    findings: list[Finding]
    summary: Summary
    duration_ms: int | None
    scan_history_id: int | None
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CrawlPage:
        return cls(
            url=text(data.get("url")) or "",
            findings=[Finding.from_dict(item) for item in required_list(data, "findings")],
            summary=Summary.of_finished_scan(data["summary"]),
            duration_ms=integer(data.get("duration")),
            scan_history_id=integer(data.get("scanHistoryId")),
            raw=data,
        )


@dataclass
class CrawlResult(ScanResult):
    """A finished crawl: the merged result, and each page on its own."""

    pages: list[CrawlPage]
    pages_discovered: int
    pages_scanned: int
    pages_skipped: int
    pages_unreachable: list[dict[str, Any]]
    """Pages that could not be fetched, as ``url`` and ``reason``. Newer servers only."""

    @classmethod
    def _fields(cls, data: dict[str, Any]) -> dict[str, Any]:
        crawl = data["crawl"]
        pages = [CrawlPage.from_dict(page) for page in required_list(crawl, "pages")]
        discovered = integer(crawl.get("pagesDiscovered"))
        scanned = integer(crawl.get("pagesScanned"))
        discovered = len(pages) if discovered is None else discovered
        scanned = len(pages) if scanned is None else scanned
        skipped = integer(crawl.get("pagesSkipped")) or 0
        unreachable = objects(crawl.get("pagesUnreachable"))

        fields = super()._fields(data)
        # Servers before 4.0 do not say a crawl is incomplete when the quota cuts
        # it short, and pages dropped partway appear only as a lower scanned count.
        left_out = scanned < discovered or skipped > 0 or bool(unreachable)
        if left_out and not any(area.startswith("crawl-") for area in fields["incomplete"]):
            fields["incomplete"].append("crawl-pages-not-scanned")
        return {
            **fields,
            "pages": pages,
            "pages_discovered": discovered,
            "pages_scanned": scanned,
            "pages_skipped": skipped,
            "pages_unreachable": unreachable,
        }


def parse_result(data: dict[str, Any]) -> ScanResult:
    """A CrawlResult if the finished scan was a crawl, otherwise a ScanResult."""
    crawled = bool(mapping(data.get("crawl")))
    return CrawlResult.from_dict(data) if crawled else ScanResult.from_dict(data)


@dataclass
class DiscoveryResult:
    """Result of URL discovery for a target domain."""

    urls: list[str]
    total: int

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DiscoveryResult:
        urls = required_list(data, "urls")
        return cls(
            urls=urls,
            total=data.get("total", len(urls)),
        )
