"""Listing, reading, changing, deleting and downloading past scans."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from tests import samples
from tests.conftest import BASE_URL
from tests.fake import FakeTransport
from vulnradar import (
    CrawlResult,
    NoResultError,
    ReportFormat,
    ServerError,
    UnexpectedResponseError,
    VulnRadar,
)

ERROR = {"error": "bad gateway", "code": "bad_gateway", "requestId": "req-1"}


def query(transport: FakeTransport, index: int = -1) -> str:
    return str(transport.sent[index].url).partition("?")[2]


def test_a_page_of_history_is_parsed(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.history_page(samples.history_row(), matched=3))

    page = client.history.list()

    assert transport.sent[0].url == f"{BASE_URL}/history"
    assert (page.total, page.matched, page.offset, page.truncated) == (3, 3, 0, True)
    scan = page.scans[0]
    assert scan.id == "a" * 32
    assert scan.status == "completed"
    assert scan.summary is not None
    assert (scan.summary.high, scan.findings_count, scan.duration_ms) == (1, 1, 8450)
    assert scan.scanned_at == datetime(2026, 11, 28, 12, tzinfo=UTC)
    assert (scan.source, scan.tags) == ("api", ["nginx"])


@pytest.mark.parametrize("status", ["pending", "running", "failed"])
def test_an_unfinished_scan_has_no_counts(
    client: VulnRadar, transport: FakeTransport, status: str
) -> None:
    transport.reply(body=samples.history_page(samples.history_row(status=status)))

    scan = client.history.list().scans[0]

    assert (scan.status, scan.summary, scan.findings_count) == (status, None, None)


def test_a_finished_row_without_a_summary_has_no_counts(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.history_page(samples.history_row(summary={})))

    scan = client.history.list().scans[0]

    assert (scan.summary, scan.findings_count) == (None, None)


def test_a_failed_row_says_what_went_wrong(client: VulnRadar, transport: FakeTransport) -> None:
    row = samples.history_row(status="failed", errorMessage="No answer.", incomplete=True)
    transport.reply(body=samples.history_page(row))

    scan = client.history.list().scans[0]

    assert (scan.error, scan.incomplete) == ("No answer.", True)


def test_a_row_without_the_incomplete_flag_does_not_say_whether_it_is_complete(
    client: VulnRadar, transport: FakeTransport
) -> None:
    row = samples.history_row()
    del row["incomplete"]
    transport.reply(body=samples.history_page(row))

    assert client.history.list().scans[0].incomplete is None


def test_one_page_of_a_crawl_is_not_a_complete_scan(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.history_page(samples.history_row(crawlPage=True)))
    transport.reply(body=samples.history_entry(crawlPage={"crawlId": "b" * 32}))

    assert client.history.list().scans[0].incomplete is True
    assert client.history.get(samples.SCAN_ID).incomplete == ["host-checks"]


def test_the_list_can_be_searched_and_paged(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.history_page())

    client.history.list(limit=10, offset=20, query="a&b=c", tag="nginx")

    assert query(transport) == "limit=10&offset=20&q=a%26b%3Dc&tag=nginx"


@pytest.mark.parametrize(("limit", "offset"), [(0, 0), (101, 0), (None, -1)])
def test_impossible_paging_is_refused(
    client: VulnRadar, transport: FakeTransport, limit: int | None, offset: int
) -> None:
    with pytest.raises(ValueError, match=r"limit|offset"):
        client.history.list(limit=limit, offset=offset)

    assert transport.sent == []


def test_iterating_reads_every_page_once(client: VulnRadar, transport: FakeTransport) -> None:
    first = [samples.history_row("1" * 32), samples.history_row("2" * 32)]
    # A new scan arrived in between, so the second page repeats a row.
    second = [samples.history_row("2" * 32), samples.history_row("3" * 32)]
    transport.reply(body=samples.history_page(*first, matched=4))
    transport.reply(body=samples.history_page(*second, offset=2, matched=4))

    ids = [scan.id[0] for scan in client.history.iterate(tag="nginx")]

    assert ids == ["1", "2", "3"]
    assert [query(transport, index) for index in (0, 1)] == [
        "limit=100&tag=nginx",
        "limit=100&offset=2&tag=nginx",
    ]


def test_iterating_stops_if_the_server_sends_an_empty_page(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.history_page(matched=5))

    assert list(client.history.iterate()) == []
    assert len(transport.sent) == 1


def test_iterating_asks_only_as_far_as_it_is_read(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.history_page(samples.history_row(), matched=500))

    next(iter(client.history.iterate()))

    assert len(transport.sent) == 1


def test_a_scan_is_read_back_by_its_id(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.history_entry())

    result = client.history.get(samples.SCAN_ID)

    assert transport.sent[0].url == f"{BASE_URL}/history/{samples.SCAN_ID}"
    assert (result.id, result.summary.high, result.notes) == (samples.SCAN_ID, 1, "")


def test_a_stored_crawl_comes_back_with_its_pages(
    client: VulnRadar, transport: FakeTransport
) -> None:
    crawl = samples.crawl()["result"]["crawl"]
    transport.reply(body=samples.history_entry(crawl=crawl))

    result = client.history.get(samples.SCAN_ID)

    assert isinstance(result, CrawlResult)
    assert result.incomplete == ["crawl-pages-not-scanned"]


@pytest.mark.parametrize("findings", [[], [samples.finding()]])
def test_reading_a_scan_without_a_result_says_so(
    client: VulnRadar, transport: FakeTransport, findings: list[object]
) -> None:
    transport.reply(body=samples.history_entry(summary={}, findings=findings))

    with pytest.raises(NoResultError) as caught:
        client.history.get(samples.SCAN_ID)

    assert isinstance(caught.value, UnexpectedResponseError)
    assert caught.value.scan_id == samples.SCAN_ID
    assert "still running or it failed" in caught.value.message


def test_notes_visibility_and_teams_can_be_changed(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body={"notes": "seen", "isPublic": False, "teamId": 3, "teamIds": [3, 4]})

    settings = client.history.update(samples.SCAN_ID, notes="seen", public=False, team_ids=[3, 4])

    assert transport.sent[0].method == "PATCH"
    assert transport.sent[0].url == f"{BASE_URL}/history/{samples.SCAN_ID}"
    assert transport.sent_json() == {"notes": "seen", "isPublic": False, "teamIds": [3, 4]}
    assert (settings.notes, settings.is_public, settings.team_ids) == ("seen", False, [3, 4])


def test_a_change_can_empty_a_field(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"notes": "", "isPublic": True, "teamIds": []})

    client.history.update(samples.SCAN_ID, notes="", team_ids=[])

    assert transport.sent_json() == {"notes": "", "teamIds": []}


@pytest.mark.parametrize("changes", [{}, {"notes": "x" * 2001}])
def test_a_change_the_server_would_refuse_or_cut_is_not_sent(
    client: VulnRadar, transport: FakeTransport, changes: dict[str, str]
) -> None:
    with pytest.raises(ValueError, match=r"notes|change"):
        client.history.update(samples.SCAN_ID, **changes)  # type: ignore[arg-type]

    assert transport.sent == []


def test_a_change_is_sent_once(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(502, ERROR)

    with pytest.raises(ServerError):
        client.history.update(samples.SCAN_ID, public=True)

    assert len(transport.sent) == 1


@pytest.mark.parametrize("confirm", [False, None, "yes", 1])
def test_deleting_everything_has_to_be_confirmed(
    client: VulnRadar, transport: FakeTransport, confirm: object
) -> None:
    with pytest.raises(ValueError, match="confirm=True"):
        client.history.delete_all(confirm=confirm)  # type: ignore[arg-type]

    assert transport.sent == []


def test_deleting_everything(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body={"message": "Resource deleted successfully"})

    message = client.history.delete_all(confirm=True)

    assert (transport.sent[0].method, transport.sent[0].url) == ("DELETE", f"{BASE_URL}/history")
    assert message == "Resource deleted successfully"


def test_a_report_is_returned_as_the_server_sent_it(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.history_entry())
    transport.reply(
        raw=b"%PDF-1.7 \x00\xff",
        content_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="vulnradar-example.com.pdf"'},
    )

    report = client.history.report(samples.SCAN_ID, ReportFormat.PDF)

    assert transport.sent[1].url == f"{BASE_URL}/history/{samples.SCAN_ID}/report?format=pdf"
    assert transport.sent[1].headers["Accept"] == "*/*"
    assert report.content == b"%PDF-1.7 \x00\xff"
    assert report.content_type == "application/pdf"
    assert report.filename == "vulnradar-example.com.pdf"


def test_a_report_can_be_adjusted(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.history_entry())
    transport.reply(raw=b"{}", content_type="application/json")

    report = client.history.report(
        samples.SCAN_ID, "json", include_suppressed=True, apply_triage=True
    )

    assert query(transport) == "format=json&includeSuppressed=true&applyTriage=true"
    assert (report.content, report.filename) == (b"{}", None)


@pytest.mark.parametrize("name", ["../../etc/passwd", "a\\b.pdf", "..", ""])
def test_a_report_name_that_is_a_path_is_dropped(
    client: VulnRadar, transport: FakeTransport, name: str
) -> None:
    transport.reply(body=samples.history_entry())
    transport.reply(
        raw=b"x",
        content_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )

    assert client.history.report(samples.SCAN_ID, ReportFormat.CSV).filename is None


def test_an_unknown_report_format_is_refused(client: VulnRadar, transport: FakeTransport) -> None:
    with pytest.raises(ValueError, match="docx"):
        client.history.report(samples.SCAN_ID, "docx")

    assert transport.sent == []


@pytest.mark.parametrize(
    ("raw", "content_type"), [(b"", "application/pdf"), (b"<!doctype html>", "text/html")]
)
def test_an_empty_or_web_page_report_is_an_error(
    client: VulnRadar, transport: FakeTransport, raw: bytes, content_type: str
) -> None:
    transport.reply(body=samples.history_entry())
    transport.reply(raw=raw, content_type=content_type)

    with pytest.raises(UnexpectedResponseError):
        client.history.report(samples.SCAN_ID)


def test_a_report_download_is_retried(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.history_entry())
    transport.reply(502, ERROR)
    transport.reply(raw=b"{}", content_type="application/json")

    assert client.history.report(samples.SCAN_ID).content == b"{}"
    assert len(transport.sent) == 3


def test_report_headers_are_read_in_any_case(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(body=samples.history_entry())
    transport.reply(
        raw=b"x",
        content_type="text/csv",
        headers={"content-disposition": 'attachment; filename="vulnradar-example.com.csv"'},
    )

    report = client.history.report(samples.SCAN_ID, ReportFormat.CSV)

    assert (report.filename, report.content_type) == ("vulnradar-example.com.csv", "text/csv")


@pytest.mark.parametrize("report_format", list(ReportFormat))
def test_there_is_no_report_of_a_scan_without_a_result(
    client: VulnRadar, transport: FakeTransport, report_format: ReportFormat
) -> None:
    # The server would answer with a report that lists no findings.
    transport.reply(body=samples.history_entry(summary={}, findings=[]))

    with pytest.raises(NoResultError):
        client.history.report(samples.SCAN_ID, report_format)

    assert [sent.url for sent in transport.sent] == [f"{BASE_URL}/history/{samples.SCAN_ID}"]


def test_a_report_says_what_the_scan_did_not_check(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body=samples.history_entry(incomplete=["dns"]))
    transport.reply(raw=b"{}", content_type="application/json")

    assert client.history.report(samples.SCAN_ID).incomplete == ["dns"]


def test_iterating_stops_on_a_server_that_ignores_the_offset(
    client: VulnRadar, transport: FakeTransport
) -> None:
    rows = [samples.history_row("1" * 32), samples.history_row("2" * 32)]
    transport.reply(body=samples.history_page(*rows, matched=500))
    seen = []

    with pytest.raises(UnexpectedResponseError, match="moving through"):
        for scan in client.history.iterate():
            seen.append(scan.id[0])

    assert seen == ["1", "2"]
    assert len(transport.sent) == 2


def test_iterating_gives_up_if_page_after_page_holds_nothing_new(
    client: VulnRadar, transport: FakeTransport
) -> None:
    rows = [samples.history_row("1" * 32), samples.history_row("2" * 32)]
    for offset in (0, 2, 4, 6):
        transport.reply(body=samples.history_page(*rows, offset=offset, matched=500))

    with pytest.raises(UnexpectedResponseError, match="moving through"):
        list(client.history.iterate())

    assert len(transport.sent) == 4


def test_iterating_passes_a_page_of_scans_that_only_moved(
    client: VulnRadar, transport: FakeTransport
) -> None:
    # Exactly a page of new scans between two requests repeats the page before.
    first = [samples.history_row("1" * 32), samples.history_row("2" * 32)]
    transport.reply(body=samples.history_page(*first, matched=5))
    transport.reply(body=samples.history_page(*first, offset=2, matched=5))
    transport.reply(body=samples.history_page(samples.history_row("3" * 32), offset=4))

    assert [scan.id[0] for scan in client.history.iterate()] == ["1", "2", "3"]


def test_iterating_goes_on_after_a_full_page_even_if_the_count_is_wrong(
    client: VulnRadar, transport: FakeTransport
) -> None:
    # A server that cannot count reports the page size as the total.
    first = samples.history_page(samples.history_row("1" * 32)) | {"limit": 1}
    second = samples.history_page(samples.history_row("2" * 32), offset=1) | {"limit": 1}
    transport.reply(body=first)
    transport.reply(body=second)
    transport.reply(body=samples.history_page(offset=2) | {"limit": 1})

    assert [scan.id[0] for scan in client.history.iterate()] == ["1", "2"]
    assert len(transport.sent) == 3


def test_notes_are_measured_the_way_the_server_cuts_them(
    client: VulnRadar, transport: FakeTransport
) -> None:
    transport.reply(body={"notes": "", "isPublic": True, "teamIds": []})

    with pytest.raises(ValueError, match="notes"):
        client.history.update(samples.SCAN_ID, notes="\U0001f512" * 1001)
    client.history.update(samples.SCAN_ID, notes="\U0001f512" * 1000)

    assert len(transport.sent) == 1


def test_deleting_everything_is_sent_once(client: VulnRadar, transport: FakeTransport) -> None:
    transport.reply(502, ERROR)

    with pytest.raises(ServerError):
        client.history.delete_all(confirm=True)

    assert len(transport.sent) == 1


@pytest.mark.parametrize("success", ["false", 0, None])
def test_a_delete_reply_must_say_yes_or_no(
    client: VulnRadar, transport: FakeTransport, success: object
) -> None:
    transport.reply(body={"success": success})

    with pytest.raises(UnexpectedResponseError):
        client.history.delete(samples.SCAN_ID)


@pytest.mark.parametrize(
    "scan_id", [4711, "4711", "ABCDEF0123456789ABCDEF0123456789", "../keys", ""]
)
@pytest.mark.parametrize(
    "call",
    [
        lambda sdk, scan_id: sdk.history.get(scan_id),
        lambda sdk, scan_id: sdk.history.update(scan_id, public=True),
        lambda sdk, scan_id: sdk.history.delete(scan_id),
        lambda sdk, scan_id: sdk.history.report(scan_id),
        lambda sdk, scan_id: sdk.history.summary(scan_id),
    ],
    ids=["get", "update", "delete", "report", "summary"],
)
def test_a_scan_id_that_is_not_a_hex_id_is_refused_before_anything_is_sent(
    client: VulnRadar,
    transport: FakeTransport,
    call: Callable[[VulnRadar, Any], object],
    scan_id: object,
) -> None:
    with pytest.raises(ValueError, match="scan id"):
        call(client, scan_id)

    assert transport.sent == []
