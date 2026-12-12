# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Dates are the upload
dates on PyPI (UTC).

## Unreleased

## 3.0.0

A rebuild for version 3 of the API. No earlier release works with the current service.
It has been tested against the server's source code and against the live server
(platform 3.9.5), where the 12 live tests pass.

### Upgrading from 2.0.0b2

- Python 3.11 or newer is required.
- `scan()` and `scan_crawl()` wait for the background scan to finish, for 960 seconds
  unless `timeout` says otherwise, and take options such as `public` and `team_ids`.
- `ScanResult.duration` is `duration_ms` in milliseconds, and `scanned_at` may be `None`.
- `Finding.type` and `Finding.remediation` are gone: use `fix_steps` and
  `remediation_status`. An unfamiliar severity is `Severity.UNKNOWN`, not `info`.
- `CrawlResult` is a `ScanResult` with `pages`, `pages_discovered`, `pages_scanned`,
  `pages_skipped` and `pages_unreachable`. `CrawlInfo`, `CrawlResult.crawl` and
  `CrawlPage.response_headers` are gone; `CrawlPage.duration` is `duration_ms`.
- `history.list()` takes keyword arguments and returns `total`, `matched`, `limit`,
  `offset` and `truncated`. `HistoryScan.id` is the text id, `tags` are names,
  `summary` and `findings_count` are `None` without a result, and `notes` is gone.
- `history.get()` returns a `CrawlResult` for a crawl.
- `FindingTypesResult` has `categories` instead of `version`. `FindingType` cannot be
  changed and compares all its fields.
- `VersionInfo.latest` and `engine` may be `None`.
- `retries` counts the attempts after the first (default 2), and only reads are retried.
- Failures raise errors where an empty or partial result came back before: unreadable
  replies, a web page (`UnexpectedResponseError`), a missing key or bad setting
  (`ValueError`), and a scan id with characters an address could be changed by.
- `base_url` must include the API path. `Severity` is a `StrEnum`.
- Result classes take different constructor arguments, and rate limit figures the
  server did not send are `None`.
- `vulnradar.utils.parse_rate_limit_headers` and the `VERSION_URL` and
  `RATE_LIMIT_*_HEADER` constants are gone.

### Added

- `client.scans` to start, follow, wait for and cancel scans and crawls, to queue many
  (`bulk()`), to scan while signed in (`authenticated()`) and to have findings
  reviewed by the server's AI.
- History search, paging and `iterate()`, `update()`, `delete_all()`, `report()` and
  `summary()`.
- `client.me()`, `reputation()`, `demo_scan()`, `discovery.subdomains()`,
  `metadata.plan_limits()` and `verify_webhook()`.
- `incomplete` on results names what was not checked, including cases older servers
  do not report themselves.
- Errors for network failures, unreadable replies, failed and unfinished scans, with
  the server's code, request id, `Retry-After` and which rate limit was reached.
- `VULNRADAR_TOKEN` and `VULNRADAR_API_BASE`, `py.typed`, and the whole server reply
  in `raw`.

### Security

- A request that starts, changes or deletes something is sent once.
- The key goes only to the configured address: `https` except for this computer, no
  redirects, no proxy for plain `http`, and no `.netrc` override. It does not appear in
  printed settings or network errors.
- `requests` 2.33.0 or newer, which leaves out PYSEC-2026-2275, and `urllib3` 2.8.0 or
  newer.
- An address with a user name or password is refused before anything is sent (this
  includes `ssh://git@host`), and the error leaves them out, so they are not kept in
  the server's history or in a log.
- A reply is read only up to 32 MiB (256 MiB for a downloaded file) and for 300 seconds,
  after unpacking, so that a broken or hostile server cannot fill the memory.
  An error reply over the limit keeps its status, so a server error is still retried
  and its `Retry-After` heard; an error reply is given 10 seconds, not 300.
  The connection is cut when the time is up, even while the standard library is still
  reading the trailer lines of a chunked body.
- The source distribution leaves out the tests, and the release is built with an exact
  `setuptools`.

## 3.0.0b1

The first beta of 3.0.0. Its changes are listed under 3.0.0, which has the same code.

## 2.0.0b2 - 2026-03-16

Published to PyPI without a matching commit; the source here was recovered from
the published files.

### Changed

- A success response that is empty, or is neither JSON nor HTML, now returns an
  empty result instead of raising. This can make a failed scan look like a scan
  with no findings.
- An unknown severity is read as `info` instead of raising.
- A `scanHistoryId` that is not a number is read as missing instead of raising.
- A finding's `remediation` falls back to joined `fixSteps`, and its `type`
  falls back to `id`.
- Finding types are also read from the `data` field.
- A successful history delete without a message gets a default one.

## 2.0.0b1 - 2026-03-15

### Changed

- Moved to the v2 API.

## 0.1.0 - 2026-03-10

First release, for the v1 API.
