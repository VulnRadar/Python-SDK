# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Dates are the upload
dates on PyPI (UTC).

## Unreleased

### Added

- The package ships `py.typed`, so type checkers use its annotations.
- `VULNRADAR_TOKEN` and `VULNRADAR_API_BASE` are used when `api_key` or
  `base_url` is not given.
- `NetworkError`, `RequestTimeoutError`, `UnexpectedResponseError` and
  `RateLimitKind`. `RateLimitInfo` is exported.
- Errors carry `code`, `request_id`, `retry_after` and `body`, and a
  `RateLimitError` says which limit was reached in `kind`.
- `client.scans` starts scans and crawls, reports their progress, waits for them
  and cancels them, with `ScanJob`, `ScanStatus`, `ScanState` and `ScanOptions`.
- `ScanFailedError` and `ScanTimeoutError`. An error raised while waiting names
  the scan in `scan_id`.
- Scan options: `public`, `capture_screenshot`, `port_scan` and `team_ids`.
- `Scanner` lists the scanner names.
- Results keep the server's whole reply in `raw`, and have `public_id`,
  `incomplete` and `tags`. Findings have their category, evidence, fix steps,
  `suppressed` and `remediation_status` among other details.
- History can be searched, paged and iterated, and scans changed, deleted all at
  once or downloaded as reports: `history.iterate()`, `update()`,
  `delete_all()` and `report()`, with `ScanSettings`, `Report` and
  `ReportFormat`.
- `client.me()` returns the `Account` behind the key, and
  `metadata.plan_limits()` the published plan limits.
- Bulk and signed-in scans (`scans.bulk()`, `scans.authenticated()`), AI review
  (`scans.verify()`, `verify_batch()`, `history.summary()`), subdomain search
  (`discovery.subdomains()`, `subdomain_progress()`), `reputation()`,
  `demo_scan()` and `verify_webhook()`.
- `incomplete` holds `authenticated-session` when a login was lost.
- `NoResultError` for a stored scan that is still running or failed, raised by
  `history.get()` and `history.report()`. A `Report` says what the scan did not
  check in `incomplete`.

### Changed

- The client calls the v3 API. `scan()` and `scan_crawl()` wait for the
  background scan to finish, for 960 seconds unless `timeout` says otherwise.
- Scanner names are checked before a scan is sent.
- `ScanResult.duration` is now `duration_ms`, in milliseconds, and
  `scanned_at` is `None` when the server gives no time.
- `CrawlResult` is a `ScanResult` with `pages`, `pages_discovered`,
  `pages_scanned`, `pages_skipped` and `pages_unreachable`.
- `CrawlPage.duration` is now `duration_ms`, and `ScanResult`, `Finding` and
  `CrawlPage` take different constructor arguments.
- `incomplete` also holds `page-checks` when checks failed to run, and
  `crawl-pages-not-scanned` when a crawl left pages out, for servers that do not
  say so themselves.
- Summary counts that are not numbers are an error.
- `history.list()` takes keyword arguments and returns `total`, `matched`,
  `limit`, `offset` and `truncated` beside the scans.
- `HistoryScan.id` is the text id, `duration` is `duration_ms`, `tags` are
  names, `scanned_at` may be `None`, and `summary` and `findings_count` are
  `None` without a result. `notes` is gone: the list does not send it.
- `history.get()` returns a `CrawlResult` for a crawl.
- `FindingTypesResult` has `categories` instead of `version`, and
  `FindingType` has `description`, cannot be changed and compares all its fields.
- `VersionInfo.latest` and `engine` may be `None`, `status` is `unknown` when
  missing, and it also has `release_url`, `api` and `raw`.
- `HistoryList` and `FindingTypesResult` have no default values, and a delete
  reply must say `true` or `false`.
- An unfamiliar severity is `Severity.UNKNOWN`, not `info`.
- Targets without a scheme, with punycode or underscore host names, or using any
  scheme the server knows are no longer rejected.
- `retries` counts the attempts after the first, with a default of 2, and only
  reads are retried.
- `discover_urls()` adds `https://` to an address without a scheme.
- A web page in reply raises `UnexpectedResponseError`, not
  `AuthenticationError`.
- A reply without the fields a result needs raises `UnexpectedResponseError`
  instead of giving an empty result.
- Rate limit figures the server did not send are `None`, not zero.
- A missing or unusable key, address or number raises `ValueError` when the
  client is created. `base_url` must include the API path.
- `history.get()` and `history.delete()` raise `ValueError` for an id holding
  anything but letters, digits, `_` and `-`.
- `timeout` may be a fraction of a second.
- Python 3.11 or newer is required.
- `requests` 2.33.0 or newer is required, which leaves out PYSEC-2026-2275.
- `Severity` is a `StrEnum`: `str()` and f-strings now give the value, such as
  `high`.
- `__version__` is read from the installed package, and is `unknown` when the
  source is used without being installed.
- The README now says that no published release works with the current API.

### Removed

- `Finding.type`, which the server never sends, and `Finding.remediation`; use
  `fix_steps` and `remediation_status`.
- `CrawlInfo`, `CrawlResult.crawl` and `CrawlPage.response_headers`.
- `vulnradar.utils.parse_rate_limit_headers`, and the `VERSION_URL` and
  `RATE_LIMIT_*_HEADER` constants.

### Fixed

- `vulnradar.__version__` reports the same version as the package metadata.
- Network failures, unreadable replies and odd rate limit headers raise SDK
  errors instead of other exceptions.
- The version address keeps the path prefix of a self-hosted `base_url`.
- `history.get()` sets `scan_history_id`, and a cut-short crawl read from
  history is marked incomplete.
- `history.list()` reads the server's replies, and finding types are no longer
  equal just because one field matches.

### Security

- A request that starts or deletes something is never sent twice.
- `base_url` must use `https`, except for this computer, and a plain `http`
  request never goes through a proxy.
- Redirects are not followed.
- The key is not shown when the client's settings are printed, and a `.netrc`
  entry cannot replace it.
- A scan id cannot change the address of a request.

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
