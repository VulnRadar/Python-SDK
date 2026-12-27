# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Dates are the upload
dates on PyPI (UTC).

## Unreleased

## 4.2.1

Follows VulnRadar 4.2.6. The new probe was checked against the code of that server, not with a
real scan.

### Added

- The probe `active-probes:sqli-time` is accepted, for servers from 4.2.6. It runs only when
  you name it.

### Changed

- The documentation says that `Domain.record_value` stays readable after the domain is
  verified, on servers from 4.2.6.

## 4.2.0

Covers what VulnRadar 4.2 adds to its API. Servers on 4.0 and 4.1 keep working, but have none
of the new calls, which raise `NotFoundError` there.

It has been tested against running servers on VulnRadar 4.2.4, 4.2.0 and 4.1.0.

### Added

- `client.webhooks` lists, makes, changes, pauses and deletes webhooks, and shows what they
  sent. The secret of a new one is in the result of `create()` and nowhere else.
- `history.compare()` says what changed between two scans.
- `history.set_finding_status()` records what you did about a finding, with a note, an
  assignee and a date.
- `history.screenshot()` downloads the picture taken with a scan.
- Schedules have `ai_review`, on servers from 4.2.2.
- The probes `active-probes:path-traversal`, `active-probes:sqli-boolean` and
  `active-probes:crlf-injection` (servers from 4.1) and `active-probes:xss-parameter` (from
  4.2.5) are accepted. They run only when you name them.

A key needs the permission for some of these: `webhook:read`, `webhook:write` and
`finding:write`. No key has them until you turn them on, and without one the call raises
`ForbiddenError`.

### Changed

- A scan whose port scan was asked for but could not run has `port-scan` in `incomplete`, on
  servers from 4.2. Such a scan looked complete before.

## 4.1.0

Covers what VulnRadar 4.1 adds to its API. Servers on 4.0 keep working, but have none of the
calls under Added, which raise `NotFoundError` there.

It has been tested against running servers on VulnRadar 4.1.0 and 4.0.1.

### Added

- `client.badges` lists, makes, changes and turns off the badges of your sites.
- `client.schedules` lists, makes, changes, pauses and deletes scans that run by themselves.
  A wrong time or frequency raises `ValueError`, because the server would quietly use one of
  its own choice.
- `client.domains` lists and adds domains and checks their DNS record.
- `history.share()` and `history.unshare()` make and end a scan's share link.
- `history.add_tag()` and `history.remove_tag()` change a scan's tags.

A key needs the permission for each of these, such as `badge:read`. No key has them until you
turn them on, and without one the call raises `ForbiddenError`.

### Changed

- `metadata.plan_limits()` reads version 4 of the API, so it goes on working when version 3
  ends on 24 June 2027. On a server before 4.1 it still reads version 3. An unlimited value
  is now `None`, where it was -1.
- `scans.bulk()` takes up to 250 addresses, where it stopped at 100, and waits up to 330
  seconds for the answer. Your plan or the server may allow fewer.

### Fixed

- A server on 4.1 names the pages it left out of a crawl because of its access rules. They
  are in `pages_unreachable`, and the result is marked as incomplete.

## 4.0.0

Moves the library to version 4 of the API (`/api/v4`), the public API of VulnRadar 4.0.
It needs a VulnRadar server on 4.0 or later. A server on 3.9 keeps working with 3.0.0,
which calls API version 3.

It has been tested against the server's source code and against a running VulnRadar
4.0.1, where the 12 live tests pass.

### Upgrading from 3.0.0

- The default `base_url` is `https://vulnradar.dev/api/v4`. A `base_url` that points at
  another version, such as `/api/v3`, raises `ValueError`, because the replies differ.
  That includes one in `VULNRADAR_API_BASE`.
- A scan has one id, the 32 character text `id`. Numbers are not accepted any more, and a
  number you stored from 3.0 has to be swapped once for the `id` in the history list. Every
  call that takes a scan id (`scans.status()`, `wait()`, `cancel()`, `verify()` and
  `history.get()`, `update()`, `summary()`, `delete()`, `report()`) takes only that, and
  raises `ValueError` before sending anything for anything else.
- `ScanJob.id` is that text id and `ScanJob.public_id` is gone. `ScanResult.id` replaces
  `scan_history_id` and `public_id`, and is `None` for a scan that was not saved.
  `CrawlPage.scan_history_id` is gone.
- `scans.bulk()` answers `submitted`, `queued`, `failed`, `skipped` and `results`, without
  `total`. A queued row has `id` where it had `scanId`, and an address that cannot be
  scanned gets a row with `error` and `code` instead of being left out.
- `Account.bulk_scan_urls` is `None` for no limit, and so are a `limit` or `remaining` in
  `Account.quota`.
- `ScanStatus.error` is the scan's `errorMessage`, and `HistoryScan.id` is always text.
- `version()` tells an API key only the server's major version, such as `4`. `engine` and
  `latest` are `None`.
- `vulnradar.utils.scan_id.scan_id_segment()` takes only a scan id, and no longer a name.
  The looser check that remains for the request id of a subdomain search is
  `request_id_segment()` in the same module.

### Changed

- Starting a scan, a crawl or a bulk batch is answered with 202, and the library reads
  the new reply shapes: the history list's camelCase keys, the error envelope with its
  `code` and `details`, and the figures of a rate limit from `details`.
- `scans.verify()` names the scan as `scanId`, and `scans.cancel()` checks that the scan
  is now `failed` with `failureKind` `cancelled`.
- The probes `active-probes:api-methods` and `active-probes:graphql-depth` are accepted.
- The README, the security policy and the package's maintainer name say that VulnRadar is
  operated by WSLATL LLC. The license is unchanged.

### Fixed

- A page named for a crawl without a scheme was left out by the server without a word, and
  the crawl looked complete. It now gets `https://`, and a page on another origin raises
  `InvalidURLError`.
- One page of a crawl, read from the history, no longer looks like a complete scan. It had
  no host checks such as DNS and TLS, so `incomplete` holds `host-checks`, and is `True`
  in the history list.
- `scans.verify()` raises when the review gave no verdict, also if the findings still carry
  verdicts of an earlier one.

### Known limits

- `metadata.plan_limits()` still reads `/api/v3/billing/plan-limits`, because API version
  4 has no public address for it. It stops working when vulnradar.dev ends API version 3,
  on 24 June 2027, and then raises an error.
- The server does not say when it leaves a named page out of a crawl because of its access
  rules. Compare `pages` and `pages_unreachable` with the pages you named.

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
