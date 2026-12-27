# VulnRadar Python SDK

The Python library for the [VulnRadar](https://vulnradar.dev) security scanning API: scan addresses and
crawl sites, read your scan history, download reports and check webhooks, with typed
results and errors. It uses version 4 of the API (`/api/v4`), so it needs a VulnRadar
server on 4.0 or later. If you host your own server on 3.9, install the previous release
with `pip install "vulnradar<4"`.

> Releases before version 3 (0.1.0, 2.0.0b1 and 2.0.0b2) call API versions that no
> longer exist and do not work. Version 0.1.0 also prints API responses
> to the console.

## Only scan what you may

Scan only sites you own or have written permission to test. Using this library means
using VulnRadar, under its [Terms of Service](https://vulnradar.dev/legal/terms),
[Acceptable Use Policy](https://vulnradar.dev/legal/acceptable-use) and
[Privacy Policy](https://vulnradar.dev/legal/privacy).

## What this library sends

It talks only to the server of the API address you configure,
`https://vulnradar.dev/api/v4` unless you change it (`client.version()` reads
`/api/version` on the same server). It sends your API key, what you pass to a call (such as the target and any
login details), and two headers naming the library: a `User-Agent` with the library and
Python versions, and `x-vulnradar-client` with the library version, which the server
records against the key. It has no analytics or other telemetry.

---

## Installation

Python 3.11 or newer.

```bash
pip install vulnradar
```

To install the development version from the repository:

```bash
pip install git+https://github.com/VulnRadar/Python-SDK
```

---

## Quickstart

```python
from vulnradar import VulnRadar

client = VulnRadar(api_key="your-api-key")

result = client.scan("https://example.com")

print(f"Total findings: {result.summary.total}")
print(f"Critical: {result.summary.critical}")

for finding in result.findings:
    print(f"[{finding.severity.value.upper()}] {finding.title}")
```

---

## Authentication

All requests are authenticated using a Bearer token in the `Authorization` header. Set
`VULNRADAR_TOKEN` in the environment, or pass the key when constructing the client:

```python
client = VulnRadar()                        # reads VULNRADAR_TOKEN
client = VulnRadar(api_key="your-api-key")
```

---

## Configuration

```python
client = VulnRadar(
    api_key="your-api-key",
    base_url="https://vulnradar.dev/api/v4",  # or set VULNRADAR_API_BASE
    timeout=30,  # seconds to wait for the server
    retries=2,   # extra attempts for reads
)
```

- `base_url` must point at version 4 of the API and use `https`. Plain `http` is accepted only for
  this computer (`localhost`, `127.0.0.1` or `::1`) and never goes through a proxy.
- Only reads are retried, after a network failure or a 5xx reply. A request that starts or
  deletes something is sent once. A `Retry-After` of up to 30 seconds is honoured; a longer
  one is reported to you instead.
- Redirects are never followed.
- Settings that cannot work, such as a missing key, raise `ValueError`.

---

## Running Scans

### Single URL Scan

The server runs a scan in the background. `scan()` starts it, asks every few seconds how
it is going, and returns the finished result. Asking does not use up any quota.

```python
from vulnradar import Scanner

result = client.scan("https://example.com")

# Optional: run only some scanners, keep the result out of the public directory,
# and wait no longer than two minutes.
result = client.scan(
    "https://example.com",
    scanners=[Scanner.HEADERS, Scanner.SSL],
    public=False,
    timeout=120,
)

print(result.id, result.url, result.scanned_at, result.duration_ms)

for finding in result.findings:
    print(finding.severity, finding.title)
    print(finding.description)
    for step in finding.fix_steps:
        print(" -", step)

if result.incomplete:
    print("Not everything was checked:", ", ".join(result.incomplete))
```

A scan without findings is not necessarily clean: check `result.incomplete`, which lists
what was not checked. `page-checks` means some checks failed to run, and
`crawl-pages-not-scanned` means a crawl left pages out, for example when your quota ran
out. `host-checks` marks one page of a crawl, read from the history: its DNS, TLS and
other host checks are in the result of the crawl. Findings your account marked as false positives are included, with
`finding.suppressed` set.

Scanner names are checked before anything is sent, because some servers accept a misspelt
one and then check nothing. The other options are `capture_screenshot`, `port_scan` (needs
a verified domain) and `team_ids`.

A target may be written without a scheme (`example.com`).

### Without waiting

```python
job = client.scans.start("https://example.com")

status = client.scans.status(job.id)
print(status.state, status.categories_completed, status.categories_total)

result = client.scans.wait(job.id, timeout=600)  # or client.scans.cancel(job.id)
```

`scan()` and `wait()` wait 960 seconds unless you pass `timeout`.
`wait()` raises `ScanFailedError` if the scan fails or is cancelled, and `ScanTimeoutError`
if it is still running after `timeout` seconds. A scan that times out keeps running, so you
can wait for it again. Errors raised while waiting carry the scan's id in `scan_id`.

### ScanResult fields

| Field | Type | Description |
|---|---|---|
| `id` | `str \| None` | The scan's id, 32 characters of text; `None` for a scan that was not saved |
| `url` | `str` | Scanned address |
| `findings` | `list[Finding]` | Security findings |
| `summary` | `Summary` | Finding counts by severity |
| `incomplete` | `list[str]` | What was not checked |
| `scanned_at` | `datetime \| None` | When the scan ran |
| `duration_ms` | `int \| None` | How long it took, in milliseconds |
| `response_headers` | `dict[str, str]` | HTTP headers from the target |
| `tags` | `list[str]` | Tags on the scan |
| `notes` | `str \| None` | Your notes |
| `raw` | `dict` | Everything the server sent, such as `siteGrade` or `dnsRecords` |

A `Finding` has `id`, `title`, `severity`, `description`, `category`, `evidence`,
`explanation`, `risk_impact`, `fix_steps`, `code_examples`, `references`, `suppressed`,
`remediation_status` and `raw`.

---

## Crawl Scans

Scan several pages of a site. Each page counts as one scan against your daily quota, and
your plan caps how many pages one crawl may take.

```python
result = client.scan_crawl("https://example.com")

print(f"Pages scanned: {result.pages_scanned}, skipped: {result.pages_skipped}")
print(f"Total findings: {result.summary.total}")

for page in result.pages:
    print(f"{page.url}: {page.summary.total} findings")
```

A `CrawlResult` is a `ScanResult` for the whole site, plus `pages`, `pages_discovered`,
`pages_scanned`, `pages_skipped` and `pages_unreachable`. You can name the pages to scan,
and start a crawl without waiting with `client.scans.start_crawl()`.

```python
result = client.scan_crawl(
    "https://example.com",
    urls=["https://example.com/login", "https://example.com/admin"],
)
```

Every page needs the scheme, host and port of the site, or `InvalidURLError` is raised
before anything is sent. A page that the server's access rules block is in
`result.pages_unreachable` with the reason, and `result.incomplete` says that pages are
missing. Servers on 4.0 leave such a page out without saying so: there, compare
`result.pages` and `result.pages_unreachable` with your list.

---

## Discover URLs

Discover all crawlable URLs for a target before running a crawl scan:

```python
discovery = client.discover_urls("https://example.com")

print(f"Found {discovery.total} URLs")
for url in discovery.urls:
    print(url)
```

---

## More Scanning

```python
# Queue many addresses. Wait for each with client.scans.wait(entry["id"]).
queued = client.scans.bulk(["https://example.com", "https://example.org"])
for entry in queued["results"]:
    print(entry["url"], entry.get("id") or entry.get("error"))

# Scan while signed in. This returns when the scan is done.
result = client.scans.authenticated(
    "https://example.com/account",
    {"method": "header", "headerName": "Authorization", "headerValue": "Bearer ..."},
)
print(result.summary.total, result.incomplete)

found = client.discovery.subdomains("example.com")["subdomains"]
names = [entry["subdomain"] for entry in found]
verdict = client.reputation("example.com")
demo = client.demo_scan("example.com")  # a few per day per network address
```

The login is sent to the server as you give it: `form` with `username` and `password`
(your domain must be verified; `loginUrl` and the field names are optional), `header`
with `headerValue`, or `cookie` with `cookies` as a list of `name` and `value`. If the
session was lost, `result.incomplete` includes `authenticated-session`.

`bulk()`, `subdomains()` and `reputation()` return the server's reply as a dictionary.
A reputation that is not `known` does not mean a host is safe.

With the server's AI turned on, you can review findings and summarise a scan:

```python
reviewed = client.scans.verify(result.id)
text = client.history.summary(result.id)
```

A reviewed finding has `raw["aiVerdict"]`. If the review gave no verdict, the call raises
`UnexpectedResponseError` instead of returning findings that look approved. If it covered
only some findings, the others keep the verdict of an earlier review.

---

## Webhooks

A webhook tells an address of yours about finished scans. Managing them here needs a server
on 4.2 or newer, and a key with the `webhook:read`, `webhook:write` and `scan:read`
permissions. No key has the first two until you turn them on.

```python
hook = client.webhooks.create(
    "https://example.com/hooks/vulnradar",
    name="CI",
    events=["scan.completed"],  # or "scan.regressed"
    min_severity="high",  # only scans with a finding this severe or worse
)
save_secret(hook.id, hook.secret)  # your own function: the secret is shown only this once

for attempt in client.webhooks.deliveries(hook.id):
    print(attempt.event, attempt.http_status, attempt.attempted_at)

client.webhooks.update(hook.id, active=False)  # pause it
client.webhooks.delete(hook.id)
```

`scan.regressed` is sent when a scan has new critical or high findings. It needs a plan with
regression alerts: without one the server accepts it and sends nothing. Discord, Slack and
Teams addresses are recognised by themselves, and need a plan with chat alerts. The server never repeats a webhook's address, only its host in `url_host`. After
several failed deliveries in a row it pauses the webhook, and `paused_by_system` is `True`.

### Check a delivery

Check each delivery against your webhook's secret, using the raw request body:

```python
from vulnradar import verify_webhook


def handle(body: bytes, headers: dict[str, str]) -> int:
    if not verify_webhook("your-webhook-secret", body, headers):
        return 401
    return 204
```

Servers from 4.0 also sign a timestamp. If yours does, pass `require_timestamp=True`, so
an old delivery cannot be sent to you again. Before 4.0, test deliveries are not signed.

A valid signature does not make a delivery new: anyone who saw one can send it again
within the five minutes `tolerance` allows (`tolerance=` changes that), and servers
also repeat deliveries themselves. Keep the `X-VulnRadar-Delivery` header of each
delivery you handled and ignore one you have seen.

---

## Scan History

GitHub repository scans are not part of this history.

### List scans

```python
page = client.history.list(limit=20, query="example.com")

print(f"{page.matched} scans match")
for scan in page.scans:
    if scan.summary is None:
        print(scan.id, scan.url, scan.status)
    else:
        print(scan.id, scan.url, f"{scan.summary.total} findings")
```

`summary` and `findings_count` are `None` for a scan that is still running or failed, so it
never looks like a scan without findings. A finished scan can still be partial: check
`scan.incomplete` before calling it clean. For a crawl, check `incomplete` on
`history.get()`, because the list does not count pages that could not be read. Each page
of a crawl also has a row of its own, which is always `incomplete`: the host checks are in
the crawl's row.

`iterate()` goes through every page for you; each page uses one request of your key's
quota. A scan that finishes while you iterate can be missed.

```python
for scan in client.history.iterate(tag="nginx"):
    print(scan.id, scan.url, scan.scanned_at)
```

### Read one scan

```python
scan_id = "0123456789abcdef0123456789abcdef"  # from a result's id or the history
result = client.history.get(scan_id)

print(result.url)
for finding in result.findings:
    print(finding.title, finding.severity)
```

A crawl comes back as a `CrawlResult`. A scan that is still running or failed raises
`NoResultError`.

### Download a report

```python
from pathlib import Path

from vulnradar import ReportFormat

report = client.history.report(scan_id, ReportFormat.PDF)

Path("report.pdf").write_bytes(report.content)
if report.incomplete:
    print("Not everything was checked:", report.incomplete)
```

A report takes two requests: the scan is read first, to tell what it did not check. One
that is still running or failed raises `NoResultError`.

The formats are `JSON`, `SARIF`, `PDF`, `MARKDOWN`, `COMPLIANCE` and `CSV`.
`include_suppressed` keeps findings marked as false positives, and `apply_triage` applies
your triage.

### Compare two scans

This and the two sections below it need a server on 4.2 or newer.

```python
changes = client.history.compare(scan_id)  # with the scan of the same address before it

for finding in changes.added:
    print("New:", finding.title, finding.severity)
if changes.before.incomplete or changes.after.incomplete:
    print("One of the scans is partial, so not every difference is a real one.")
```

`compare(scan_id, other_id)` compares any two finished scans. `before` is always the older one.
A finding is also in `removed` if the newer scan did not check for it, and in `added` if the
older one did not. `incomplete` here does not count a port scan that could not run or pages of
a crawl that could not be read: `history.get()` does.

### Track a finding

```python
from datetime import date

client.history.set_finding_status(
    scan_id, finding.id, "in_progress", note="Waiting for the host", due_at=date(2027, 1, 31)
)
client.history.set_finding_status(scan_id, finding.id, "fixed")  # keeps the note and date
```

The status is `open`, `in_progress`, `fixed`, `accepted_risk` or `wont_fix`. It holds on every
scan of the same address, and `finding.remediation_status` shows it. `open` clears the note
and date too. The key needs the `finding:write` permission.

### Get the screenshot

```python
picture = client.history.screenshot(scan_id)  # for a scan with capture_screenshot=True
Path("page.jpg").write_bytes(picture.content)
```

A scan without a picture raises `NotFoundError`.

### Change or delete

```python
client.history.update(scan_id, notes="Checked", public=False)

client.history.delete(scan_id)
client.history.delete_all(confirm=True)  # every scan, and it cannot be undone
```

Deleting needs a key with the `scan:delete` permission, which new keys do not have.

### Share and tag

These need a server on 4.1 or newer.

```python
link = client.history.share(scan_id, expires_in_days=30)  # 7, 30, 90 or None for never
print(link.url, link.expires_at)
client.history.unshare(scan_id)

tags = client.history.add_tag(scan_id, "production")
tags = client.history.remove_tag(scan_id, "production")
```

Anyone with the link can read the scan. A new link never expires unless you say so. The key
needs the `share:write` or `tag:write` permission.

---

## Badges, Schedules and Domains

These need a server on 4.1 or newer, and a key with the permission for each: `badge:read`,
`badge:write`, `schedule:read`, `schedule:write`, `domain:read` and `domain:write`. No key
has them until you turn them on. Without one, a call raises `ForbiddenError`.

```python
# A badge follows the newest public scan of a site you have scanned.
badge = client.badges.create("https://example.com")
print(badge.image_url, badge.report_url)
if badge.options:  # changing the look needs a plan with the badge builder
    client.badges.set_options(badge.token, {**badge.options, "theme": "light"})
client.badges.revoke(badge.token)

# Scan a site every Monday between 03:00 and 04:00 UTC. For day_of_week, 0 is Sunday.
schedule = client.schedules.create(
    "https://example.com", frequency="weekly", day_of_week=1, hour_utc=3, public=True
)
client.schedules.update(schedule.id, active=False)  # pause it
client.schedules.delete(schedule.id)

# Prove that a domain is yours.
domain = client.domains.add("example.com")
print(domain.record_name, domain.record_value)  # publish this TXT record first
check = client.domains.verify(domain.id)
print(check.verified, check.error)
```

`badges.list()`, `schedules.list()` and `domains.list()` return what you have. A site has one
running schedule, so `schedules.create()` returns an existing one unchanged: use `update()` to
change it. Schedules are private unless you pass `public=True`, and a badge never shows a
private result: it stays on the last public one. With `keep_latest_only=True` every run that
works deletes the site's older scheduled results, and the key also needs `scan:delete`. A
domain can only be removed on the website.

Port scans and active probes need a verified domain and one thing more: the web server
itself must answer `record_value` at `/.well-known/vulnradar-verify/<token>`, where the token
is the part of it after `=`. On a server before 4.2.6, save the value before you verify,
because it is `None` afterwards. A scheduled port scan without that proof is left out. From
server 4.2 on, `result.incomplete` then has `port-scan`; before that, only a missing
`raw["portScan"]` shows it.

With `ai_review=True`, a schedule has AI check the findings of every run and write a summary.
It uses your AI allowance and then your credits, or your own AI key. It needs `scan:write` as
well, and works from server 4.2.2 on. Older servers ignore it: `schedule.ai_review` is then `None`.

---

## Account

```python
account = client.me()

print(account.plan, account.scopes, account.quota)
```

`scopes` is what the key may do. `quota` holds the scans and requests used and left, where
a limit of `None` means unlimited, and is `None` if the server could not read it. This is a
cheap way to test a key.

`client.metadata.plan_limits()` returns every plan's limits, by plan and then by name, such as
`limits["pro"]["dailyScans"]`. `None` means unlimited, and 0 that the plan does not include it.

---

## Finding Types

Retrieve the full catalog of supported finding types:

```python
catalog = client.metadata.finding_types()

print(f"Total types: {catalog.count}")

for ft in catalog.types:
    print(f"[{ft.severity.value}] {ft.title} ({ft.category})")
```

---

## Version Check

```python
info = client.version()

print(info.current)  # "4"
print(info.api)      # the API versions the server offers
```

Servers on 4.0 tell an API key only the major version: `latest` and `engine` are `None` and
`status` is `unknown`.

---

## Error Handling

All exceptions inherit from `VulnRadarError`:

```python
from vulnradar import (
    AuthenticationError,
    NetworkError,
    NotFoundError,
    RateLimitError,
    VulnRadar,
    VulnRadarError,
)

client = VulnRadar()

try:
    result = client.history.get(scan_id)
except AuthenticationError:
    print("Invalid or revoked API key.")
except NotFoundError:
    print("No such scan.")
except RateLimitError as e:
    print(f"Rate limited ({e.kind}). Retry after: {e.retry_after} seconds.")
except NetworkError as e:
    print(f"No reply: {e.message}")
except VulnRadarError as e:
    print(e.message, e.status_code, e.code, e.request_id)
```

Every error has `message`, `status_code`, `code` (the server's error code), `request_id`,
`retry_after` and `body` (the server's reply). Those the server did not send are `None`, and
`body` is empty.

### Exception Reference

| Exception | HTTP status | Description |
|---|---|---|
| `AuthenticationError` | 401 | Invalid or missing API key |
| `BadRequestError` | 400 | Malformed request or invalid parameters |
| `ForbiddenError` | 403 | Authenticated but not permitted |
| `NotFoundError` | 404 | Requested resource does not exist |
| `UnprocessableEntityError` | 422 | The target could not be processed |
| `RateLimitError` | 429 | A rate limit or quota is used up |
| `ServerError` | 5xx | Error on the server's side |
| `NetworkError` | none | No complete reply arrived |
| `RequestTimeoutError` | none | A `NetworkError`: no answer in time. A change may still have happened |
| `UnexpectedResponseError` | any | A redirect, or a reply that cannot be understood |
| `NoResultError` | none | An `UnexpectedResponseError`: a stored scan has no result |
| `ScanFailedError` | none | A scan failed or was cancelled |
| `ScanTimeoutError` | none | A scan did not finish in the time allowed |
| `InvalidURLError` | none | A target failed the check made before sending |
| `VulnRadarError` | other | The base class, also used for statuses such as 402, 409 and 413 |

---

## Rate Limits

A `RateLimitError` says which limit was reached in `kind`:

| `RateLimitKind` | Limit |
|---|---|
| `API_QUOTA` | The key's requests per 24 hours |
| `DAILY_SCANS` | The plan's scans per day |
| `CONCURRENT_SCANS` | Too many scans running at once |
| `TARGET` | Too many scans of one target domain |
| `BULK` | Too many bulk requests |
| `OTHER` | A short-term limit, or one the server did not name |

`limit`, `used`, `remaining`, `resets_at` and `retry_after` are filled in when the server
sends them and are `None` otherwise. A rate-limited request is not retried automatically.
How large each limit is depends on your plan; see the
[API documentation](https://vulnradar.dev/docs/api).

---

## Severity Enum

```python
from vulnradar import Severity

Severity.CRITICAL  # "critical"
Severity.HIGH      # "high"
Severity.MEDIUM    # "medium"
Severity.LOW       # "low"
Severity.INFO      # "info"
Severity.UNKNOWN   # a level this version of the SDK does not know
```

Filter findings by severity:

```python
critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
```

---

## Best Practices

**Handle rate limits gracefully:**

```python
import time

from vulnradar import RateLimitError, VulnRadar

client = VulnRadar()


def read_scan(scan_id: str):
    try:
        return client.history.get(scan_id)
    except RateLimitError as e:
        # Wait out a short limit. A daily one can take hours, so report it.
        if e.retry_after is None or e.retry_after > 60:
            raise
        time.sleep(e.retry_after)
        return client.history.get(scan_id)
```

**Pre-discover pages before crawling:**

```python
discovery = client.discover_urls("https://example.com")
if discovery.total > 0:
    # Keep within your plan's pages per crawl.
    result = client.scan_crawl("https://example.com", urls=discovery.urls[:25])
```

---

## Contributing and security

See [CONTRIBUTING.md](https://github.com/VulnRadar/Python-SDK/blob/main/CONTRIBUTING.md). Report security problems as described in
[SECURITY.md](https://github.com/VulnRadar/Python-SDK/blob/main/SECURITY.md), not in a public issue. Changes are listed in the
[changelog](https://github.com/VulnRadar/Python-SDK/blob/main/CHANGELOG.md).

---

## License

MIT. See [LICENSE](https://github.com/VulnRadar/Python-SDK/blob/main/LICENSE) for details.

VulnRadar, operated by WSLATL LLC (a Missouri limited liability company, doing business as VulnRadar).
