# VulnRadar Python SDK

A Python SDK for the [VulnRadar](https://vulnradar.dev) security scanning API.

> **This SDK is being rebuilt and does not work yet.** Every release published so far
> (0.1.0, 2.0.0b1 and 2.0.0b2) calls the retired v1 or v2 API. Against vulnradar.dev
> today, only `client.version()` succeeds in them. Version 0.1.0, which
> `pip install vulnradar` currently installs, also prints each successful API response to
> the console, so avoid it. Until a new release is out, call the
> [v3 API](https://vulnradar.dev/docs/api) directly.
>
> The code on `main` calls the v3 API but cannot yet follow a scan to its end:
> `scan()` and `scan_crawl()` start the scan and then raise `UnexpectedResponseError`,
> and `history.list()` cannot read the current reply. The sections on authentication,
> configuration, errors and rate limits describe `main`. The others still describe the
> old releases.

---

## Overview

VulnRadar scans web targets for security vulnerabilities, exposing findings categorized by severity (critical, high, medium, low, info). This SDK wraps the REST API with:

- Full type hints and dataclass-based response models
- Automatic authentication header injection
- Structured error handling with custom exceptions
- Rate limit awareness via response header parsing
- Configurable timeout and retry logic
- Support for single scans, deep crawl scans, URL discovery, and history retrieval

---

## Installation

```bash
pip install vulnradar
```

The releases on PyPI require Python 3.10 or newer. The code on `main` requires Python 3.11 or
newer.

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
    base_url="https://vulnradar.dev/api/v3",  # or set VULNRADAR_API_BASE
    timeout=30,  # seconds to wait for the server
    retries=2,   # extra attempts for reads
)
```

- `base_url` must include the API path and use `https`. Plain `http` is accepted only for
  this computer (`localhost`, `127.0.0.1` or `::1`) and never goes through a proxy.
- Only reads are retried, after a network failure or a 5xx reply. A request that starts or
  deletes something is sent once. A `Retry-After` of up to 30 seconds is honoured; a longer
  one is reported to you instead.
- Redirects are never followed.
- Settings that cannot work, such as a missing key, raise `ValueError`.

---

## Running Scans

### Single URL Scan

```python
result = client.scan("https://example.com")

# Optional: run only selected scanners.
result = client.scan("https://example.com", scanners=["headers", "ssl"])

print(result.url)
print(result.scanned_at)
print(result.duration)
print(result.scan_history_id)

for finding in result.findings:
    print(finding.type, finding.severity, finding.title)
    print(finding.description)
    print(finding.remediation)
```

Supported target protocols: `http://`, `https://`, `ws://`, `wss://`, `ftp://`, `ftps://`.

**ScanResult fields:**

| Field              | Type                  | Description                        |
|--------------------|-----------------------|------------------------------------|
| `url`              | `str`                 | Scanned URL                        |
| `scanned_at`       | `datetime`            | Timestamp of the scan              |
| `duration`         | `float`               | Scan duration in seconds           |
| `findings`         | `list[Finding]`       | List of security findings          |
| `summary`          | `Summary`             | Aggregated finding counts          |
| `response_headers` | `dict[str, str]`      | HTTP headers from the target       |
| `scan_history_id`  | `int \| None`         | ID in scan history                 |
| `notes`            | `str \| None`         | Optional scan notes                |

---

## Crawl Scans

Perform a deep crawl across multiple pages of a target:

```python
result = client.scan_crawl("https://example.com")

print(f"Pages scanned: {result.crawl.total_pages}")
print(f"Total findings: {result.crawl.total_findings}")

for page in result.pages:
    print(f"{page.url}: {page.summary.total} findings")
```

You can also provide a list of specific URLs to include:

```python
result = client.scan_crawl(
    "https://example.com",
    urls=["https://example.com/login", "https://example.com/admin"],
)
```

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

## Scan History

### List Recent Scans

```python
history = client.history.list()

for scan in history.scans:
    print(scan.id, scan.url, scan.scanned_at)
    print(f"  Findings: {scan.findings_count}")
```

### Get a Specific Scan

```python
result = client.history.get(123)

print(result.url)
for finding in result.findings:
    print(finding.title, finding.severity)
```

### Delete a Scan

```python
deleted = client.history.delete(123)
print(deleted.success)
print(deleted.message)
```

---

## Finding Types

Retrieve the full catalog of supported finding types:

```python
catalog = client.metadata.finding_types()

print(f"Version: {catalog.version}")
print(f"Total types: {catalog.count}")

for ft in catalog.types:
    print(f"[{ft.severity.value}] {ft.title} ({ft.category})")
```

---

## Version Check

```python
info = client.version()

print(info.current)
print(info.latest)
print(info.engine)
print(info.status)
```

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
    result = client.history.get(123)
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


def read_scan(scan_id: int):
    try:
        return client.history.get(scan_id)
    except RateLimitError as e:
        # Wait out a short limit. A daily one can take hours, so report it.
        if e.retry_after is None or e.retry_after > 60:
            raise
        time.sleep(e.retry_after)
        return client.history.get(scan_id)
```

**Use history to avoid redundant scans:**

```python
history = client.history.list()
already_scanned = {s.url for s in history.scans}

if target_url not in already_scanned:
    result = client.scan(target_url)
```

**Pre-discover URLs before crawling:**

```python
discovery = client.discover_urls("https://example.com")
if discovery.total > 0:
    result = client.scan_crawl("https://example.com", urls=discovery.urls)
```

---

## Contributing

Development uses [uv](https://docs.astral.sh/uv/). Fork the repository, create a branch, and
before opening a pull request run:

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

These tests never touch the network. The tests in `tests/live` call a real server, spend scan
quota and delete the scans they create. Run them only on purpose, with a key in
`VULNRADAR_TOKEN`:

```bash
uv run pytest -m live
```

`VULNRADAR_API_BASE` points them at another server and `VULNRADAR_TEST_URL` changes the scan
target. Until the rebuild is finished they are expected to fail.

---

## License

MIT. See [LICENSE](LICENSE) for details.
