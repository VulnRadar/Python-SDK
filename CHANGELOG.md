# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Dates are the upload
dates on PyPI (UTC).

## Unreleased

### Added

- The package ships `py.typed`, so type checkers use its annotations.

### Changed

- Python 3.11 or newer is required.
- `requests` 2.33.0 or newer is required, which leaves out PYSEC-2026-2275.
- `Severity` is a `StrEnum`: `str()` and f-strings now give the value, such as
  `high`.
- `__version__` is read from the installed package, and is `unknown` when the
  source is used without being installed.
- The timestamp filled in when a reply has none is timezone-aware (UTC).
- The README now says that no published release works with the current API.

### Fixed

- `vulnradar.__version__` reports the same version as the package metadata.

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
