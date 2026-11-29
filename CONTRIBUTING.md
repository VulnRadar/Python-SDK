# Contributing

## Setup and checks

Development uses [uv](https://docs.astral.sh/uv/) and Python 3.11 or newer. Create a
branch, and before opening a pull request run:

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org/). Add a line
to `CHANGELOG.md` for anything a user would notice.

## How the code is laid out

| Path | What it holds |
|---|---|
| `vulnradar/client.py` | The `VulnRadar` class, the entry point |
| `vulnradar/services/` | One class per group of API calls |
| `vulnradar/models/` | Replies turned into objects |
| `vulnradar/http.py` | The only code that sends requests: key, retries, errors |
| `vulnradar/replies.py` | Turns an unreadable reply into an error |
| `vulnradar/webhooks.py` | Webhook signature check |
| `tests/` | Offline tests; `tests/samples.py` holds server replies |

Two rules matter more than the rest:

- A scan that is unfinished, failed or only partly checked must never look clean. Raise,
  or name what is missing in `incomplete`.
- A request that starts, changes or deletes something is sent once, and the key goes only
  to the configured address.

The server's source is [VulnRadar/vulnradar.dev](https://github.com/VulnRadar/vulnradar.dev).
Write test replies from its routes, not from what the SDK expects.

## Live tests

`tests/live` calls a real server, spends scan quota and deletes the scans it creates.
Run it only on purpose, against a site you may scan, with a key in `VULNRADAR_TOKEN`:

```bash
uv run pytest -m live
```

`VULNRADAR_API_BASE` points it at another server and `VULNRADAR_TEST_URL` changes the
target. Crawls need several scans of quota.

## Releasing

Once, before the first release:

- In the repository settings, give the `pypi` environment a required reviewer and allow
  deployments from tags matching `v*` only, and add a tag ruleset so that only
  maintainers can create such tags. This is required: the checks in the workflow come from
  the tagged commit, so only these settings stop someone with write access from releasing
  other code.
- On PyPI, an owner of the `vulnradar` project adds a trusted publisher: GitHub owner
  `VulnRadar`, repository `Python-SDK`, workflow `release.yml`, environment `pypi`.

For each release:

1. In one pull request, set `version` in `pyproject.toml`, run `uv lock`, and give the
   version its section in `CHANGELOG.md`.
2. Run the live tests.
3. After merging, publish a GitHub release from `main`. The tag is `v` plus the version,
   the title is the same, and the body is that changelog section. Mark betas as
   pre-releases.

```bash
gh release create v3.0.0b1 --target main --title v3.0.0b1 --notes-file notes.md --prerelease
```

Publishing the release builds, checks and uploads the package.

To roll back, yank the version on PyPI (the files stay, but `pip` stops choosing it) and
release a fixed one. A version number cannot be used twice.
