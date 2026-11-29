"""Facts about the package itself that a release depends on."""

from __future__ import annotations

import tomllib
from pathlib import Path

import vulnradar

ROOT = Path(__file__).resolve().parent.parent


def project_version() -> str:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return str(tomllib.load(handle)["project"]["version"])


def test_the_reported_version_matches_pyproject() -> None:
    assert vulnradar.__version__ == project_version()


def test_the_changelog_covers_the_version() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    assert f"## {project_version()}" in changelog


def test_the_package_has_its_typing_marker() -> None:
    # That the built wheel carries it is checked by the build workflow.
    assert (Path(vulnradar.__file__).parent / "py.typed").is_file()


def test_every_public_name_exists() -> None:
    missing = [name for name in vulnradar.__all__ if not hasattr(vulnradar, name)]

    assert missing == []
