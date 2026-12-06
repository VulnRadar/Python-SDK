"""Facts about the package itself that a release depends on."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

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


def project_table() -> dict[str, Any]:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)


def test_the_oldest_urllib3_allowed_has_no_known_advisory() -> None:
    # 2.8.0 is the first release with every published fix.
    assert "urllib3>=2.8.0" in project_table()["project"]["dependencies"]


def test_the_release_is_built_with_an_exact_setuptools() -> None:
    requires = project_table()["build-system"]["requires"]

    assert all("==" in requirement for requirement in requires)


def test_the_source_distribution_leaves_the_tests_out() -> None:
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")

    assert "prune tests" in manifest
