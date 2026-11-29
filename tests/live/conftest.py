"""Fixtures for the tests that call a real server.

They run only when asked for with ``pytest -m live``, and are skipped unless
``VULNRADAR_TOKEN`` is set. They spend quota, and they delete the scans they
create. ``VULNRADAR_API_BASE`` and ``VULNRADAR_TEST_URL`` change the server and
the scan target.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import suppress

import pytest

from vulnradar import VulnRadar


@pytest.fixture(scope="session")
def api_key() -> str:
    key = os.getenv("VULNRADAR_TOKEN")
    if not key:
        pytest.skip("set VULNRADAR_TOKEN to run the live tests")
    return key


@pytest.fixture(scope="session")
def target_url() -> str:
    return os.getenv("VULNRADAR_TEST_URL", "https://example.com")


@pytest.fixture(scope="session")
def client(api_key: str) -> VulnRadar:
    base_url = os.getenv("VULNRADAR_API_BASE")
    if base_url:
        return VulnRadar(api_key=api_key, base_url=base_url, timeout=90)
    return VulnRadar(api_key=api_key, timeout=90)


@pytest.fixture(scope="session")
def created_scan_ids() -> Iterator[list[int]]:
    scan_ids: list[int] = []
    yield scan_ids


@pytest.fixture(scope="session", autouse=True)
def cleanup_created_scans(client: VulnRadar, created_scan_ids: list[int]) -> Iterator[None]:
    yield

    for scan_id in dict.fromkeys(created_scan_ids):
        with suppress(Exception):
            client.history.delete(scan_id)
