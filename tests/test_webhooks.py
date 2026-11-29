"""Checking that a webhook really came from the server."""

from __future__ import annotations

import hashlib
import hmac
import time

import pytest

from vulnradar import verify_webhook

SECRET = "ab" * 32
BODY = b'{"event":"scan.completed","data":{"scan_id":5}}'
NOW = 1_800_000_000


@pytest.fixture(autouse=True)
def frozen_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(time, "time", lambda: float(NOW))


def sign(data: bytes, secret: str = SECRET) -> str:
    return hmac.new(secret.encode(), data, hashlib.sha256).hexdigest()


def v1() -> dict[str, str]:
    return {"X-VulnRadar-Signature": f"sha256={sign(BODY)}"}


def v2(at: int = NOW) -> dict[str, str]:
    return {"X-VulnRadar-Signature-V2": f"t={at},v1={sign(f'{at}.'.encode() + BODY)}"}


def test_a_known_signature_is_accepted() -> None:
    # Computed outside the code under test: HMAC-SHA256 keyed with the secret as text.
    headers = {"x-vulnradar-signature": f"sha256={sign(BODY)}"}

    assert verify_webhook(SECRET, BODY, headers) is True


@pytest.mark.parametrize("headers", [v1(), v2(), v1() | v2(), v2(NOW - 299), v2(NOW + 299)])
def test_genuine_deliveries_are_accepted(headers: dict[str, str]) -> None:
    assert verify_webhook(SECRET, BODY, headers)


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-VulnRadar-Signature": ""},
        {"X-VulnRadar-Signature": sign(BODY)},
        {"X-VulnRadar-Signature": f"sha256={sign(BODY, 'other')}"},
        {"X-VulnRadar-Signature": "sha256=é"},
        {"X-VulnRadar-Signature-V2": "t=,v1="},
        {"X-VulnRadar-Signature-V2": f"t={'9' * 5000},v1=00"},
        {"X-VulnRadar-Signature-V2": "nonsense"},
        {"X-VulnRadar-Signature": "sha256=\udcff"},
        v2(NOW - 301),
        v2(NOW + 301),
        # A bad timestamped signature is not rescued by the older one.
        v1() | v2(NOW - 301),
    ],
)
def test_everything_else_is_refused(headers: dict[str, str]) -> None:
    assert verify_webhook(SECRET, BODY, headers) is False


def test_a_changed_body_is_refused() -> None:
    assert not verify_webhook(SECRET, BODY + b" ", v1())
    assert not verify_webhook(SECRET, BODY + b" ", v2())


def test_a_timestamp_can_be_insisted_on() -> None:
    assert verify_webhook(SECRET, BODY, v2(), require_timestamp=True)
    # Otherwise dropping the newer header would let an old delivery be replayed.
    assert not verify_webhook(SECRET, BODY, v1(), require_timestamp=True)


def test_an_empty_secret_is_a_mistake() -> None:
    with pytest.raises(ValueError, match="secret"):
        verify_webhook("", BODY, v1())


@pytest.mark.parametrize("tolerance", [float("nan"), float("inf"), -1.0])
def test_a_tolerance_that_would_accept_any_age_is_refused(tolerance: float) -> None:
    with pytest.raises(ValueError, match="tolerance"):
        verify_webhook(SECRET, BODY, v2(NOW - 10_000), tolerance=tolerance)
