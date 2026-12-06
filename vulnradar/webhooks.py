"""Checking that a webhook delivery really came from the server."""

from __future__ import annotations

import hashlib
import hmac
import math
import time
from collections.abc import Mapping

TOLERANCE_SECONDS = 300.0


def verify_webhook(
    secret: str,
    body: bytes,
    headers: Mapping[str, str],
    *,
    require_timestamp: bool = False,
    tolerance: float = TOLERANCE_SECONDS,
) -> bool:
    """Say whether a delivery carries a valid signature.

    Deliveries a server sends as a test are unsigned before 4.0.

    A valid signature does not make a delivery new. It can be sent again for as long
    as ``tolerance`` allows, and servers repeat deliveries too, so keep the
    ``X-VulnRadar-Delivery`` header of each one you handled and ignore a repeat.

    Args:
        secret: The webhook's secret, exactly as shown.
        body: The raw request body. A parsed and re-encoded body will not match.
        headers: The request headers, in any case.
        require_timestamp: Accept only the timestamped signature of servers from
            4.0. Set it if your server is one: it stops an old delivery being
            sent again without that header.
        tolerance: How many seconds old a timestamped delivery may be.

    Returns:
        True only if the signature matches.

    Raises:
        ValueError: If the secret is empty or the tolerance is not a usable number.
    """
    if not secret:
        raise ValueError("The webhook secret is empty.")
    if not (math.isfinite(tolerance) and tolerance >= 0):
        raise ValueError("tolerance must be a number of seconds, zero or more.")
    sent = {name.lower(): value for name, value in headers.items()}
    timed = sent.get("x-vulnradar-signature-v2")
    if timed is not None:
        # Never fall back to the older signature when this one is wrong.
        parts = dict(part.split("=", 1) for part in timed.split(",") if "=" in part)
        stamp = parts.get("t", "")
        if not (stamp.isdecimal() and len(stamp) <= 12):
            return False
        if abs(time.time() - int(stamp)) > tolerance:
            return False
        return _matches(secret, f"{stamp}.".encode() + body, parts.get("v1", ""))
    scheme, _, signature = sent.get("x-vulnradar-signature", "").partition("=")
    if require_timestamp or scheme != "sha256":
        return False
    return _matches(secret, body, signature)


def _matches(secret: str, signed: bytes, signature: str) -> bool:
    expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    # Headers can hold anything, including text that plain encoding refuses.
    return hmac.compare_digest(expected.encode(), signature.encode("utf-8", "surrogatepass"))
