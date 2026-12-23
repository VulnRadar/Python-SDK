from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .constants import (
    API_KEY_ENV,
    BASE_URL,
    DEFAULT_RETRIES,
    DEFAULT_RETRY_BACKOFF,
    DEFAULT_TIMEOUT,
)

_THIS_COMPUTER = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass
class VulnRadarConfig:
    """Settings for the VulnRadar client, checked when they are created.

    Raises:
        ValueError: If the key, the address or a number cannot be used.
    """

    api_key: str = field(repr=False)
    base_url: str = BASE_URL
    timeout: float = DEFAULT_TIMEOUT
    retries: int = DEFAULT_RETRIES
    retry_backoff: float = DEFAULT_RETRY_BACKOFF

    def __post_init__(self) -> None:
        self.api_key = _clean_api_key(self.api_key)
        self.base_url = _clean_base_url(self.base_url)
        if self.timeout <= 0:
            raise ValueError("timeout must be greater than zero.")
        if self.retries < 0:
            raise ValueError("retries cannot be negative.")


def _clean_api_key(api_key: str) -> str:
    key = api_key.strip()
    if not key:
        raise ValueError(f"No API key. Pass api_key or set {API_KEY_ENV}.")
    # Only visible ASCII can go in a header. The message must not repeat the key.
    if not all("!" <= char <= "~" for char in key):
        raise ValueError("The API key contains spaces or characters a header cannot carry.")
    return key


def _clean_base_url(base_url: str) -> str:
    """Accept only an address the key can safely be sent to.

    The messages never repeat the address, which could hold a password.
    """
    url = base_url.strip().rstrip("/")
    example = f"base_url must be a full https address such as {BASE_URL}."
    # Parsers disagree about backslashes and blanks, so neither is accepted.
    if any(char == "\\" or char.isspace() for char in url):
        raise ValueError(example)
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError for a port that is not a number
    except ValueError:
        raise ValueError(example) from None
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(example)
    if parts.scheme == "http" and parts.hostname not in _THIS_COMPUTER:
        raise ValueError("base_url must use https. Plain http is only for this computer.")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError("base_url cannot hold a user name, password, query or fragment.")
    if not parts.path:
        raise ValueError(f"base_url must include the API path, as in {BASE_URL}.")
    # Another version would start a scan and count it, and then answer in another shape.
    version = parts.path.rsplit("/", 1)[1]
    if re.fullmatch(r"v\d+", version) and version != "v4":
        raise ValueError(f"base_url must point at version 4 of the API, as in {BASE_URL}.")
    return url
