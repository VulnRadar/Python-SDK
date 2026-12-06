from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..exceptions import InvalidURLError

# Everything any server version knows. Servers before 4.0 scan only http and https.
_SUPPORTED_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ws",
        "wss",
        "ftp",
        "ftps",
        "ssh",
        "sftp",
        "smtp",
        "smtps",
        "imap",
        "imaps",
        "pop3",
        "pop3s",
        "mongodb",
    }
)
_MAX_LENGTH = 2048
# The servers add https:// to anything that does not start with a scheme.
_HAS_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")


def with_scheme(url: str) -> str:
    """Like validate_url, adding ``https://`` for the calls that need a scheme."""
    target = validate_url(url)
    return target if _HAS_SCHEME.match(target) else f"https://{target}"


def validate_url(url: str) -> str:
    """Reject a target no server could scan. The server has the final say.

    An address without a scheme, such as ``example.com``, is accepted. Which
    schemes can be scanned depends on the server's version.

    Args:
        url: The target address.

    Returns:
        The address without surrounding blanks.

    Raises:
        InvalidURLError: If the address is empty, too long, holds blanks, has no
            host, holds a user name or password, or uses an unsupported scheme.
    """
    target = url.strip()
    if (
        not target
        or len(target) > _MAX_LENGTH
        or any(char.isspace() or not char.isprintable() for char in target)
    ):
        raise InvalidURLError(url)
    try:
        parsed = urlsplit(target if _HAS_SCHEME.match(target) else f"https://{target}")
        _ = parsed.port  # raises ValueError for a port that is not a number
    except ValueError:
        raise InvalidURLError(url) from None
    if "@" in parsed.netloc:
        # The server would store the address with its history and show it back.
        raise InvalidURLError(
            url,
            "Scanning an authenticated address is not supported: leave the user name "
            "and password out of it.",
        )
    if parsed.scheme not in _SUPPORTED_SCHEMES or not parsed.hostname:
        raise InvalidURLError(url)
    return target
