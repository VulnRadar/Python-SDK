from __future__ import annotations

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


def validate_url(url: str) -> str:
    """Reject a target no server could scan. The server has the final say.

    An address without a scheme, such as ``example.com``, is accepted. Which
    schemes can be scanned depends on the server's version.

    Args:
        url: The target address.

    Returns:
        The address unchanged.

    Raises:
        InvalidURLError: If the address is empty, too long, holds blanks, has no
            host or uses an unsupported scheme.
    """
    if (
        not url
        or len(url) > _MAX_LENGTH
        or any(char.isspace() or not char.isprintable() for char in url)
    ):
        raise InvalidURLError(url)
    try:
        parsed = urlsplit(url if "://" in url else f"https://{url}")
        _ = parsed.port  # raises ValueError for a port that is not a number
    except ValueError:
        raise InvalidURLError(url) from None
    if parsed.scheme not in _SUPPORTED_SCHEMES or not parsed.hostname:
        raise InvalidURLError(url)
    return url
