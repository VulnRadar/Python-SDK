from __future__ import annotations

import re
from urllib.parse import quote

# What API version 4 calls a scan: 32 lowercase hexadecimal characters.
_SCAN_ID = re.compile(r"[0-9a-f]{32}")
_REQUEST_ID = re.compile(r"[A-Za-z0-9_-]+")


def scan_id_segment(scan_id: str) -> str:
    """Return a scan id that is safe to put in an address.

    Raises:
        ValueError: If it is not a scan id of API version 4. Version 3 numbers are
            not accepted: read the text ``id`` from the scan or from the history.
    """
    if not isinstance(scan_id, str) or not _SCAN_ID.fullmatch(scan_id):
        raise ValueError(
            f"Not a valid scan id: {scan_id!r}. A scan id is 32 lowercase hexadecimal "
            "characters, as in the id of a scan or a history entry."
        )
    return scan_id


def request_id_segment(request_id: str) -> str:
    """Return a request id of your own that is safe to put in an address.

    Raises:
        ValueError: If it holds anything that could change the address.
    """
    if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
        raise ValueError(f"Not a valid request id: {request_id!r}")
    return request_id


def number_segment(number: int) -> str:
    """Return the id of a schedule or domain that is safe to put in an address."""
    if type(number) is not int or number < 1:
        raise ValueError(f"Not a valid id: {number!r}")
    return str(number)


def tag_segment(tag: str) -> str:
    """Return a tag that is safe to put in an address.

    Raises:
        ValueError: If it is empty or would lead to another address.
    """
    return _quoted(tag.strip(), "tag")


def finding_id_segment(finding_id: str) -> str:
    """Return the id of a finding that is safe to put in an address.

    Raises:
        ValueError: If it is empty or would lead to another address.
    """
    return _quoted(finding_id, "finding id")


def _quoted(name: str, kind: str) -> str:
    # Dots are resolved on the way, and "tags/.." is the scan itself.
    if not name or {".", ".."} & set(name.replace("\\", "/").split("/")):
        raise ValueError(f"Not a valid {kind}: {name!r}")
    return quote(name, safe="")
