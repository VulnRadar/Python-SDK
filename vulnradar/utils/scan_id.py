from __future__ import annotations

import re

# Numbers, and the longer text ids newer servers hand out.
_SCAN_ID = re.compile(r"[A-Za-z0-9_-]+")


def scan_id_segment(scan_id: int | str, name: str = "scan id") -> str:
    """Return a scan id that is safe to put in an address.

    Raises:
        ValueError: If it holds anything that could change the address.
    """
    text = str(scan_id)
    if not _SCAN_ID.fullmatch(text):
        raise ValueError(f"Not a valid {name}: {text!r}")
    return text
