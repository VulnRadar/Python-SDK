from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .fields import integer, mapping, strings, text


@dataclass
class Account:
    """The account the API key belongs to."""

    user_id: int
    email: str | None = field(repr=False)
    name: str | None
    plan: str | None
    role: str | None
    scans_private_by_default: bool
    bulk_scan_urls: int | None
    """Addresses allowed in one bulk request. None means no limit."""
    scopes: list[str] | None
    """What the key may do."""
    quota: dict[str, Any] | None
    """Scans and requests used and left, as ``limit``, ``used`` and ``remaining`` of each.
    A limit or remainder of None means unlimited. None if the server could not read them."""
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Account:
        user_id = data["userId"]
        if type(user_id) is not int:
            raise TypeError("userId")
        scopes = mapping(data.get("key")).get("scopes")
        quota = data.get("quota")
        return cls(
            user_id=user_id,
            email=text(data.get("email")),
            name=text(data.get("name")),
            plan=text(data.get("plan")),
            role=text(data.get("role")),
            scans_private_by_default=data.get("scansPrivateByDefault") is True,
            bulk_scan_urls=integer(data.get("bulkScanUrls")),
            scopes=strings(scopes) if isinstance(scopes, list) else None,
            quota=quota if isinstance(quota, dict) else None,
            raw=data,
        )
