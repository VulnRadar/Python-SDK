from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..http import HTTPClient
from ..models.badge import Badge, BadgeList
from ..replies import read_reply, require
from ..utils.scan_id import request_id_segment
from ..utils.url_validation import with_scheme


class BadgeService:
    """Badges that show a site's newest public scan. Needs a server on 4.1 or newer."""

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def list(self) -> BadgeList:
        """Your badges. The key needs the ``badge:read`` permission."""
        return read_reply(BadgeList.from_dict, self._http.get("/badges"))

    def create(self, url: str) -> Badge:
        """Make a badge for a site, or return the one it has.

        It follows public scans only. Without one its image shows no result, and after
        a private scan it goes on showing the last public one.

        This and the calls below need the ``badge:write`` permission.

        Raises:
            NotFoundError: If you have no finished scan of the address.
        """
        return read_reply(Badge.from_dict, self._http.post("/badges", {"url": with_scheme(url)}))

    def set_scope(self, token: str, scope: str) -> Badge:
        """Choose whose scans a badge follows.

        Args:
            token: The badge's ``token``.
            scope: ``user`` for only your public scans, ``global`` for anyone's.
        """
        return self._update(token, {"scope": scope})

    def set_options(self, token: str, options: Mapping[str, Any] | None) -> Badge:
        """Change how a badge looks. The address of its image stays the same.

        Args:
            token: The badge's ``token``.
            options: The whole look, with every field that ``Badge.options`` has. None
                goes back to the original look, which every plan has.

        Raises:
            ForbiddenError: If the plan has no badge builder.
        """
        return self._update(token, {"options": None if options is None else dict(options)})

    def revoke(self, token: str) -> None:
        """Turn a badge off, wherever it is embedded. The scans stay."""
        read_reply(require("message", str), self._http.delete(_badge_path(token)))

    def _update(self, token: str, change: dict[str, Any]) -> Badge:
        return read_reply(Badge.from_dict, self._http.patch(_badge_path(token), change))


def _badge_path(token: str) -> str:
    return f"/badges/{request_id_segment(token)}"
