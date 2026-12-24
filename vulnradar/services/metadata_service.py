from __future__ import annotations

from typing import Any

from ..http import HTTPClient
from ..models.finding_types import FindingTypesResult
from ..replies import read_reply


class MetadataService:
    """Provides access to static API metadata such as finding type definitions."""

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def finding_types(self) -> FindingTypesResult:
        """Retrieve the full catalog of supported finding types.

        This is a public endpoint and does not require authentication,
        but the SDK sends the auth header regardless for consistency.

        Returns:
            A FindingTypesResult containing all finding type definitions.
        """
        data = self._http.get("/finding-types")
        return read_reply(FindingTypesResult.from_dict, data)

    def plan_limits(self) -> dict[str, Any]:
        """Every plan's limits, as the server publishes them. No key is needed.

        Version 4 of the API has no address for this, so it is read from version 3,
        which stops answering when that version is sunset (about June 2027).
        """
        # TODO: read this from API v4 once it has a public address for the plan limits.
        return self._http.get_v3("/billing/plan-limits")
