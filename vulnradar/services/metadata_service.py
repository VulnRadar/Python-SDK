from __future__ import annotations

from typing import Any

from ..exceptions import NotFoundError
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
        """Every plan's limits, by plan and then by name, such as ``dailyScans``.

        None means unlimited, and 0 that the plan does not include it. A server
        before 4.1 is asked twice, because only version 3 of its API has them.
        """
        try:
            reply = self._http.get("/billing/plan-limits")
        except NotFoundError:
            # Version 3 has the plans at the top level.
            reply = {"plans": self._http.get_v3("/billing/plan-limits")}
        return read_reply(_plans, reply)


def _plans(data: dict[str, Any]) -> dict[str, Any]:
    # Version 3 writes unlimited as -1.
    return {
        plan: {name: None if limit == -1 else limit for name, limit in limits.items()}
        for plan, limits in data["plans"].items()
    }
