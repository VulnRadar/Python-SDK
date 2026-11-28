from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..enums import Severity


@dataclass
class Finding:
    """A single security finding from a scan."""

    type: str
    title: str
    severity: Severity
    description: str
    remediation: str

    @staticmethod
    def _parse_severity(value: str | None) -> Severity:
        raw = (value or "info").strip().lower()
        try:
            return Severity(raw)
        except ValueError:
            return Severity.INFO

    @staticmethod
    def _parse_remediation(data: dict[str, Any]) -> str:
        remediation = data.get("remediation")
        if isinstance(remediation, str) and remediation.strip():
            return remediation

        fix_steps = data.get("fixSteps")
        if isinstance(fix_steps, list):
            steps = [str(step).strip() for step in fix_steps if str(step).strip()]
            if steps:
                return " ".join(steps)

        return ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            type=str(data.get("type") or data.get("id") or ""),
            title=data.get("title", ""),
            severity=cls._parse_severity(data.get("severity")),
            description=data.get("description", ""),
            remediation=cls._parse_remediation(data),
        )
