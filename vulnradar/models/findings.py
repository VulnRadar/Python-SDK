from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..enums import Severity
from .fields import mapping, objects, strings, text


@dataclass
class Finding:
    """A single security finding from a scan.

    Only the commonly used fields are attributes. Everything the server sent,
    including fields newer than this SDK, is in ``raw``.
    """

    id: str
    title: str
    severity: Severity
    description: str
    category: str | None
    evidence: str | None
    explanation: str | None
    risk_impact: str | None
    fix_steps: list[str]
    code_examples: list[dict[str, Any]]
    references: list[str]
    suppressed: bool
    """True if the account marked this finding as a false positive."""
    remediation_status: str | None
    """The account's triage of the finding, such as ``fixed`` or ``accepted_risk``."""
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            id=text(data.get("id")) or "",
            title=text(data.get("title")) or "",
            severity=_severity(data.get("severity")),
            description=text(data.get("description")) or "",
            category=text(data.get("category")),
            evidence=text(data.get("evidence")),
            explanation=text(data.get("explanation")),
            risk_impact=text(data.get("riskImpact")),
            fix_steps=strings(data.get("fixSteps")),
            code_examples=objects(data.get("codeExamples")),
            references=strings(data.get("references")),
            suppressed=data.get("suppressed") is True,
            remediation_status=text(mapping(data.get("remediation")).get("status")),
            raw=data,
        )


def _severity(value: object) -> Severity:
    # An unfamiliar value must not be filed under a harmless level.
    try:
        return Severity(str(value).strip().lower())
    except ValueError:
        return Severity.UNKNOWN
