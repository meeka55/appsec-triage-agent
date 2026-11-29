from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

VERDICTS = ("true_positive", "false_positive", "needs_review")


@dataclass
class Finding:
    id: str
    tool: str                 # "bandit" | "pip-audit"
    rule: str                 # e.g. B602 or a vuln id
    title: str
    severity: str             # LOW | MEDIUM | HIGH | UNKNOWN
    file: str
    line: int
    code: str                 # untrusted: code snippet or requirement line
    tool_cwe: str | None = None   # CWE reported by the scanner, e.g. "CWE-78"
    advisory: str = ""        # untrusted: advisory / issue text

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Result:
    finding: Finding
    verdict: str = "needs_review"
    confidence: float = 0.0
    reasoning: str = ""
    cwe_ids: list[str] = field(default_factory=list)
    owasp_ids: list[str] = field(default_factory=list)
    fix: str = ""
    citations_valid: bool = True
    invalid_citations: list[str] = field(default_factory=list)
    attempts: int = 1
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d
