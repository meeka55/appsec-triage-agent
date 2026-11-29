"""Parse scanner JSON into Finding objects."""
from __future__ import annotations

import json
from pathlib import Path

from .models import Finding


def _load(path: str | Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def parse_bandit(data: dict | str | Path) -> list[Finding]:
    if not isinstance(data, dict):
        data = _load(data)
    out: list[Finding] = []
    for i, r in enumerate(data.get("results", [])):
        cwe = (r.get("issue_cwe") or {}).get("id")
        out.append(
            Finding(
                id=f"bandit-{i}-{r.get('test_id', '')}-{Path(r.get('filename', '')).name}:{r.get('line_number', 0)}",
                tool="bandit",
                rule=r.get("test_id", ""),
                title=r.get("test_name", ""),
                severity=str(r.get("issue_severity", "UNKNOWN")).upper(),
                file=r.get("filename", ""),
                line=int(r.get("line_number", 0)),
                code=r.get("code", ""),
                tool_cwe=f"CWE-{cwe}" if cwe else None,
                advisory=r.get("issue_text", ""),
            )
        )
    return out


def parse_pip_audit(data: dict | list | str | Path) -> list[Finding]:
    """Handles both `{"dependencies": [...]}` and the older bare-list format."""
    if not isinstance(data, (dict, list)):
        data = _load(data)
    deps = data.get("dependencies", []) if isinstance(data, dict) else data
    out: list[Finding] = []
    for d in deps:
        for v in d.get("vulns", []):
            fixes = ", ".join(v.get("fix_versions", [])) or "none listed"
            out.append(
                Finding(
                    id=f"pip-audit-{d.get('name')}-{v.get('id')}",
                    tool="pip-audit",
                    rule=v.get("id", ""),
                    title=f"Vulnerable dependency {d.get('name')}=={d.get('version')}",
                    severity="UNKNOWN",
                    file="requirements",
                    line=0,
                    code=f"{d.get('name')}=={d.get('version')}",
                    tool_cwe="CWE-1395",
                    advisory=f"{v.get('description', '')} Fix versions: {fixes}".strip(),
                )
            )
    return out
