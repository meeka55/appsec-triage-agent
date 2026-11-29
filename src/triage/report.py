from __future__ import annotations

from .models import Result

ICON = {"true_positive": "🔴 true positive", "false_positive": "🟢 likely false positive", "needs_review": "🟡 needs review"}
MARKER = "<!-- appsec-triage-agent -->"


def _cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(results: list[Result]) -> str:
    n = len(results)
    counts = {v: sum(r.verdict == v for r in results) for v in ICON}
    lines = [MARKER, "## AppSec triage", ""]
    lines.append(f"{n} finding(s): {counts['true_positive']} true positive, "
                 f"{counts['false_positive']} likely false positive, {counts['needs_review']} need review.")
    lines.append("")
    lines.append("Triage is advisory. A human should confirm every dismissal.")
    lines.append("")
    if not results:
        return "\n".join([MARKER, "## AppSec triage", "", "No findings reported by the scanners."])
    lines += ["| Verdict | Severity | Where | Rule | CWE | Conf. |", "|---|---|---|---|---|---|"]
    order = {"true_positive": 0, "needs_review": 1, "false_positive": 2}
    for r in sorted(results, key=lambda r: order[r.verdict]):
        f = r.finding
        loc = f"`{f.file}:{f.line}`" if f.line else f"`{f.code}`"
        lines.append(f"| {ICON[r.verdict]} | {f.severity} | {_cell(loc)} | {f.rule} | "
                     f"{', '.join(r.cwe_ids) or '-'} | {r.confidence:.2f} |")
    lines.append("")
    for r in sorted(results, key=lambda r: order[r.verdict]):
        if r.verdict == "false_positive" and not r.notes:
            continue
        f = r.finding
        lines.append(f"<details><summary>{f.rule} {_cell(f.title)} ({f.file}:{f.line})</summary>\n")
        lines.append(f"**Reasoning:** {_cell(r.reasoning)}\n")
        if r.fix:
            lines.append(f"**Suggested fix:** {_cell(r.fix)}\n")
        if r.owasp_ids:
            lines.append(f"**OWASP:** {', '.join(r.owasp_ids)}\n")
        for note in r.notes:
            lines.append(f"> ⚠️ {_cell(note)}\n")
        lines.append("</details>\n")
    return "\n".join(lines)
