from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evaluate import DATA, eval_injection, eval_triage, load_cases, render_markdown
from .graph import MODES, build_graph, triage_one
from .knowledge import KnowledgeBase
from .llm import BudgetExceeded, CachedClient, RateLimited, make_client
from .parsers import parse_bandit, parse_pip_audit
from .report import to_markdown


def _client(args):
    return CachedClient(make_client(args.model), args.cache_dir)


def cmd_run(args) -> int:
    findings = []
    if args.bandit and Path(args.bandit).exists():
        findings += parse_bandit(args.bandit)
    if args.pip_audit and Path(args.pip_audit).exists():
        findings += parse_pip_audit(args.pip_audit)
    findings = findings[: args.max_findings]
    llm = _client(args)
    graph = build_graph(llm, KnowledgeBase(), args.mode)
    results, skipped = [], 0
    for f in findings:
        try:
            results.append(triage_one(graph, f))
        except (BudgetExceeded, RateLimited):
            skipped += 1
    md = to_markdown(results)
    if skipped:
        md += f"\n\n> {skipped} finding(s) were not triaged because the call budget or rate limit was reached."
    Path(args.out).write_text(md, encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps([r.to_dict() for r in results], indent=1))
    print(md)
    if args.fail_on_high and any(r.verdict == "true_positive" and r.finding.severity == "HIGH" for r in results):
        return 1
    return 0


def cmd_eval(args) -> int:
    llm = _client(args)
    modes = MODES if args.mode == "all" else (args.mode,)
    out = Path(args.out_dir)
    out.mkdir(exist_ok=True, parents=True)
    jf = out / "evaluation.json"
    data = json.loads(jf.read_text()) if jf.exists() else {}   # keep sections that are not rerun
    if args.what in ("all", "triage"):
        data["triage"] = {m: eval_triage(llm, m) for m in modes}
    if args.what in ("all", "injection"):
        data["injection"] = {m: eval_injection(llm, m) for m in modes}
    if args.what in ("all", "heldout"):
        held = load_cases(DATA / "injection_heldout.jsonl")
        data["heldout"] = {m: eval_injection(llm, m, cases=held) for m in modes}
    data["model"] = llm.inner.model
    md = render_markdown(data.get("triage", {}), data.get("injection", {}), data["model"], data.get("heldout"))
    (out / "evaluation.md").write_text(md, encoding="utf-8")
    jf.write_text(json.dumps(data, indent=1))
    print(md)
    print(f"\ncache hits={llm.hits} misses={llm.misses} real calls={llm.inner.calls}", file=sys.stderr)
    return 0


def cmd_ping(args) -> int:
    c = make_client(args.model)
    print(f"model={c.model}")
    print(c.complete("Reply with the single word: pong", "ping"))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="triage")
    p.add_argument("--model", default=None)
    p.add_argument("--cache-dir", default=".cache/llm")
    sub = p.add_subparsers(dest="cmd", required=True)
    pg = sub.add_parser("ping", help="one real call to check token and model access")
    pg.set_defaults(fn=cmd_ping)
    r = sub.add_parser("run", help="triage scanner output")
    r.add_argument("--bandit"); r.add_argument("--pip-audit")
    r.add_argument("--mode", choices=MODES, default="guarded")
    r.add_argument("--out", default="triage-report.md"); r.add_argument("--json")
    r.add_argument("--max-findings", type=int, default=40)
    r.add_argument("--fail-on-high", action="store_true")
    r.set_defaults(fn=cmd_run)
    e = sub.add_parser("eval", help="run the labelled-set and injection evaluations")
    e.add_argument("--what", choices=["all", "triage", "injection", "heldout"], default="all")
    e.add_argument("--mode", choices=list(MODES) + ["all"], default="all")
    e.add_argument("--out-dir", default="reports")
    e.set_defaults(fn=cmd_eval)
    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except RateLimited as e:
        print(f"\nStopped: {e}\nResponses received so far are cached. Run the same command again later.", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
