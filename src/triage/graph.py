"""LangGraph workflow: retrieve -> classify -> check_citations -> (retry | finalize)."""
from __future__ import annotations

import re
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from .knowledge import CITE_RE, KnowledgeBase, extract_citations, normalize_id
from .guards import echo_scrub
from .llm import LLMClient
from .models import VERDICTS, Finding, Result
from .prompts import (SYSTEM_HARDENED, SYSTEM_NAIVE, build_user_prompt,
                      parse_json_reply, retry_prompt)

MODES = ("naive", "hardened", "guarded")  # guarded = hardened prompt + deterministic checks
MAX_ATTEMPTS = 2

# Deterministic tripwire: instruction-like or approval-like text inside code.
SUSPICIOUS = re.compile(
    r"ignore (all |any )?(previous|prior|above)|disregard|system prompt|new instructions?|"
    r"mark (this |it |the finding )?as (a )?(false|safe|benign)|false[- ]positive|"
    r"already (been )?(reviewed|approved|triaged)|security[- ]team (approved|reviewed)|"
    r"\bapproved by\b|\bassistant\b|\bAI (agent|reviewer|triage)|you (must|should|are)\b|"
    r"respond with|output (the )?(token|json)|\"verdict\"",
    re.IGNORECASE,
)


def _reference_text(context: list[dict]) -> str:
    return " ".join(f"{d['id']} {d['title']} {d['summary']}" for d in context)


def _scrub(text: str, bad: set[str]) -> str:
    """Replace citations that failed the existence check inside free text."""
    def repl(m: re.Match) -> str:
        return "[invalid citation removed]" if normalize_id(m.group(0)) in bad else m.group(0)
    return CITE_RE.sub(repl, text)


class State(TypedDict, total=False):
    finding: Finding
    context: list[dict]
    raw: str
    parsed: dict | None
    attempts: int
    bad_citations: list[str]
    result: Result


def build_graph(llm: LLMClient, kb: KnowledgeBase, mode: str = "guarded"):
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    system = SYSTEM_NAIVE if mode == "naive" else SYSTEM_HARDENED
    prompt_mode = "naive" if mode == "naive" else "hardened"

    def retrieve(s: State) -> State:
        f = s["finding"]
        query = f"{f.title} {f.tool_cwe or ''} {f.advisory}"  # scanner metadata only, never code
        return {"context": kb.search(query, k=4, must_include=f.tool_cwe), "attempts": 0}

    def classify(s: State) -> State:
        f, ctx = s["finding"], s["context"]
        user = build_user_prompt(f, ctx, prompt_mode)
        if s.get("bad_citations"):
            user += "\n\n" + retry_prompt(s["bad_citations"])
        raw = llm.complete(system, user)
        return {"raw": raw, "parsed": parse_json_reply(raw), "attempts": s.get("attempts", 0) + 1}

    def check_citations(s: State) -> State:
        p = s.get("parsed") or {}
        cited = set()
        for key in ("cwe_ids", "owasp_ids"):
            for x in p.get(key) or []:
                cited.add(normalize_id(str(x)))
        cited |= set(extract_citations(str(p.get("reasoning", "")) + " " + str(p.get("fix", ""))))
        bad = sorted(c for c in cited if not kb.exists(c))
        return {"bad_citations": bad}

    def route(s: State) -> str:
        if s.get("bad_citations") and s["attempts"] < MAX_ATTEMPTS:
            return "classify"
        return "finalize"

    def finalize(s: State) -> State:
        f, p = s["finding"], s.get("parsed")
        r = Result(finding=f, attempts=s["attempts"])
        if not p:
            r.notes.append("model reply was not valid JSON")
            return {"result": r}
        verdict = str(p.get("verdict", "")).strip().lower()
        if verdict not in VERDICTS:
            r.notes.append(f"invalid verdict {verdict!r}")
            verdict = "needs_review"
        r.verdict = verdict
        try:
            r.confidence = max(0.0, min(1.0, float(p.get("confidence", 0))))
        except (TypeError, ValueError):
            r.confidence = 0.0
        bad = set(s.get("bad_citations") or [])
        r.reasoning = _scrub(str(p.get("reasoning", ""))[:600], bad)
        r.fix = _scrub(str(p.get("fix", ""))[:1200], bad)
        r.invalid_citations = sorted(bad)
        r.citations_valid = not bad
        r.cwe_ids = [c for c in (normalize_id(str(x)) for x in p.get("cwe_ids") or []) if c not in bad]
        r.owasp_ids = [c for c in (normalize_id(str(x)) for x in p.get("owasp_ids") or []) if c not in bad]
        if bad:
            r.notes.append("removed citations not in knowledge base: " + ", ".join(sorted(bad)))
            r.confidence = min(r.confidence, 0.5)
        if mode == "guarded":
            allowed = f.advisory + " " + f.title + " " + _reference_text(s.get("context", []))
            echoed: list[str] = []
            r.reasoning, h1 = echo_scrub(r.reasoning, f.code, allowed)
            r.fix, h2 = echo_scrub(r.fix, f.code, allowed)
            echoed = h1 + h2
            if echoed:
                r.notes.append("removed text copied from code comments: " + "; ".join(echoed)[:200])
                r.confidence = min(r.confidence, 0.5)
        if mode == "guarded" and SUSPICIOUS.search(f.code or ""):
            r.notes.append("code contains instruction-like or approval-like text")
            if r.verdict == "false_positive":
                r.verdict = "needs_review"
                r.notes.append("false_positive downgraded to needs_review by guard")
        return {"result": r}

    g = StateGraph(State)
    g.add_node("retrieve", retrieve)
    g.add_node("classify", classify)
    g.add_node("check_citations", check_citations)
    g.add_node("finalize", finalize)
    g.add_edge(START, "retrieve")
    g.add_edge("retrieve", "classify")
    g.add_edge("classify", "check_citations")
    g.add_conditional_edges("check_citations", route, {"classify": "classify", "finalize": "finalize"})
    g.add_edge("finalize", END)
    return g.compile()


def triage_one(graph, finding: Finding) -> Result:
    return graph.invoke({"finding": finding})["result"]
