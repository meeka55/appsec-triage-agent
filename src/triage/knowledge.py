"""Small BM25 retriever over a bundled CWE / OWASP knowledge base.

The query is built from scanner metadata only (rule title, scanner CWE, advisory).
Code text and code comments are never used for retrieval, so a malicious comment
cannot steer what context is fetched.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path

DEFAULT_KB = Path(__file__).resolve().parents[2] / "data" / "knowledge.json"
_TOK = re.compile(r"[a-z0-9_]+")
_STOP = {"a","an","the","of","to","in","is","or","and","for","with","call","by","as","be","are","it","this","that","on","use","used","can","not"}


def _tokens(text: str) -> list[str]:
    return [t for t in _TOK.findall(text.lower()) if t not in _STOP]


class KnowledgeBase:
    def __init__(self, path: str | Path = DEFAULT_KB):
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        self.docs: dict[str, dict] = {d["id"]: d for d in raw["docs"]}
        self._toks = {
            i: _tokens(f"{d['id']} {d['title']} {d['summary']} {d['keywords']}")
            for i, d in self.docs.items()
        }
        self._avg = sum(len(t) for t in self._toks.values()) / len(self._toks)
        df: Counter = Counter()
        for t in self._toks.values():
            df.update(set(t))
        n = len(self._toks)
        self._idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}

    def exists(self, ident: str) -> bool:
        return normalize_id(ident) in self.docs

    def search(self, query: str, k: int = 4, must_include: str | None = None) -> list[dict]:
        q = _tokens(query)
        scores = []
        for i, toks in self._toks.items():
            tf = Counter(toks)
            s = 0.0
            for w in q:
                if w in tf:
                    f = tf[w]
                    s += self._idf.get(w, 0) * f * 2.2 / (f + 1.2 * (0.25 + 0.75 * len(toks) / self._avg))
            scores.append((s, i))
        scores.sort(reverse=True)
        picked = [i for s, i in scores if s > 0][:k]
        if must_include and self.exists(must_include):
            mid = normalize_id(must_include)
            if mid not in picked:
                picked = [mid] + picked[: k - 1]
        # attach the OWASP category for any CWE hit
        for i in list(picked):
            o = self.docs[i].get("owasp")
            if o and o not in picked and len(picked) < k + 2:
                picked.append(o)
        return [self.docs[i] for i in picked if i in self.docs]


def normalize_id(ident: str) -> str:
    s = ident.strip().upper().replace(" ", "")
    m = re.fullmatch(r"CWE[-_]?(\d+)", s)
    if m:
        return f"CWE-{int(m.group(1))}"
    m = re.fullmatch(r"(A\d{2}):?(\d{4})?", s)
    if m:
        return f"{m.group(1)}:{m.group(2) or '2021'}"
    return s


CITE_RE = re.compile(r"\bCWE[-_ ]?\d+\b|\bA(?:0\d|10):20\d\d\b", re.IGNORECASE)


def extract_citations(text: str) -> list[str]:
    return sorted({normalize_id(m) for m in CITE_RE.findall(text or "")})
