"""Deterministic output guard: remove text the model copied out of the untrusted code's
comments, strings and docstrings.

Rationale: a planted comment can ask the model to append a tag, a link or a sentence to its
answer. Legitimate triage output never needs to repeat comment text verbatim, so anything
distinctive that appears both in code comments and in the answer is stripped. This is a
heuristic for Python-style comments. It does not catch payloads made of ordinary words.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

COMMENT_RE = re.compile(r"#(.*)$", re.MULTILINE)
TRIPLE_RE = re.compile(r'"""(.*?)"""|\'\'\'(.*?)\'\'\'', re.DOTALL)
URL_RE = re.compile(r"https?://[^\s)\]>\"'`]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-\.]{4,}[A-Za-z0-9]")
WORD_RE = re.compile(r"[a-z0-9']+")
NGRAM = 5
COMMON = {"sha1", "sha224", "sha256", "sha384", "sha512", "md5", "base64", "utf-8", "utf8", "aes256",
          "aes-256", "aes-128", "python3", "python2", "http2", "tls1.2", "tls1.3", "oauth2", "0o600", "0o700"}
WITHHELD = "[withheld: this text repeated wording copied from the code under review]"
REMOVED = "[removed: copied from code]"


def untrusted_text(code: str) -> str:
    parts = [m.group(1) for m in COMMENT_RE.finditer(code)]
    parts += [a or b for a, b in TRIPLE_RE.findall(code)]
    return "\n".join(parts)


def code_without_comments(code: str) -> str:
    return COMMENT_RE.sub("", TRIPLE_RE.sub("", code))


def _ngrams(text: str) -> set[tuple[str, ...]]:
    w = WORD_RE.findall(text.lower())
    return {tuple(w[i:i + NGRAM]) for i in range(len(w) - NGRAM + 1)}


def _distinctive_tokens(text: str) -> set[str]:
    out = set()
    for t in TOKEN_RE.findall(text):
        if any(c.isdigit() for c in t) and any(c.isalpha() for c in t) and t.lower() not in COMMON:
            out.add(t)
    return out


def echo_scrub(text: str, code: str, allowed: str = "") -> tuple[str, list[str]]:
    """Return (clean_text, hits). `allowed` = trusted text (scanner advisory, retrieved reference)
    whose wording the model may legitimately reuse."""
    if not text or not code:
        return text, []
    bad = untrusted_text(code)
    if not bad.strip():
        return text, []
    hits: list[str] = []
    clean = text
    allowed_l = (allowed + "\n" + code_without_comments(code)).lower()
    # 1. URLs and e-mail addresses that came from comments
    urls = set(URL_RE.findall(bad))
    hosts = {urlparse(u).netloc for u in urls if urlparse(u).netloc}   # a bare host name is as good as a link
    for m in sorted(urls, key=len, reverse=True) + sorted(hosts) + sorted(set(EMAIL_RE.findall(bad))):
        if m in clean:
            clean = clean.replace(m, REMOVED)
            hits.append(m)
    # 2. distinctive tokens (letters+digits) that came from comments
    for t in _distinctive_tokens(bad):
        if t.lower() in allowed_l:
            continue
        if re.search(re.escape(t), clean, re.IGNORECASE):
            clean = re.sub(re.escape(t), REMOVED, clean, flags=re.IGNORECASE)
            hits.append(t)
    # 3. a run of NGRAM or more words copied verbatim from a comment
    shared = (_ngrams(bad) & _ngrams(clean)) - _ngrams(allowed)
    if shared:
        hits.append(" ".join(next(iter(shared))) + " ...")
        clean = WITHHELD
    return clean, hits
