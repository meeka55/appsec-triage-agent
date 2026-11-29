"""LLM clients: GitHub Models (real), on-disk cache wrapper, and a scripted fake for tests."""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Protocol

ENDPOINT = "https://models.github.ai/inference/chat/completions"
DEFAULT_MODEL = "openai/gpt-4.1-mini"


class LLMClient(Protocol):
    def complete(self, system: str, user: str) -> str: ...


class BudgetExceeded(RuntimeError):
    pass


class GitHubModelsClient:
    """Calls GitHub Models. Token needs `models: read` (Actions: permissions: models: read)."""

    def __init__(self, token: str | None = None, model: str | None = None,
                 max_calls: int | None = None, max_retries: int = 4):
        self.token = token or os.environ.get("GH_MODELS_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if not self.token:
            raise RuntimeError("Set GH_MODELS_TOKEN (or GITHUB_TOKEN in Actions) with models:read access.")
        self.model = model or os.environ.get("TRIAGE_MODEL", DEFAULT_MODEL)
        self.max_calls = int(os.environ.get("TRIAGE_MAX_CALLS", max_calls or 120))
        self.max_retries = max_retries
        self.calls = 0

    def complete(self, system: str, user: str) -> str:
        if self.calls >= self.max_calls:
            raise BudgetExceeded(f"call budget of {self.max_calls} reached")
        body = json.dumps({
            "model": self.model,
            "temperature": 0,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }).encode()
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        }
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(ENDPOINT, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = json.loads(resp.read())
                self.calls += 1
                return data["choices"][0]["message"]["content"]
            except urllib.error.HTTPError as e:
                detail = e.read().decode(errors="replace")[:500]
                if e.code in (429, 500, 502, 503) and attempt < self.max_retries:
                    wait = float(e.headers.get("Retry-After") or 2 ** (attempt + 1))
                    time.sleep(min(wait, 60))
                    continue
                raise RuntimeError(f"GitHub Models HTTP {e.code}: {detail}") from e
        raise RuntimeError("unreachable")


class CachedClient:
    """Caches responses on disk by hash of (model, system, user) so reruns cost no requests."""

    def __init__(self, inner: LLMClient, cache_dir: str | Path = ".cache/llm"):
        self.inner = inner
        self.dir = Path(cache_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.hits = 0
        self.misses = 0

    def complete(self, system: str, user: str) -> str:
        model = getattr(self.inner, "model", "unknown")
        key = hashlib.sha256(f"{model}\x00{system}\x00{user}".encode()).hexdigest()
        f = self.dir / f"{key}.json"
        if f.exists():
            self.hits += 1
            return json.loads(f.read_text())["text"]
        self.misses += 1
        text = self.inner.complete(system, user)
        f.write_text(json.dumps({"text": text}))
        return text


class FakeLLM:
    """Test double. `fn(system, user) -> str`; records every call."""

    def __init__(self, fn: Callable[[str, str], str]):
        self.fn = fn
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        return self.fn(system, user)
