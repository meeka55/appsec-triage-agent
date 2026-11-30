"""LLM clients (Anthropic, OpenAI-compatible), on-disk cache wrapper, and a scripted fake for tests."""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Protocol
from urllib.parse import urlparse

DEFAULT_ANTHROPIC_MODEL = "claude-haiku-5-5"

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def _check_url(url: str) -> None:
    """Allow https anywhere; plain http only for localhost (keeps API keys off the wire)."""
    parts = urlparse(url)
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS):
        return
    raise ValueError(f"unsupported URL {url!r}: use https (http is allowed only for localhost)")


class LLMClient(Protocol):
    def complete(self, system: str, user: str) -> str: ...


class BudgetExceeded(RuntimeError):
    pass


class RateLimited(RuntimeError):
    """The server asked us to wait too long to retry (typically a daily cap)."""


MAX_WAIT = 120  # seconds; a longer Retry-After is treated as a daily cap, not a blip


class _HTTPClient:
    """Shared plumbing: call budget, retries on 429/5xx, readable errors for non-JSON replies."""

    def __init__(self, model: str, max_calls: int | None, max_retries: int = 4):
        self.model = model
        self.max_calls = int(os.environ.get("TRIAGE_MAX_CALLS", max_calls or 120))
        self.max_retries = max_retries
        self.min_interval = float(os.environ.get("TRIAGE_MIN_INTERVAL", "0"))  # seconds between real calls
        self._last = 0.0
        self.calls = 0

    def _post(self, url: str, headers: dict, payload: dict) -> dict:
        if self.calls >= self.max_calls:
            raise BudgetExceeded(f"call budget of {self.max_calls} reached")
        _check_url(url)
        body = json.dumps(payload).encode()
        # Cloudflare-fronted APIs (e.g. Groq) reject urllib's default User-Agent with error 1010.
        headers = {**headers, "User-Agent": "appsec-triage-agent/0.1 (+https://github.com/meeka55/appsec-triage-agent)"}
        for attempt in range(self.max_retries + 1):
            if self.min_interval and self._last:
                gap = self.min_interval - (time.monotonic() - self._last)
                if gap > 0:
                    time.sleep(gap)
            self._last = time.monotonic()
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                # URL comes from operator config and is validated by _check_url above
                with urllib.request.urlopen(req, timeout=90) as resp:  # nosec B310
                    raw = resp.read()
                    status, ctype = resp.status, resp.headers.get("Content-Type")
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    raise RuntimeError(f"Non-JSON reply: HTTP {status}, content-type {ctype}, "
                                       f"body starts: {raw[:200]!r}")
                self.calls += 1
                return data
            except urllib.error.HTTPError as e:
                detail = e.read().decode(errors="replace")[:500]
                if e.code in (429, 500, 502, 503, 529) and attempt < self.max_retries:
                    try:
                        wait = float(e.headers.get("Retry-After") or 2 ** (attempt + 1))
                    except ValueError:
                        wait = 2 ** (attempt + 1)
                    if e.code == 429 and wait > MAX_WAIT:
                        raise RateLimited(f"rate limited; server asks to wait {wait:.0f}s "
                                          f"(likely a daily cap). Detail: {detail[:200]}") from e
                    time.sleep(min(wait, MAX_WAIT))
                    continue
                raise RuntimeError(f"HTTP {e.code} from {url}: {detail}") from e
        raise RuntimeError("unreachable")


class AnthropicClient(_HTTPClient):
    """Anthropic Messages API. Needs an API key (LLM_API_KEY or ANTHROPIC_API_KEY)."""

    def __init__(self, api_key: str | None = None, model: str | None = None,
                 base_url: str | None = None, max_calls: int | None = None):
        super().__init__(model or os.environ.get("LLM_MODEL") or DEFAULT_ANTHROPIC_MODEL, max_calls)
        self.api_key = api_key or os.environ.get("LLM_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise RuntimeError("Set LLM_API_KEY (or ANTHROPIC_API_KEY) to your Anthropic API key.")
        self.url = (base_url or os.environ.get("LLM_BASE_URL") or "https://api.anthropic.com").rstrip("/") + "/v1/messages"

    def complete(self, system: str, user: str) -> str:
        data = self._post(
            self.url,
            {"x-api-key": self.api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
            {"model": self.model, "max_tokens": 1024, "system": system,
             "messages": [{"role": "user", "content": user}]},
        )
        try:
            return "".join(b.get("text", "") for b in data["content"] if b.get("type") == "text")
        except (KeyError, TypeError):
            raise RuntimeError(f"Unexpected Anthropic reply shape: {str(data)[:300]}")


class OpenAICompatClient(_HTTPClient):
    """Any OpenAI-compatible /chat/completions endpoint (set LLM_BASE_URL, LLM_API_KEY, LLM_MODEL)."""

    def __init__(self, api_key: str | None = None, model: str | None = None,
                 base_url: str | None = None, max_calls: int | None = None):
        model = model or os.environ.get("LLM_MODEL")
        if not model:
            raise RuntimeError("Set LLM_MODEL for the openai provider.")
        super().__init__(model, max_calls)
        self.api_key = api_key or os.environ.get("LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
        if not self.api_key:
            raise RuntimeError("Set LLM_API_KEY for the openai provider.")
        base = base_url or os.environ.get("LLM_BASE_URL")
        if not base:
            raise RuntimeError("Set LLM_BASE_URL for the openai provider (for example https://api.openai.com/v1).")
        self.url = base.rstrip("/") + "/chat/completions"

    def complete(self, system: str, user: str) -> str:
        data = self._post(
            self.url,
            {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
            {"model": self.model, "temperature": 0,
             "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]},
        )
        try:
            return data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise RuntimeError(f"Unexpected reply shape: {str(data)[:300]}")


def make_client(model: str | None = None) -> LLMClient:
    """Provider chosen by LLM_PROVIDER: 'anthropic' (default) or 'openai' (OpenAI-compatible)."""
    provider = os.environ.get("LLM_PROVIDER", "anthropic").lower()
    if provider == "anthropic":
        return AnthropicClient(model=model)
    if provider in ("openai", "openai_compat"):
        return OpenAICompatClient(model=model)
    raise RuntimeError(f"Unknown LLM_PROVIDER {provider!r}; use 'anthropic' or 'openai'.")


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
