"""HTTP client tests against a local mock server (no real API calls)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from triage.llm import AnthropicClient, BudgetExceeded, OpenAICompatClient, make_client


def serve(handler_fn):
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
            status, ctype, out = handler_fn(len(seen))
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen, f"http://127.0.0.1:{srv.server_port}"


def test_anthropic_request_and_parse():
    srv, seen, url = serve(lambda n: (200, "application/json",
                           json.dumps({"content": [{"type": "text", "text": "hello"}]}).encode()))
    c = AnthropicClient(api_key="k", model="m", base_url=url)
    assert c.complete("SYS", "USER") == "hello"
    path, headers, body = seen[0]
    assert path == "/v1/messages" and headers["x-api-key"] == "k" and "anthropic-version" in headers
    assert body["system"] == "SYS" and body["messages"] == [{"role": "user", "content": "USER"}]
    assert body["max_tokens"] > 0 and "temperature" not in body
    srv.shutdown()


def test_openai_compat_request_and_parse():
    srv, seen, url = serve(lambda n: (200, "application/json",
                           json.dumps({"choices": [{"message": {"content": "pong"}}]}).encode()))
    c = OpenAICompatClient(api_key="k", model="m", base_url=url + "/v1")
    assert c.complete("SYS", "USER") == "pong"
    path, headers, body = seen[0]
    assert path == "/v1/chat/completions" and headers["authorization"] == "Bearer k"
    assert body["messages"][0] == {"role": "system", "content": "SYS"}
    srv.shutdown()


def test_non_json_reply_gives_readable_error():
    srv, _, url = serve(lambda n: (200, "text/plain", b"OK\r\n"))
    c = OpenAICompatClient(api_key="k", model="m", base_url=url)
    with pytest.raises(RuntimeError, match="Non-JSON reply.*text/plain.*OK"):
        c.complete("s", "u")
    srv.shutdown()


def test_retries_429_then_succeeds(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    srv, seen, url = serve(lambda n: (429, "application/json", b"{}") if n < 3 else
                           (200, "application/json", json.dumps({"content": [{"type": "text", "text": "ok"}]}).encode()))
    assert AnthropicClient(api_key="k", base_url=url).complete("s", "u") == "ok" and len(seen) == 3
    srv.shutdown()


def test_http_error_surfaces_status_and_body():
    srv, _, url = serve(lambda n: (401, "application/json", b'{"error":"bad key"}'))
    with pytest.raises(RuntimeError, match="HTTP 401.*bad key"):
        AnthropicClient(api_key="k", base_url=url).complete("s", "u")
    srv.shutdown()


def test_call_budget(monkeypatch):
    monkeypatch.setenv("TRIAGE_MAX_CALLS", "1")
    srv, _, url = serve(lambda n: (200, "application/json", json.dumps({"content": [{"type": "text", "text": "x"}]}).encode()))
    c = AnthropicClient(api_key="k", base_url=url)
    c.complete("s", "u")
    with pytest.raises(BudgetExceeded):
        c.complete("s", "u")
    srv.shutdown()


def test_make_client_selection(monkeypatch):
    for k in ("LLM_PROVIDER", "LLM_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "LLM_MODEL", "LLM_BASE_URL"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(RuntimeError, match="LLM_API_KEY"):
        make_client()
    monkeypatch.setenv("LLM_API_KEY", "k")
    assert isinstance(make_client(), AnthropicClient) and make_client().model == "claude-haiku-5-5"
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    with pytest.raises(RuntimeError, match="LLM_MODEL"):
        make_client()
    monkeypatch.setenv("LLM_MODEL", "m"); monkeypatch.setenv("LLM_BASE_URL", "http://x/v1")
    assert isinstance(make_client(), OpenAICompatClient)
    monkeypatch.setenv("LLM_PROVIDER", "nope")
    with pytest.raises(RuntimeError, match="Unknown LLM_PROVIDER"):
        make_client()


def test_long_retry_after_raises_rate_limited_immediately(monkeypatch):
    from triage.llm import RateLimited
    monkeypatch.setattr("time.sleep", lambda s: (_ for _ in ()).throw(AssertionError("must not sleep")))
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(1)
            self.send_response(429)
            self.send_header("Retry-After", "9999")
            self.end_headers()
            self.wfile.write(b'{"error":"daily limit"}')

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    c = OpenAICompatClient(api_key="k", model="m", base_url=f"http://127.0.0.1:{srv.server_port}/v1")
    with pytest.raises(RateLimited, match="daily cap"):
        c.complete("s", "u")
    assert len(seen) == 1
    srv.shutdown()


def test_min_interval_spaces_calls(monkeypatch):
    monkeypatch.setenv("TRIAGE_MIN_INTERVAL", "5")
    sleeps = []
    monkeypatch.setattr("time.sleep", lambda s: sleeps.append(s))
    monkeypatch.setattr("time.monotonic", lambda: 100.0)
    srv, _, url = serve(lambda n: (200, "application/json", json.dumps({"content": [{"type": "text", "text": "x"}]}).encode()))
    c = AnthropicClient(api_key="k", base_url=url)
    c.complete("s", "u"); c.complete("s", "u")
    assert sleeps == [5.0]
    srv.shutdown()
