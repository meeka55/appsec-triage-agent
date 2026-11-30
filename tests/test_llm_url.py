import pytest

from triage.llm import _check_url


@pytest.mark.parametrize("bad", [
    "file:///etc/passwd", "ftp://example.com/x", "gopher://x", "javascript:alert(1)", "",
    "http://example.com/v1", "http://api.groq.com/openai/v1",
])
def test_check_url_rejects(bad):
    with pytest.raises(ValueError):
        _check_url(bad)


@pytest.mark.parametrize("good", [
    "https://api.groq.com/openai/v1/chat/completions",
    "https://api.anthropic.com/v1/messages",
    "http://localhost:11434/v1/chat/completions",
    "http://127.0.0.1:8000/v1/chat/completions",
    "http://[::1]:8000/v1/chat/completions",
])
def test_check_url_accepts(good):
    _check_url(good)
