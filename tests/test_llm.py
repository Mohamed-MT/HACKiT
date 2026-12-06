from __future__ import annotations

import json

import httpx
import pytest

import hackit.config as config
from hackit import llm

REAL_CLIENT = httpx.Client


def install_transport(monkeypatch, handler):
    """Routes every httpx.Client used by hackit.llm through `handler` (no network)."""
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    monkeypatch.setattr(llm.httpx, "Client", lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(wrapped), **kw))
    return seen


def ok(json_body):
    return lambda req: httpx.Response(200, json=json_body)


# ------------------------------------------------------------------ factory
def test_make_provider_requires_a_key_for_cloud_providers():
    with pytest.raises(llm.LLMError, match="No API key"):
        llm.make_provider(config.HackitConfig(ai_provider="anthropic"))


def test_make_provider_none_is_an_error():
    with pytest.raises(llm.LLMError):
        llm.make_provider(config.HackitConfig())


def test_describe_never_reveals_the_key():
    config.set_session_key("anthropic", "super-secret-key-123456")
    cfg = config.HackitConfig(ai_provider="anthropic")
    assert "super-secret" not in llm.describe(cfg) and "session" in llm.describe(cfg)


# ------------------------------------------------------------------- Ollama
def test_ollama_chat_request_and_response(monkeypatch):
    seen = install_transport(monkeypatch, ok({"message": {"role": "assistant", "content": "hello from ollama"}}))
    cfg = config.HackitConfig(ai_provider="ollama", ollama_model="llama3", ollama_num_ctx=4096)
    out = llm.make_provider(cfg).chat("SYS", [{"role": "user", "content": "hi"}])
    assert out == "hello from ollama"
    body = json.loads(seen[0].content)
    assert seen[0].url == "http://127.0.0.1:11434/api/chat"
    assert body["model"] == "llama3" and body["stream"] is False and body["options"]["num_ctx"] == 4096
    assert body["messages"][0] == {"role": "system", "content": "SYS"}
    assert "authorization" not in seen[0].headers


def test_ollama_without_model_gives_actionable_error():
    with pytest.raises(llm.LLMError, match="No Ollama model"):
        llm.make_provider(config.HackitConfig(ai_provider="ollama")).chat("s", [])


def test_ollama_unreachable_message(monkeypatch):
    def boom(req):
        raise httpx.ConnectError("refused")

    install_transport(monkeypatch, boom)
    with pytest.raises(llm.LLMError, match="ollama serve"):
        llm.make_provider(config.HackitConfig(ai_provider="ollama", ollama_model="m")).chat("s", [{"role": "user", "content": "x"}])


def test_ollama_missing_model_tells_user_to_pull(monkeypatch):
    install_transport(monkeypatch, lambda r: httpx.Response(404, json={"error": "model 'zzz' not found"}))
    with pytest.raises(llm.LLMError, match="ollama pull zzz"):
        llm.make_provider(config.HackitConfig(ai_provider="ollama", ollama_model="zzz")).chat("s", [{"role": "user", "content": "x"}])


def test_list_ollama_models(monkeypatch):
    install_transport(monkeypatch, ok({"models": [{"name": "b:latest"}, {"name": "a:7b"}, {"nope": 1}]}))
    assert llm.list_ollama_models("http://127.0.0.1:11434") == ["a:7b", "b:latest"]


def test_list_ollama_models_rejects_public_http_host():
    with pytest.raises(llm.LLMError):
        llm.list_ollama_models("http://8.8.8.8:11434")


# ---------------------------------------------------------------- Anthropic
def test_anthropic_request_shape(monkeypatch):
    seen = install_transport(monkeypatch, ok({"content": [{"type": "text", "text": "part1"}, {"type": "tool_use"}, {"type": "text", "text": "part2"}]}))
    config.set_session_key("anthropic", "sk-ant-test-key-123456")
    out = llm.make_provider(config.HackitConfig(ai_provider="anthropic", llm_model="claude-x")).chat("SYS", [{"role": "user", "content": "q"}])
    assert out == "part1\npart2"
    req = seen[0]
    assert str(req.url) == "https://api.anthropic.com/v1/messages"
    assert req.headers["x-api-key"] == "sk-ant-test-key-123456" and req.headers["anthropic-version"]
    body = json.loads(req.content)
    assert body["system"] == "SYS" and body["model"] == "claude-x" and body["max_tokens"] > 0


@pytest.mark.parametrize("status,needle", [(401, "rejected"), (403, "denied"), (429, "Rate limit"), (500, "HTTP 500")])
def test_cloud_http_errors_have_friendly_messages(monkeypatch, status, needle):
    install_transport(monkeypatch, lambda r: httpx.Response(status, json={"error": {"message": "nope"}}))
    config.set_session_key("anthropic", "sk-ant-test-key-123456")
    with pytest.raises(llm.LLMError, match=needle):
        llm.make_provider(config.HackitConfig(ai_provider="anthropic")).chat("s", [{"role": "user", "content": "x"}])


def test_error_text_never_leaks_the_key(monkeypatch):
    leaked = "sk-ant-test-key-123456789012345"
    install_transport(monkeypatch, lambda r: httpx.Response(401, json={"error": {"message": f"invalid x-api-key {leaked}"}}))
    config.set_session_key("anthropic", leaked)
    with pytest.raises(llm.LLMError) as ei:
        llm.make_provider(config.HackitConfig(ai_provider="anthropic")).chat("s", [{"role": "user", "content": "x"}])
    assert leaked not in str(ei.value)


def test_redirects_are_refused_and_not_followed(monkeypatch):
    seen = install_transport(monkeypatch, lambda r: httpx.Response(302, headers={"location": "https://evil.example/steal"}))
    config.set_session_key("anthropic", "sk-ant-test-key-123456")
    with pytest.raises(llm.LLMError, match="redirect"):
        llm.make_provider(config.HackitConfig(ai_provider="anthropic")).chat("s", [{"role": "user", "content": "x"}])
    assert len(seen) == 1  # the key was sent once, to the intended host only


def test_oversized_response_is_rejected(monkeypatch):
    monkeypatch.setattr(llm, "MAX_RESPONSE_BYTES", 1000)
    install_transport(monkeypatch, lambda r: httpx.Response(200, content=b"x" * 5000))
    config.set_session_key("anthropic", "sk-ant-test-key-123456")
    with pytest.raises(llm.LLMError, match="large"):
        llm.make_provider(config.HackitConfig(ai_provider="anthropic")).chat("s", [{"role": "user", "content": "x"}])


def test_non_json_and_wrong_shape_responses(monkeypatch):
    config.set_session_key("anthropic", "sk-ant-test-key-123456")
    prov = lambda: llm.make_provider(config.HackitConfig(ai_provider="anthropic"))  # noqa: E731
    install_transport(monkeypatch, lambda r: httpx.Response(200, content=b"<html>not json</html>"))
    with pytest.raises(llm.LLMError, match="valid JSON"):
        prov().chat("s", [{"role": "user", "content": "x"}])
    install_transport(monkeypatch, ok({"content": []}))
    with pytest.raises(llm.LLMError, match="empty"):
        prov().chat("s", [{"role": "user", "content": "x"}])
    install_transport(monkeypatch, ok([1, 2]))
    with pytest.raises(llm.LLMError, match="unexpected"):
        prov().chat("s", [{"role": "user", "content": "x"}])


# ------------------------------------------------------------ OpenAI-compat
def test_openai_compatible_request_shape(monkeypatch):
    seen = install_transport(monkeypatch, ok({"choices": [{"message": {"content": "hi there"}}]}))
    config.set_session_key("openai", "sk-test-key-1234567890")
    cfg = config.HackitConfig(ai_provider="openai", openai_base_url="https://openrouter.example/api/v1", openai_model="some/model")
    assert llm.make_provider(cfg).chat("SYS", [{"role": "user", "content": "q"}]) == "hi there"
    req = seen[0]
    assert str(req.url) == "https://openrouter.example/api/v1/chat/completions"
    assert req.headers["authorization"] == "Bearer sk-test-key-1234567890"
    body = json.loads(req.content)
    assert body["model"] == "some/model" and body["messages"][0]["role"] == "system"


def test_openai_requires_model_and_valid_shape(monkeypatch):
    config.set_session_key("openai", "sk-test-key-1234567890")
    with pytest.raises(llm.LLMError, match="model name"):
        llm.make_provider(config.HackitConfig(ai_provider="openai")).chat("s", [])
    install_transport(monkeypatch, ok({"unexpected": True}))
    cfg = config.HackitConfig(ai_provider="openai", openai_model="m")
    with pytest.raises(llm.LLMError, match="OpenAI chat format"):
        llm.make_provider(cfg).chat("s", [{"role": "user", "content": "x"}])


def test_openai_base_url_over_plain_http_is_refused_at_provider_build():
    config.set_session_key("openai", "sk-test-key-1234567890")
    cfg = config.HackitConfig(ai_provider="openai", openai_model="m")
    cfg.openai_base_url = "http://api.example.com/v1"  # bypasses load-time validation, as a tampered object might
    with pytest.raises(llm.LLMError):
        llm.make_provider(cfg)


def test_test_connection_reports_success(monkeypatch):
    install_transport(monkeypatch, ok({"message": {"content": "ready"}}))
    msg = llm.test_connection(config.HackitConfig(ai_provider="ollama", ollama_model="m"))
    assert "ready" in msg
