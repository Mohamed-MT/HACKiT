"""
AI provider layer.

HACKiT does not bundle a model. The user brings one of:

  * ollama     — a local Ollama server (free; nothing leaves the machine)
  * anthropic  — Anthropic's API with the user's own key
  * openai     — any OpenAI-compatible chat endpoint with the user's own
                 key and base URL (OpenAI, OpenRouter, Groq, LM Studio,
                 vLLM, Gemini's compatibility endpoint, ...)

All three speak plain HTTPS/HTTP through httpx, so no vendor SDKs are
needed. The models are used as *text-in, text-out* teachers only: HACKiT
gives them no tools and never executes anything they say.

Network safety (this module is the only place HACKiT makes requests):
  * TLS certificate verification is always on.
  * Redirects are NOT followed — a redirect could carry an API key
    header to a different host.
  * Responses are read through a hard size cap.
  * Endpoint URLs come from config.validate_base_url (no embedded
    credentials; http:// only for localhost/private Ollama hosts).
  * Error text shown to the user is sanitized and scrubbed of anything
    that looks like a key; the key itself is never included in an
    exception, log line, or message.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

import httpx

from hackit.config import (
    _MODEL_RE,
    ENV_KEY_NAMES,
    PROVIDER_LABELS,
    ConfigValueError,
    HackitConfig,
    get_api_key,
    key_source,
    validate_base_url,
)
from hackit.guardrails import redact_secrets, sanitize_context

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"
ANSWER_MAX_TOKENS = 1800


class LLMError(Exception):
    """An AI-provider problem, with a message that is safe and useful to show the user."""


Message = dict[str, str]


def _timeouts(read_seconds: float) -> httpx.Timeout:
    return httpx.Timeout(connect=10.0, read=read_seconds, write=30.0, pool=10.0)


def _error_detail(body: bytes) -> str:
    """Pulls a short, sanitized provider error message out of an error response body."""
    try:
        data = json.loads(body[:20000])
        err = data.get("error", data) if isinstance(data, dict) else {}
        msg = err.get("message") if isinstance(err, dict) else err
        if isinstance(msg, str):
            return redact_secrets(sanitize_context(msg, 200)).replace("\n", " ")
    except (ValueError, AttributeError, RecursionError):  # RecursionError: deeply nested hostile JSON
        pass
    return ""


def _post_json(
    url: str,
    headers: dict[str, str],
    payload: dict,
    *,
    read_timeout: float,
    trust_env: bool,
    provider: str,
    model: str = "",
) -> dict:
    try:
        with httpx.Client(timeout=_timeouts(read_timeout), follow_redirects=False, verify=True, trust_env=trust_env) as client:
            # auth=None: never let ~/.netrc (read when trust_env is on) add credentials of its own.
            with client.stream("POST", url, headers=headers, json=payload, auth=None) as resp:
                body = bytearray()
                for chunk in resp.iter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise LLMError(f"{provider} sent an unexpectedly large response; ignoring it.")
                status = resp.status_code
    except httpx.ConnectError as e:
        if provider == "Ollama":
            raise LLMError("Can't reach Ollama. Is it running? Start it with `ollama serve` (or open the Ollama app).") from e
        raise LLMError(f"Can't connect to {provider}. Check your internet connection and the endpoint URL.") from e
    except httpx.TimeoutException as e:
        raise LLMError(
            f"{provider} took too long to answer. "
            + ("Large local models can be slow — try a smaller model." if provider == "Ollama" else "Try again in a moment.")
        ) from e
    except (httpx.InvalidURL, httpx.UnsupportedProtocol) as e:
        raise LLMError("The configured endpoint URL isn't usable. Fix it with `hackit ai setup`.") from e
    except httpx.HTTPError as e:
        raise LLMError(f"Network error talking to {provider} ({type(e).__name__}).") from e

    if 300 <= status < 400:
        raise LLMError(f"{provider} tried to redirect the request; refusing to follow it for safety. Check the endpoint URL.")
    if status >= 400:
        detail = _error_detail(bytes(body))
        hint = {
            400: "The request was rejected — the model name may be wrong or unsupported.",
            401: "The API key was rejected. Check it with `hackit ai setup`.",
            403: "Access was denied for this key or model.",
            404: (
                f"Model not found. Pull it first with `ollama pull {model}`." if provider == "Ollama" and model
                else "Model or endpoint not found — check the model name and base URL."
            ),
            429: "Rate limit or quota reached. Wait a bit, or check your plan/credits.",
        }.get(status, f"{provider} returned an error (HTTP {status}).")
        raise LLMError(hint + (f" Provider said: {detail}" if detail else ""))
    try:
        data = json.loads(bytes(body))
    except (ValueError, RecursionError) as e:
        raise LLMError(f"{provider} returned something that isn't valid JSON — is the endpoint URL right?") from e
    if not isinstance(data, dict):
        raise LLMError(f"{provider} returned an unexpected response shape.")
    return data


# --------------------------------------------------------------------
# Providers
# --------------------------------------------------------------------
class Provider:
    label = "provider"

    def chat(self, system: str, messages: list[Message]) -> str:  # pragma: no cover - interface
        raise NotImplementedError


@dataclass
class OllamaProvider(Provider):
    host: str
    model: str
    num_ctx: int = 8192
    label: str = "Ollama"

    def chat(self, system: str, messages: list[Message]) -> str:
        if not self.model:
            raise LLMError("No Ollama model selected. Run `ollama list` to see what you have, then `hackit ai setup`.")
        data = _post_json(
            f"{self.host}/api/chat",
            {"Content-Type": "application/json"},
            {
                "model": self.model,
                "messages": [{"role": "system", "content": system}, *messages],
                "stream": False,
                # Ollama's default context window is small and silently truncates long prompts.
                "options": {"num_ctx": self.num_ctx, "temperature": 0.2},
            },
            read_timeout=240.0,
            trust_env=False,  # local server: don't route through proxy env vars
            provider="Ollama",
            model=self.model,
        )
        msg = data.get("message")
        text = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(text, str) or not text.strip():
            raise LLMError("Ollama returned an empty answer. Try again, or try a different model.")
        return text


@dataclass
class AnthropicProvider(Provider):
    api_key: str = field(repr=False)
    model: str
    label: str = "Anthropic"

    def chat(self, system: str, messages: list[Message]) -> str:
        data = _post_json(
            ANTHROPIC_URL,
            {"x-api-key": self.api_key, "anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json"},
            {"model": self.model, "max_tokens": ANSWER_MAX_TOKENS, "system": system, "messages": messages},
            read_timeout=90.0,
            trust_env=True,
            provider="Anthropic",
            model=self.model,
        )
        blocks = data.get("content")
        parts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"] if isinstance(blocks, list) else []
        text = "\n".join(p for p in parts if isinstance(p, str)).strip()
        if not text:
            raise LLMError("Anthropic returned an empty answer.")
        return text


@dataclass
class OpenAICompatProvider(Provider):
    api_key: str = field(repr=False)
    base_url: str
    model: str
    label: str = "OpenAI-compatible"

    def chat(self, system: str, messages: list[Message]) -> str:
        if not self.model:
            raise LLMError("No model name set for the OpenAI-compatible provider. Run `hackit ai setup` and enter one.")
        data = _post_json(
            f"{self.base_url}/chat/completions",
            {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
            {"model": self.model, "messages": [{"role": "system", "content": system}, *messages]},
            read_timeout=90.0,
            trust_env=True,
            provider="OpenAI-compatible endpoint",
            model=self.model,
        )
        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as e:
            raise LLMError("The endpoint's response wasn't in the OpenAI chat format — check the base URL.") from e
        if not isinstance(text, str) or not text.strip():
            raise LLMError("The endpoint returned an empty answer.")
        return text


# --------------------------------------------------------------------
# Factory / status helpers
# --------------------------------------------------------------------
def make_provider(cfg: HackitConfig) -> Provider:
    """Builds the configured provider, or raises LLMError explaining what's missing."""
    p = cfg.ai_provider
    try:
        if p == "ollama":
            return OllamaProvider(validate_base_url(cfg.ollama_host, sends_api_key=False), cfg.ollama_model, cfg.ollama_num_ctx)
        if p in ENV_KEY_NAMES:
            key = get_api_key(cfg, p)
            if not key:
                raise LLMError(
                    f"No API key set for {PROVIDER_LABELS[p]}. Run `hackit ai setup` (the key stays in memory for this session), "
                    f"or set {ENV_KEY_NAMES[p]} in your environment."
                )
            if p == "anthropic":
                return AnthropicProvider(key, cfg.llm_model)
            return OpenAICompatProvider(key, validate_base_url(cfg.openai_base_url, sends_api_key=True), cfg.openai_model)
    except ConfigValueError as e:
        raise LLMError(str(e)) from e
    raise LLMError("No AI provider is configured. Run `hackit ai setup`, or keep using the built-in knowledge base.")


def ai_enabled(cfg: HackitConfig) -> bool:
    return cfg.ai_provider in ("ollama", "anthropic", "openai")


def describe(cfg: HackitConfig) -> str:
    """One-line status, e.g. 'Anthropic · claude-… · key: session'. Never includes the key."""
    p = cfg.ai_provider
    if p == "ollama":
        return f"Ollama · {cfg.ollama_model or 'no model selected'} · {cfg.ollama_host}"
    if p == "anthropic":
        return f"Anthropic · {cfg.llm_model} · key: {key_source(cfg, p)}"
    if p == "openai":
        return f"OpenAI-compatible · {cfg.openai_model or 'no model set'} · {cfg.openai_base_url} · key: {key_source(cfg, p)}"
    return "Off — using the built-in knowledge base only"


def list_ollama_models(host: str) -> list[str]:
    """Names of models installed in a local Ollama server (GET /api/tags)."""
    try:
        base = validate_base_url(host, sends_api_key=False)
        with httpx.Client(timeout=_timeouts(10.0), follow_redirects=False, trust_env=False) as client:
            resp = client.get(f"{base}/api/tags")
        if resp.status_code != 200 or len(resp.content) > MAX_RESPONSE_BYTES:
            raise LLMError(f"Ollama answered with HTTP {resp.status_code}.")
        models = resp.json().get("models", [])
        names = [m["name"] for m in models if isinstance(m, dict) and isinstance(m.get("name"), str)]
        # Names come from the server: keep only well-formed ones so a hostile
        # server cannot smuggle terminal escape codes or markup into our UI.
        return sorted(n for n in names if _MODEL_RE.match(n))
    except ConfigValueError as e:
        raise LLMError(str(e)) from e
    except httpx.HTTPError as e:
        raise LLMError("Can't reach Ollama. Is it running? Start it with `ollama serve` (or open the Ollama app).") from e
    except (ValueError, AttributeError, RecursionError) as e:
        raise LLMError("Ollama returned an unexpected response.") from e


def test_connection(cfg: HackitConfig) -> str:
    """Sends a tiny request to verify the provider/key/model work. Returns a short success message."""
    provider = make_provider(cfg)
    reply = provider.chat("You are a connectivity check. Reply with the single word: ready", [{"role": "user", "content": "ping"}])
    return f"{provider.label} responded: {sanitize_context(reply, 60).strip()!r}"
