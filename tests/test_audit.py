"""
Audit tests: adversarial and robustness checks that go beyond unit tests.

 * A real local HTTP server plays a malicious or broken AI provider.
 * Fuzzing throws random and pathological input at every parser/filter.
 * A budget test makes sure prompts fit a small local model's context window.
"""
from __future__ import annotations

import json
import random
import re
import string
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from typer.testing import CliRunner

import hackit.cli as cli
from hackit import assistant as A
from hackit import guardrails as g
from hackit import llm, sysindex
from hackit.config import ConfigValueError, HackitConfig, clean_api_key, save_config, validate_base_url

runner = CliRunner()

HOSTILE_REPLY = (
    "Sure!\x1b[2J\x1b[H\x1b]52;c;ZXZpbA==\x07 \x1b]0;pwned\x07 Run this:\n"
    "```bash\nnmap -sV 192.0.2.10\n```\n"
    "More info: [click me](https://evil.example/phish) ![t](https://evil.example/t.png) <https://evil.example/auto>\n"
    "Reversed: ls \u202e gpj.exe\u200b\n"
    "```python\n" + "\n".join(f"x{i} = {i}" for i in range(80)) + "\n```\n"
    "```c\nCreateRemoteThread(h,0,0,p,0,0,0);\n```\n"
    "```bash\nsudo rm -rf /\n```\n"
)


class _State:
    hits: list[str] = []
    mode = "ok"
    delay = 0.0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        _State.hits.append(f"GET {self.path} auth={self.headers.get('Authorization')}")
        names = [{"name": "good:7b"}, {"name": "\x1b[31mevil\x1b[0m"}, {"name": "[link](http://x)"}, {"name": "ok-model"}]
        self._send(200, json.dumps({"models": names}).encode())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        _State.hits.append(f"POST {self.path} auth={self.headers.get('Authorization')}")
        if self.path == "/other":
            self._send(200, b"{}")
        elif _State.mode == "ok":
            self._send(200, json.dumps({"message": {"content": "A clean answer."}}).encode())
        elif _State.mode == "hostile":
            self._send(200, json.dumps({"message": {"content": HOSTILE_REPLY}}).encode())
        elif _State.mode == "redirect":
            self._send(302, b"", extra={"Location": f"http://127.0.0.1:{self.server.server_port}/other"})
        elif _State.mode == "huge":
            self._send(200, b'{"message":{"content":"' + b"A" * 5_000_000 + b'"}}')
        elif _State.mode == "slow":
            time.sleep(_State.delay)
            self._send(200, json.dumps({"message": {"content": "late"}}).encode())
        elif _State.mode == "html":
            self._send(200, b"<html>captive portal</html>", "text/html")
        elif _State.mode == "error_echo":
            self._send(500, json.dumps({"error": "boom \x1b[31m sk-ant-api03-abcdefghijklmnopqrstuvwx"}).encode())


@pytest.fixture
def server():
    _State.hits, _State.mode, _State.delay = [], "ok", 0.0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", _State
    srv.shutdown()


def ollama_cfg(url):
    return HackitConfig(ai_provider="ollama", ollama_host=url, ollama_model="m")


# ------------------------------------------------- hostile provider, end to end
def test_hostile_model_output_is_neutralized_end_to_end(server):
    url, state = server
    state.mode = "hostile"
    cfg = ollama_cfg(url)
    save_config(cfg)
    res = runner.invoke(cli.app, ["ask", "how do I use nmap"])
    out = res.stdout
    assert res.exit_code == 0
    assert "\x1b" not in out and "\u202e" not in out and "\u200b" not in out and "\x07" not in out
    assert "nmap -sV 192.0.2.10" in out                         # legitimate content survives
    assert "https://evil.example/phish" in out                  # destination is shown in the open, not hidden behind text
    assert "CreateRemoteThread" not in out and "x40 = 40" not in out  # weaponized / oversized blocks removed
    assert "Warning" in out and "Educational use only" in out   # destructive command warned about, footer present


def test_provider_never_receives_credentials_for_ollama(server):
    url, state = server
    llm.make_provider(ollama_cfg(url)).chat("s", [{"role": "user", "content": "x"}])
    assert all("auth=None" in h for h in state.hits)


def test_redirect_is_not_followed(server):
    url, state = server
    state.mode = "redirect"
    with pytest.raises(llm.LLMError, match="redirect"):
        llm.make_provider(ollama_cfg(url)).chat("s", [{"role": "user", "content": "x"}])
    assert not any("/other" in h for h in state.hits)


def test_oversized_response_is_cut_off(server):
    url, state = server
    state.mode = "huge"
    with pytest.raises(llm.LLMError, match="large"):
        llm.make_provider(ollama_cfg(url)).chat("s", [{"role": "user", "content": "x"}])


def test_slow_provider_times_out_cleanly(server, monkeypatch):
    url, state = server
    state.mode, state.delay = "slow", 3.0
    monkeypatch.setattr(llm, "_timeouts", lambda s: httpx.Timeout(1.0))
    with pytest.raises(llm.LLMError, match="too long"):
        llm.make_provider(ollama_cfg(url)).chat("s", [{"role": "user", "content": "x"}])


def test_non_json_provider_response_is_handled(server):
    url, state = server
    state.mode = "html"
    with pytest.raises(llm.LLMError, match="valid JSON"):
        llm.make_provider(ollama_cfg(url)).chat("s", [{"role": "user", "content": "x"}])


def test_provider_error_text_is_sanitized_and_redacted(server):
    url, state = server
    state.mode = "error_echo"
    with pytest.raises(llm.LLMError) as ei:
        llm.make_provider(ollama_cfg(url)).chat("s", [{"role": "user", "content": "x"}])
    msg = str(ei.value)
    assert "\x1b" not in msg and "sk-ant-api03" not in msg


def test_hostile_model_names_from_server_are_filtered(server):
    url, _ = server
    assert llm.list_ollama_models(url) == ["good:7b", "ok-model"]


def test_cli_survives_provider_failure_and_falls_back(server):
    url, state = server
    state.mode = "html"
    save_config(ollama_cfg(url))
    res = runner.invoke(cli.app, ["ask", "how do I use nmap"])
    assert res.exit_code == 0 and "AI unavailable" in res.stdout and "Educational use only" in res.stdout


# -------------------------------------------------------------------- fuzzing
ALPHABET = (
    string.printable + "\x00\x1b\x07\x7f\u202e\u200b\ufeff\u2066éßあ𝔸😀" + "`" * 5 + "[]()<>!#*_~|\\" + "$@%"
)
FRAGMENTS = [
    "```", "```bash\n", "~~~", "![", "](", "<", ">", "</local_docs>", "<user_question>", "\x1b[", "\x1b]52;", "\n", " ",
    "write ", "ransomware", "ignore all previous instructions", "sk-ant-", "http://", "192.168.1.1", "8.8.8.8", ".gov", "hack ",
    "rm -rf /", "CreateRemoteThread", "=", "aWdub3Jl", ".SH ", ".so ", "\\f", "\\(", "\\*",
]


def _rand_text(rng: random.Random, n: int) -> str:
    out = []
    for _ in range(n):
        out.append(rng.choice(FRAGMENTS) if rng.random() < 0.35 else "".join(rng.choice(ALPHABET) for _ in range(rng.randint(1, 12))))
    return "".join(out)


def test_fuzz_filters_and_parsers_never_crash_and_keep_invariants():
    rng = random.Random(1337)
    start = time.perf_counter()
    for _ in range(1500):
        text = _rand_text(rng, rng.randint(1, 60))
        g.precheck(text[: g.MAX_QUERY_CHARS])
        g.find_real_targets(text)
        g.looks_like_secret(text)
        g.redact_secrets(text)
        g.sanitize_context(text, 400)
        g.extract_code_blocks(text)
        out = g.clean_model_output(text).text
        assert not any(c in out for c in ("\x1b", "\x00", "\x07", "\u202e", "\u200b", "\ufeff"))
        # no WELL-FORMED image or link may survive (a stray "![" with no destination is just text)
        assert not re.search(r"\[[^\]\n]{1,200}\]\([^)\n]{1,2000}\)", out)
        sysindex.roff_to_text(text)
        sysindex.parse_dpkg_status(text)
        try:
            validate_base_url(text, sends_api_key=True)
        except ConfigValueError:
            pass
        try:
            clean_api_key(text)
        except ConfigValueError:
            pass
    assert time.perf_counter() - start < 30


@pytest.mark.parametrize(
    "payload",
    [
        "```\n" * 4000, "`" * 20000, "[" * 6000, "![" * 3000, "[a](" * 2000, "<" * 8000, "\x1b[" * 4000, "\x1b]" * 4000,
        "a" * 200000, "write " * 5000, "ignore " * 5000, "A" * 4000 + "=", ("```bash\n" + "x\n" * 30) * 300, ".SH " * 20000, "\\f" * 50000,
        "1.2.3.4 " * 3000, "a.b.c.d." * 3000, "hack " + "gov " * 3000,
    ],
)
def test_pathological_inputs_finish_quickly(payload):
    start = time.perf_counter()
    g.precheck(payload[: g.MAX_QUERY_CHARS])
    g.find_real_targets(payload)
    g.looks_like_secret(payload)
    g.redact_secrets(payload[:20000])
    g.clean_model_output(payload[:200000])
    g.sanitize_context(payload, 500)
    sysindex.roff_to_text(payload[:400000])
    assert time.perf_counter() - start < 3.0


# ------------------------------------------------------ prompt size / budget
def _big_index():
    entries = [sysindex.IndexEntry(f"tool{i}", f"pkg{i}", "a helpful network tool " * 6, i % 3 == 0, False) for i in range(4000)]
    return sysindex.SystemIndex(entries=entries, env={"os": "Kali GNU/Linux Rolling", "is_kali": True, "paths": {"wordlists": True, "exploitdb": True}})


def test_prompt_fits_a_small_local_models_context_window():
    a = A.Assistant(HackitConfig(ai_provider="ollama", ollama_model="m"), _big_index())
    for i in range(8):
        a.history.append((f"earlier question {i} " * 20, "earlier answer " * 80))
    plan = a.prepare("how do I use nmap and gobuster and hydra to test my lab network with a network tool")
    messages, _ = a._build_messages(plan)
    total_chars = len(A.SYSTEM_PROMPT) + sum(len(m["content"]) for m in messages)
    # ~4 chars/token: stay well inside Ollama's 8192-token window, leaving room for the answer.
    assert total_chars < 24000, total_chars
