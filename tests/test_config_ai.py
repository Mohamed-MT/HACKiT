from __future__ import annotations

import json
import os
import stat

import pytest

import hackit.config as config
from conftest import point_config_at


# ------------------------------------------------------------ key handling
def test_session_key_is_memory_only_and_beats_env_and_saved(monkeypatch):
    cfg = config.HackitConfig(ai_provider="anthropic", anthropic_api_key="saved-key-123456")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "env-key-12345678")
    assert config.key_source(cfg, "anthropic") == "env"
    config.set_session_key("anthropic", "session-key-1234567")
    assert config.key_source(cfg, "anthropic") == "session"
    assert config.get_api_key(cfg) == "session-key-1234567"
    config.save_config(cfg)
    assert "session-key-1234567" not in config.CONFIG_FILE.read_text()


def test_priority_env_over_saved_and_none(monkeypatch):
    cfg = config.HackitConfig(ai_provider="openai")
    assert config.key_source(cfg, "openai") == "none" and config.get_api_key(cfg) is None
    cfg.openai_api_key = "saved-key-123456"
    assert config.key_source(cfg, "openai") == "saved"
    monkeypatch.setenv("OPENAI_API_KEY", "env-key-12345678")
    assert config.get_api_key(cfg) == "env-key-12345678"


def test_session_key_not_allowed_for_keyless_provider():
    with pytest.raises(config.ConfigValueError):
        config.set_session_key("ollama", "whatever-12345")


@pytest.mark.parametrize("bad", ["", "short", "has space in it 12345", "line\nbreak-12345678", "ctrl\x00char-12345678", "é" * 20, "x" * 600])
def test_clean_api_key_rejects_malformed_keys(bad):
    with pytest.raises(config.ConfigValueError):
        config.clean_api_key(bad)


def test_bad_env_key_is_ignored_not_used(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "bad key with spaces")
    assert config.get_api_key(config.HackitConfig(), "anthropic") is None


# -------------------------------------------------------------- URL checks
@pytest.mark.parametrize(
    "url,keyed,ok",
    [
        ("https://api.openai.com/v1", True, True),
        ("https://api.openai.com/v1/", True, True),
        ("http://localhost:1234/v1", True, True),
        ("http://127.0.0.1:11434", False, True),
        ("http://192.168.1.50:11434", False, True),      # private-network Ollama server, no key sent
        ("http://192.168.1.50:1234/v1", True, False),    # a key must never travel over plain http off-box
        ("http://api.example.com/v1", True, False),
        ("http://8.8.8.8:11434", False, False),
        ("https://user:pass@api.example.com", True, False),
        ("https://api.example.com/v1?x=1", True, False),
        ("https://api.example.com/v1#frag", True, False),
        ("ftp://example.com", True, False),
        ("file:///etc/passwd", True, False),
        ("javascript:alert(1)", True, False),
        ("https://exa mple.com", True, False),
        ("", True, False),
        ("https://api.example.com:notaport/v1", True, False),
    ],
)
def test_validate_base_url(url, keyed, ok):
    if ok:
        assert config.validate_base_url(url, sends_api_key=keyed) == url.rstrip("/")
    else:
        with pytest.raises(config.ConfigValueError):
            config.validate_base_url(url, sends_api_key=keyed)


@pytest.mark.parametrize("name", ["claude-sonnet-5-5", "llama3.1:8b", "org/model-v2@latest", "gpt_4o.mini"])
def test_good_model_names(name):
    assert config.clean_model_name(name) == name


@pytest.mark.parametrize("name", ["", " ", "-leading-dash", "has space", "a;b", "$(whoami)", "x" * 300, "../etc"])
def test_bad_model_names(name):
    with pytest.raises(config.ConfigValueError):
        config.clean_model_name(name)


# -------------------------------------------------------- load / save safety
def test_tampered_config_values_fall_back_per_field():
    config.ensure_dirs()
    config.CONFIG_FILE.write_text(json.dumps({
        "ai_provider": "evil", "openai_base_url": "http://attacker.example/v1", "ollama_host": "ftp://x",
        "llm_model": "bad model;rm", "ollama_num_ctx": "huge", "anthropic_api_key": ["list"], "first_run_complete": "yes",
    }))
    cfg = config.load_config()
    d = config.HackitConfig()
    assert cfg.ai_provider == "none"
    assert cfg.openai_base_url == d.openai_base_url and cfg.ollama_host == d.ollama_host
    assert cfg.llm_model == d.llm_model and cfg.ollama_num_ctx == d.ollama_num_ctx
    assert cfg.anthropic_api_key is None and cfg.first_run_complete is False


def test_non_dict_and_oversized_config_degrade_to_defaults():
    config.ensure_dirs()
    config.CONFIG_FILE.write_text("[1,2,3]")
    assert config.load_config() == config.HackitConfig()
    config.CONFIG_FILE.write_text(" " * (config.MAX_CONFIG_BYTES + 10))
    assert config.load_config() == config.HackitConfig()


def test_migrates_v01_config_with_anthropic_key():
    config.ensure_dirs()
    config.CONFIG_FILE.write_text(json.dumps({"use_llm": True, "anthropic_api_key": "sk-ant-oldkey123456", "llm_model": "claude-sonnet-4-6"}))
    cfg = config.load_config()
    assert cfg.ai_provider == "anthropic" and cfg.llm_model == "claude-sonnet-4-6"


def test_v01_config_without_ai_stays_off():
    config.ensure_dirs()
    config.CONFIG_FILE.write_text(json.dumps({"use_llm": False}))
    assert config.load_config().ai_provider == "none"


def test_write_private_file_is_atomic_owner_only_and_leaves_no_temp(tmp_path):
    target = config.CONFIG_DIR / "thing.json"
    config.write_private_file(target, b"{}")
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    config.write_private_file(target, b'{"a":1}')
    assert target.read_bytes() == b'{"a":1}'
    assert [p.name for p in config.CONFIG_DIR.iterdir() if p.name.endswith(".tmp")] == []


def test_write_private_file_refuses_symlink_destination(tmp_path):
    config.ensure_dirs()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    dest = config.CONFIG_DIR / "link.json"
    dest.symlink_to(victim)
    with pytest.raises(config.ConfigPathError):
        config.write_private_file(dest, b"overwritten")
    assert victim.read_text() == "keep"


def test_config_dir_symlink_is_refused(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "linkdir"
    link.symlink_to(real)
    point_config_at(monkeypatch, link)
    with pytest.raises(config.ConfigPathError):
        config.ensure_dirs()


def test_saved_config_does_not_contain_session_only_key():
    config.set_session_key("openai", "only-in-memory-123456")
    config.save_config(config.HackitConfig(ai_provider="openai"))
    assert "only-in-memory" not in config.CONFIG_FILE.read_text()
