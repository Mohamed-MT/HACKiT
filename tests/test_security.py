"""
Regression tests for HACKiT security-sensitive behavior.

Each test here corresponds to a specific finding — the goal is that a
future change can't silently reintroduce one of these without a test
failing.
"""
from __future__ import annotations

import io
import os
import stat

import pytest
from rich.console import Console

from conftest import point_config_at
from hackit.validation import flag_injection_warning


# --------------------------------------------------------------------
# F1 / F2 — config file: atomic restrictive perms, symlink guard
# --------------------------------------------------------------------
def test_config_file_created_with_owner_only_perms(tmp_path, monkeypatch):
    monkeypatch.setenv("HACKIT_HOME", str(tmp_path))
    import hackit.config as config

    point_config_at(monkeypatch, tmp_path)

    cfg = config.HackitConfig(anthropic_api_key="sk-ant-test")
    config.save_config(cfg)

    mode = stat.S_IMODE(os.stat(config.CONFIG_FILE).st_mode)
    assert mode == 0o600
    dir_mode = stat.S_IMODE(os.stat(config.CONFIG_DIR).st_mode)
    assert dir_mode == 0o700


def test_save_config_refuses_a_symlinked_config_path(tmp_path, monkeypatch):
    monkeypatch.setenv("HACKIT_HOME", str(tmp_path))
    import hackit.config as config

    point_config_at(monkeypatch, tmp_path)

    target = tmp_path.parent / "evil_target.txt"
    target.write_text("should not be touched")
    config.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    config.CONFIG_FILE.symlink_to(target)

    with pytest.raises(config.ConfigPathError):
        config.save_config(config.HackitConfig(anthropic_api_key="sk-ant-should-not-write"))

    assert target.read_text() == "should not be touched"


def test_load_config_degrades_gracefully_on_symlinked_or_malformed_file(tmp_path, monkeypatch):
    monkeypatch.setenv("HACKIT_HOME", str(tmp_path))
    import hackit.config as config

    point_config_at(monkeypatch, tmp_path)
    config.ensure_dirs()

    # Symlinked config.json -> load_config must not follow it, and must
    # not raise out to the caller (startup should never crash on this).
    target = tmp_path.parent / "evil_target2.txt"
    target.write_text("nope")
    config.CONFIG_FILE.symlink_to(target)
    cfg = config.load_config()
    assert cfg.anthropic_api_key is None  # fell back to defaults, didn't follow the symlink


def test_load_config_ignores_unknown_keys_instead_of_crashing(tmp_path, monkeypatch):
    monkeypatch.setenv("HACKIT_HOME", str(tmp_path))
    import hackit.config as config

    point_config_at(monkeypatch, tmp_path)
    config.ensure_dirs()
    config.CONFIG_FILE.write_text('{"ai_provider": "ollama", "some_future_field_hackit_doesnt_know_yet": 123}')

    cfg = config.load_config()  # must not raise TypeError
    assert cfg.ai_provider == "ollama"


# --------------------------------------------------------------------
# F5 — flag-injection advisory warning
# --------------------------------------------------------------------
@pytest.mark.parametrize(
    "value,expect_warning",
    [
        ("10.10.10.5", False),
        ("example.com", False),
        ("--script=vuln evil.com", True),
        ("-oA /tmp/out", True),
        ("", False),
    ],
)
def test_flag_injection_warning(value, expect_warning):
    warning = flag_injection_warning("target", value)
    assert (warning is not None) == expect_warning


# --------------------------------------------------------------------
# F6 — GUI detail panel: placeholders must survive HTML rendering
# --------------------------------------------------------------------
def test_render_tool_html_preserves_placeholder_syntax():
    pyqt6 = pytest.importorskip("PyQt6.QtWidgets")  # GUI extra not always installed
    from hackit.gui.widgets import render_tool_html
    from hackit.knowledge.registry import get_tool

    tool = get_tool("nmap")
    html_out = render_tool_html(tool)
    # <target> must be HTML-escaped (&lt;target&gt;), not left as a
    # bare tag that a renderer like QTextBrowser would silently drop.
    assert "&lt;target&gt;" in html_out
    assert "<target>" not in html_out.replace("&lt;target&gt;", "")
