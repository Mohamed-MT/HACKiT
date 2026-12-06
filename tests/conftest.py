"""Test isolation: no test may read or write the real ~/.config/hackit."""
from __future__ import annotations

from pathlib import Path

import pytest


def point_config_at(monkeypatch, home: Path) -> None:
    """Redirects every HACKiT path constant to `home` (no module reloading: class identities stay stable)."""
    import hackit.config as config

    monkeypatch.setenv("HACKIT_HOME", str(home))
    monkeypatch.setattr(config, "CONFIG_DIR", home)
    monkeypatch.setattr(config, "CONFIG_FILE", home / "config.json")
    monkeypatch.setattr(config, "HISTORY_FILE", home / "history")
    monkeypatch.setattr(config, "INDEX_FILE", home / "sysindex.json")
    import hackit.sysindex as sysindex

    monkeypatch.setattr(sysindex, "INDEX_FILE", home / "sysindex.json")
    import hackit.cli as cli

    monkeypatch.setattr(cli, "HISTORY_FILE", home / "history")
    monkeypatch.setattr(cli, "INDEX_FILE", home / "sysindex.json")


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    for var in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    point_config_at(monkeypatch, tmp_path / "hackit-home")
    import hackit.config as config
    import hackit.safety as safety

    config.clear_session_keys()
    safety.reset_scope()
    yield
    config.clear_session_keys()
