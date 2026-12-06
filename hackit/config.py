"""
Local configuration storage for HACKiT.

Everything lives under ~/.config/hackit/ (override with HACKIT_HOME).
HACKiT is a teaching assistant: it never executes commands and never
talks to the network unless the user has chosen an AI provider
(a local Ollama server, or their own API key for a hosted model).
Nothing is sent anywhere otherwise.

Where an API key can come from (highest priority first):
  1. Session key  — typed into the CLI/GUI for this run only. It lives
                    in process memory and is never written to disk.
  2. Environment  — ANTHROPIC_API_KEY / OPENAI_API_KEY.
  3. Saved key    — only if the user explicitly chose "remember on this
                    device"; stored in config.json (0600, owner-only).

Security notes:
- config.json can hold an API key, so it and its parent directory are
  created with owner-only permissions (0600 / 0700) from the moment
  they're created, not chmod'd afterward — that would leave a brief
  window where a new file is readable under the process's default
  umask. Writes go to a private temp file and are atomically renamed
  into place so a crash can't leave a half-written (or world-readable)
  config behind.
- Files at predictable, fixed paths under a user's home directory are
  a classic local symlink-attack target: something else could plant
  a symlink at ~/.config/hackit/config.json pointing elsewhere before
  HACKiT runs, and a naive open() would happily write HACKiT's
  (sensitive) config through it. Every file HACKiT creates here is
  opened with O_NOFOLLOW, and the config directory itself is checked
  for being a symlink before use, so HACKiT refuses to follow one
  rather than silently writing through it.
- Endpoint URLs are validated before a key is ever sent to them: no
  embedded credentials, and plain http:// is only accepted for
  loopback hosts (or private-network IP literals for the key-less
  Ollama server). A tampered config can therefore not quietly point
  your key at a remote plaintext endpoint.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import json
import os
import re
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

CONFIG_DIR = Path(os.environ.get("HACKIT_HOME", Path.home() / ".config" / "hackit"))
CONFIG_FILE = CONFIG_DIR / "config.json"
HISTORY_FILE = CONFIG_DIR / "history"
INDEX_FILE = CONFIG_DIR / "sysindex.json"

MAX_CONFIG_BYTES = 64 * 1024

PROVIDERS = ("none", "ollama", "anthropic", "openai")
PROVIDER_LABELS = {
    "none": "Knowledge base only (no AI)",
    "ollama": "Ollama (free, runs locally)",
    "anthropic": "Anthropic (your API key)",
    "openai": "OpenAI-compatible (your API key + base URL)",
}
ENV_KEY_NAMES = {"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY"}  # nosec B105 — env var names, not credentials

DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11434"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"

# O_NOFOLLOW is POSIX-only (fine — HACKiT targets Kali/Linux); guard it
# anyway so this module doesn't hard-fail to import on an odd platform.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


@dataclass
class HackitConfig:
    ai_provider: str = "none"                 # one of PROVIDERS
    # repr=False: a key must never appear in print(cfg), a traceback's locals, or a debug log.
    anthropic_api_key: str | None = field(default=None, repr=False)  # only set if user chose "remember"
    openai_api_key: str | None = field(default=None, repr=False)     # only set if user chose "remember"
    llm_model: str = "claude-sonnet-5-5"      # Anthropic model name
    openai_model: str = ""                    # user supplies; names differ per provider
    openai_base_url: str = DEFAULT_OPENAI_BASE_URL
    ollama_model: str = ""                    # e.g. a model the user has pulled
    ollama_host: str = DEFAULT_OLLAMA_HOST
    ollama_num_ctx: int = 8192                # Ollama's default window can silently truncate prompts
    color_theme: str = "cyberpunk"
    first_run_complete: bool = False


_KNOWN_FIELDS = {f.name for f in dataclasses.fields(HackitConfig)}
_STR_MAX = 512


class ConfigPathError(RuntimeError):
    """Raised when a HACKiT config path can't be safely used (e.g. it's a symlink)."""


class ConfigValueError(ValueError):
    """Raised when a user-supplied setting (URL, key, model name) is not acceptable."""


def running_as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def reject_if_symlink(path: Path) -> None:
    if path.is_symlink():
        raise ConfigPathError(
            f"Refusing to use {path} — it's a symlink, not a plain directory/file. "
            f"Remove it (or point HACKIT_HOME somewhere clean) and try again."
        )


def ensure_dirs() -> None:
    reject_if_symlink(CONFIG_DIR)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(CONFIG_DIR)
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        # e.g. HACKIT_HOME=/tmp/x pre-created by someone else: they could swap or read our files.
        raise ConfigPathError(f"Refusing to use {CONFIG_DIR}: it is owned by another user. Point HACKIT_HOME at a directory you own.")
    try:
        os.chmod(CONFIG_DIR, stat.S_IRWXU)  # 0700 — config may hold an API key
    except OSError:
        pass
    if stat.S_IMODE(os.lstat(CONFIG_DIR).st_mode) & 0o077:
        raise ConfigPathError(f"Refusing to use {CONFIG_DIR}: other users have access to it and its permissions couldn't be tightened.")


def write_private_file(path: Path, data: bytes) -> None:
    """
    Atomically writes `data` to `path` with owner-only permissions.

    The bytes go to a freshly created temp file (O_EXCL | O_NOFOLLOW,
    mode 0600) in the same directory, are flushed to disk, and are then
    renamed over the destination. The destination is never opened for
    writing directly, so a symlink planted there cannot redirect the
    write, and readers never observe a partial file.
    """
    ensure_dirs()
    reject_if_symlink(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.unlink()  # leftover from an earlier crashed run with the same PID (the dir is 0700, ours alone)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


# --------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------
_KEY_RE = re.compile(r"^[\x21-\x7e]{8,512}$")  # printable ASCII, no whitespace/control chars
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+\-]{0,199}$")


def clean_api_key(raw: str) -> str:
    """Validates an API key's shape (not its authenticity). Prevents header injection via newlines."""
    key = (raw or "").strip()
    if not _KEY_RE.match(key):
        raise ConfigValueError(
            "That doesn't look like an API key (expected 8-512 printable characters with no spaces or newlines)."
        )
    return key


def clean_model_name(raw: str) -> str:
    name = (raw or "").strip()
    if not _MODEL_RE.match(name):
        raise ConfigValueError("Model names may only contain letters, digits and . _ : / @ + - (max 200 chars).")
    return name


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_private_ip_literal(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_link_local


def validate_base_url(url: str, *, sends_api_key: bool) -> str:
    """
    Returns a normalized base URL or raises ConfigValueError.

    - scheme must be http or https; no embedded user:pass; no query/fragment
    - https is always acceptable
    - plain http is only acceptable for loopback hosts, or — for servers
      that receive no API key (Ollama) — private-network IP literals
    """
    raw = (url or "").strip()
    if not raw or len(raw) > 300 or any(c.isspace() or ord(c) < 32 for c in raw):
        raise ConfigValueError("Enter a URL like https://api.example.com/v1 (no spaces).")
    # ASCII only and no backslashes: different URL parsers (urllib vs httpx/browsers) disagree
    # about where the host ends when these appear, which could make the host we validated
    # differ from the host a request is actually sent to.
    if not raw.isascii() or "\\" in raw:
        raise ConfigValueError("The URL may only contain plain ASCII characters and no backslashes.")
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as e:
        raise ConfigValueError("That isn't a valid URL (check the host and port).") from e
    if parts.scheme not in ("http", "https") or not host:
        raise ConfigValueError("URL must start with http:// or https:// and include a host.")
    if parts.username or parts.password:
        raise ConfigValueError("Don't put credentials in the URL; enter your API key separately.")
    if parts.query or parts.fragment:
        raise ConfigValueError("URL must not contain a query string or fragment.")
    if parts.scheme == "http":
        ok = _is_loopback_host(host) or (not sends_api_key and _is_private_ip_literal(host))
        if not ok:
            raise ConfigValueError(
                "Plain http:// is only allowed for localhost"
                + ("" if sends_api_key else " or a private-network IP")
                + ". Use https:// for anything else."
            )
    return raw.rstrip("/")


# --------------------------------------------------------------------
# Load / save
# --------------------------------------------------------------------
def _coerce_field(name: str, value: object, default: object) -> object:
    """Returns `value` if it has the right type/shape for field `name`, else `default`."""
    if name == "ai_provider":
        return value if value in PROVIDERS else default
    if name in ("anthropic_api_key", "openai_api_key"):
        if value is None:
            return None
        try:
            return clean_api_key(value) if isinstance(value, str) else None
        except ConfigValueError:
            return None
    if name == "ollama_num_ctx":
        return value if isinstance(value, int) and not isinstance(value, bool) and 1024 <= value <= 131072 else default
    if name == "first_run_complete":
        return value if isinstance(value, bool) else default
    if name in ("llm_model", "openai_model", "ollama_model"):
        if value == "" and name != "llm_model":
            return ""
        try:
            return clean_model_name(value) if isinstance(value, str) else default
        except ConfigValueError:
            return default
    if name == "openai_base_url":
        try:
            return validate_base_url(value, sends_api_key=True) if isinstance(value, str) else default
        except ConfigValueError:
            return default
    if name == "ollama_host":
        try:
            return validate_base_url(value, sends_api_key=False) if isinstance(value, str) else default
        except ConfigValueError:
            return default
    if name == "color_theme":
        return value if isinstance(value, str) and len(value) <= 40 else default
    return default


def load_config() -> HackitConfig:
    ensure_dirs()
    defaults = HackitConfig()
    if not CONFIG_FILE.exists():
        return defaults
    try:
        reject_if_symlink(CONFIG_FILE)
        if CONFIG_FILE.stat().st_size > MAX_CONFIG_BYTES:
            return defaults
        raw = json.loads(CONFIG_FILE.read_text())
    except (json.JSONDecodeError, OSError, ConfigPathError, UnicodeDecodeError, RecursionError):
        # Corrupt, unreadable, or tampered-with config: degrade to
        # defaults rather than crash HACKiT on startup.
        return defaults

    if not isinstance(raw, dict):
        return defaults

    # Migrate configs written by HACKiT 0.1 (Anthropic-only "use_llm" switch).
    if "ai_provider" not in raw and raw.get("use_llm") is True and raw.get("anthropic_api_key"):
        raw["ai_provider"] = "anthropic"

    # Only accept keys HACKiT actually knows about, and only values of
    # the right type — a hand-edited or future/older config file must
    # not crash HackitConfig(**raw) or smuggle in an odd value.
    base = asdict(defaults)
    merged = {k: _coerce_field(k, raw[k], base[k]) if k in raw else base[k] for k in _KNOWN_FIELDS}
    try:
        return HackitConfig(**cast(dict[str, Any], merged))
    except TypeError:
        return defaults


def save_config(cfg: HackitConfig) -> None:
    payload = json.dumps(asdict(cfg), indent=2).encode()
    write_private_file(CONFIG_FILE, payload)


# --------------------------------------------------------------------
# API keys: session (memory only) > environment > saved
# --------------------------------------------------------------------
_session_keys: dict[str, str] = {}


def set_session_key(provider: str, key: str) -> None:
    """Holds a key in process memory only. Never written to disk or logged."""
    if provider not in ENV_KEY_NAMES:
        raise ConfigValueError(f"{provider!r} doesn't use an API key.")
    _session_keys[provider] = clean_api_key(key)


def clear_session_keys() -> None:
    _session_keys.clear()


def _saved_key(cfg: HackitConfig, provider: str) -> str | None:
    return {"anthropic": cfg.anthropic_api_key, "openai": cfg.openai_api_key}.get(provider)


def key_source(cfg: HackitConfig, provider: str) -> str:
    """Returns 'session', 'env', 'saved' or 'none' — where the key for `provider` would come from."""
    if provider in _session_keys:
        return "session"
    env_name = ENV_KEY_NAMES.get(provider)
    if env_name and os.environ.get(env_name):
        return "env"
    if _saved_key(cfg, provider):
        return "saved"
    return "none"


def get_api_key(cfg: HackitConfig, provider: str | None = None) -> str | None:
    provider = provider or cfg.ai_provider
    if provider in _session_keys:
        return _session_keys[provider]
    env_name = ENV_KEY_NAMES.get(provider)
    env_val = os.environ.get(env_name, "") if env_name else ""
    if env_val:
        try:
            return clean_api_key(env_val)
        except ConfigValueError:
            return None
    return _saved_key(cfg, provider)
