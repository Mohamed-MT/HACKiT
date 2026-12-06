"""
System index: what is actually installed on this machine.

`hackit scan` builds a small local index of the installed Debian/Kali
packages and the commands they provide, so the AI teacher can talk
about the tools and terminal commands on THIS system (including ones
HACKiT's curated knowledge base doesn't cover) and ground its answers
in the real man pages.

Hard rules for this module:
  * It only READS files. It never spawns a process, never runs a tool
    with --help, never calls apt/dpkg/man. (A test enforces that no
    HACKiT module imports subprocess.)
  * It reads package metadata and system layout only. It never reads
    shell history, home directories, SSH keys, or other user files.
  * Everything it returns is untrusted text (package descriptions and
    man pages are written by third parties) and is sanitized before it
    is placed into a prompt.
  * Man-page lookups validate the name, stay inside the man root, and
    cap how much is decompressed.

Every function takes an optional `root` (default "/") so the scanner is
testable against a fake filesystem tree.
"""
from __future__ import annotations

import datetime as _dt
import gzip
import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from hackit.config import INDEX_FILE, ConfigPathError, reject_if_symlink, write_private_file
from hackit.guardrails import sanitize_context

INDEX_VERSION = 1
MAX_INDEX_BYTES = 25 * 1024 * 1024
MAX_ENTRIES = 40000
MAX_MAN_BYTES = 400_000
_MAX_DPKG_STATUS_BYTES = 64 * 1024 * 1024
_MAX_LIST_FILE_BYTES = 8 * 1024 * 1024

BIN_DIRS = ("usr/bin", "usr/sbin", "bin", "sbin", "usr/local/bin", "usr/local/sbin", "usr/games")
MAN_SECTIONS = ("1", "8", "6", "5", "7", "4", "3", "2")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$")

# Paths worth telling the teacher about, so it can give Kali-correct locations.
NOTABLE_PATHS = {
    "wordlists": "usr/share/wordlists",
    "rockyou.txt": "usr/share/wordlists/rockyou.txt",
    "rockyou.txt.gz": "usr/share/wordlists/rockyou.txt.gz",
    "seclists": "usr/share/seclists",
    "dirb wordlists": "usr/share/dirb/wordlists",
    "exploitdb": "usr/share/exploitdb",
    "nmap scripts": "usr/share/nmap/scripts",
    "metasploit-framework": "usr/share/metasploit-framework",
    "john password list": "usr/share/john/password.lst",
}


@dataclass
class IndexEntry:
    name: str                 # command name, e.g. "nmap"
    package: str              # providing package, e.g. "nmap"
    description: str          # package one-line description
    kali_tool: bool           # belongs to a kali-tools-* / kali-linux-* metapackage
    has_man: bool             # a man page exists for it


@dataclass
class SystemIndex:
    built_at: str = ""
    env: dict[str, object] = field(default_factory=dict)
    entries: list[IndexEntry] = field(default_factory=list)

    def stats(self) -> dict[str, int]:
        return {
            "commands": len(self.entries),
            "kali_tools": sum(1 for e in self.entries if e.kali_tool),
            "with_man_page": sum(1 for e in self.entries if e.has_man),
        }


# --------------------------------------------------------------------
# Reading package metadata
# --------------------------------------------------------------------
def _read_text_capped(path: Path, cap: int) -> str:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > cap:
            return ""
        return path.read_text(errors="replace")
    except OSError:
        return ""


def parse_dpkg_status(text: str) -> dict[str, dict[str, str]]:
    """Parses /var/lib/dpkg/status into {package: {version, description, depends}} for installed packages."""
    packages: dict[str, dict[str, str]] = {}
    for stanza in text.split("\n\n"):
        fields: dict[str, str] = {}
        for line in stanza.split("\n"):
            if not line or line[0] in " \t" or ":" not in line:
                continue
            key, _, value = line.partition(":")
            if key in ("Package", "Status", "Version", "Description", "Depends", "Recommends"):
                fields[key] = value.strip()
        name = fields.get("Package")
        if not name or not fields.get("Status", "").endswith(" installed"):
            continue
        packages[name] = {
            "version": fields.get("Version", ""),
            "description": fields.get("Description", "")[:200],
            "depends": ", ".join(x for x in (fields.get("Depends", ""), fields.get("Recommends", "")) if x),
        }
    return packages


_DEP_NAME = re.compile(r"^\s*([a-z0-9][a-z0-9.+\-]*)")


def _depends_names(depends: str) -> list[str]:
    names: list[str] = []
    for item in depends.split(","):
        for alt in item.split("|"):
            m = _DEP_NAME.match(alt)
            if m:
                names.append(m.group(1))
    return names


def kali_tool_packages(packages: dict[str, dict[str, str]]) -> set[str]:
    """Packages pulled in by installed kali-tools-* / kali-linux-* metapackages (expanded one nesting at a time)."""
    is_meta = lambda n: n.startswith(("kali-tools-", "kali-linux-"))  # noqa: E731
    queue = [n for n in packages if is_meta(n)]
    seen: set[str] = set(queue)
    tools: set[str] = set()
    while queue and len(seen) < 2000:
        meta = queue.pop()
        for dep in _depends_names(packages.get(meta, {}).get("depends", "")):
            if is_meta(dep):
                if dep not in seen:
                    seen.add(dep)
                    queue.append(dep)
            else:
                tools.add(dep)
    return tools


def _bin_to_package(root: Path) -> dict[str, str]:
    """Maps command name -> package by reading /var/lib/dpkg/info/*.list (no dpkg invocation)."""
    info = root / "var/lib/dpkg/info"
    mapping: dict[str, str] = {}
    prefixes = tuple("/" + d + "/" for d in BIN_DIRS)
    try:
        list_files = sorted(p for p in info.iterdir() if p.name.endswith(".list"))
    except OSError:
        return mapping
    for lf in list_files:
        pkg = lf.name[: -len(".list")].split(":")[0]
        for line in _read_text_capped(lf, _MAX_LIST_FILE_BYTES).split("\n"):
            if line.startswith(prefixes):
                base = line.rsplit("/", 1)[-1]
                if _NAME_RE.match(base):
                    mapping.setdefault(base, pkg)
    return mapping


def _list_commands(root: Path) -> set[str]:
    names: set[str] = set()
    for d in BIN_DIRS:
        try:
            with os.scandir(root / d) as it:
                for e in it:
                    if _NAME_RE.match(e.name) and not e.is_dir(follow_symlinks=False):
                        names.add(e.name)
        except OSError:
            continue
    return names


def _man_names(root: Path) -> set[str]:
    names: set[str] = set()
    for sec in MAN_SECTIONS:
        try:
            with os.scandir(root / "usr/share/man" / f"man{sec}") as it:
                for e in it:
                    base = e.name
                    if base.endswith(".gz"):
                        base = base[:-3]
                    base, _, ext = base.rpartition(".")
                    if base and ext.startswith(sec) and _NAME_RE.match(base):
                        names.add(base)
        except OSError:
            continue
    return names


def _os_release(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in _read_text_capped(root / "etc/os-release", 16384).split("\n"):
        k, sep, v = line.partition("=")
        if sep and k in ("ID", "ID_LIKE", "NAME", "PRETTY_NAME", "VERSION", "VERSION_ID"):
            out[k] = v.strip().strip('"')[:100]
    return out


def collect_env(root: Path = Path("/")) -> dict[str, object]:
    osr = _os_release(root)
    ident = f"{osr.get('ID', '')} {osr.get('ID_LIKE', '')}".lower()
    try:
        un = os.uname()
        kernel, arch = un.release, un.machine
    except AttributeError:
        kernel = arch = ""
    return {
        "os": osr.get("PRETTY_NAME") or osr.get("NAME") or "unknown",
        "is_kali": "kali" in ident,
        "kernel": kernel[:60],
        "arch": arch[:30],
        "paths": {label: (root / rel).exists() for label, rel in NOTABLE_PATHS.items()},
    }


# --------------------------------------------------------------------
# Build / save / load
# --------------------------------------------------------------------
def build_index(root: Path = Path("/")) -> SystemIndex:
    packages = parse_dpkg_status(_read_text_capped(root / "var/lib/dpkg/status", _MAX_DPKG_STATUS_BYTES))
    kali_pkgs = kali_tool_packages(packages)
    owner = _bin_to_package(root)
    mans = _man_names(root)

    entries: list[IndexEntry] = []
    for name in sorted(_list_commands(root)):
        pkg = owner.get(name, "")
        meta = packages.get(pkg, {})
        entries.append(
            IndexEntry(
                name=name,
                package=pkg,
                description=sanitize_context(meta.get("description", ""), 160).replace("\n", " "),
                kali_tool=pkg in kali_pkgs,
                has_man=name in mans,
            )
        )
        if len(entries) >= MAX_ENTRIES:
            break
    return SystemIndex(
        built_at=_dt.datetime.now().isoformat(timespec="seconds"),
        env=collect_env(root),
        entries=entries,
    )


def save_index(index: SystemIndex) -> None:
    payload = {"version": INDEX_VERSION, "built_at": index.built_at, "env": index.env, "entries": [asdict(e) for e in index.entries]}
    write_private_file(INDEX_FILE, json.dumps(payload, separators=(",", ":")).encode())


def load_index() -> SystemIndex | None:
    """Loads the saved index, or None if missing/corrupt/tampered. Never raises."""
    try:
        reject_if_symlink(INDEX_FILE)
        if not INDEX_FILE.is_file() or INDEX_FILE.stat().st_size > MAX_INDEX_BYTES:
            return None
        raw = json.loads(INDEX_FILE.read_text())
        if not isinstance(raw, dict) or raw.get("version") != INDEX_VERSION:
            return None
        entries: list[IndexEntry] = []
        for e in raw.get("entries", [])[:MAX_ENTRIES]:
            if not isinstance(e, dict) or not isinstance(e.get("name"), str) or not _NAME_RE.match(e["name"]):
                continue
            entries.append(
                IndexEntry(
                    name=e["name"],
                    package=str(e.get("package", ""))[:100],
                    description=str(e.get("description", ""))[:200],
                    kali_tool=bool(e.get("kali_tool", False)),
                    has_man=bool(e.get("has_man", False)),
                )
            )
        env = raw.get("env", {})
        return SystemIndex(
            built_at=str(raw.get("built_at", ""))[:40],
            env=env if isinstance(env, dict) else {},
            entries=entries,
        )
    except (OSError, ValueError, ConfigPathError, UnicodeDecodeError, RecursionError):
        return None


# --------------------------------------------------------------------
# Search
# --------------------------------------------------------------------
_STOP = {
    "the", "and", "for", "with", "that", "this", "from", "about", "into", "your", "have", "can", "you", "want",
    "need", "like", "using", "use", "how", "what", "where", "when", "some", "any", "all", "out", "get", "just",
    "would", "could", "should", "does", "doing", "are", "was", "were", "been", "there", "their", "them", "tool",
    "tools", "command", "commands", "kali", "linux", "run", "show", "explain", "help", "please", "way", "work",
}
_TOKEN = re.compile(r"[a-z0-9][a-z0-9._+\-]*")


def search(index: SystemIndex, query: str, limit: int = 6) -> list[IndexEntry]:
    """Ranks indexed commands against a free-text question. Exact command-name mentions win."""
    tokens = [t for t in _TOKEN.findall(query.lower()[:2000]) if len(t) >= 2 and t not in _STOP][:24]
    if not tokens:
        return []
    scored: list[tuple[float, IndexEntry]] = []
    for e in index.entries:
        name = e.name.lower()
        desc_words = set(_TOKEN.findall(e.description.lower()))
        score = 0.0
        for t in tokens:
            if t == name:
                score += 10
            elif len(t) >= 3 and name.startswith(t):
                score += 3
            elif len(t) >= 4 and t in name:
                score += 1.5
            if len(t) >= 3 and t in desc_words:
                score += 1
        if score:
            score *= 1.4 if e.kali_tool else 1.0
            score += 0.3 if e.has_man else 0.0
            scored.append((score, e))
    scored.sort(key=lambda p: (-p[0], p[1].name))
    return [e for _, e in scored[:limit]]


# --------------------------------------------------------------------
# Man pages (read from disk; never via the `man` program)
# --------------------------------------------------------------------
def _find_man_file(name: str, root: Path) -> Path | None:
    if not _NAME_RE.match(name):
        return None
    man_root = (root / "usr/share/man").resolve()
    for sec in MAN_SECTIONS:
        for suffix in (".gz", ""):
            candidate = root / "usr/share/man" / f"man{sec}" / f"{name}.{sec}{suffix}"
            try:
                real = candidate.resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if man_root in real.parents and real.is_file():
                return real
    return None


def _read_man_raw(path: Path, root: Path, depth: int = 0) -> str:
    try:
        opener = gzip.open if path.name.endswith(".gz") else open
        with opener(path, "rb") as f:  # type: ignore[operator]
            raw = f.read(MAX_MAN_BYTES).decode("utf-8", errors="replace")
    except (OSError, EOFError):
        return ""
    # Many pages are just ".so man1/other.1": follow ONE validated redirect.
    m = re.match(r"\s*\.so\s+(?:man\d/)?([A-Za-z0-9][A-Za-z0-9._+\-]{0,63})\.(\d)\s*$", raw[:200])
    if m and depth == 0:
        target = _find_man_file(m.group(1), root)
        return _read_man_raw(target, root, 1) if target else ""
    return raw


_FONT = re.compile(r"\\f(?:\[[A-Za-z0-9]*\]|\([A-Za-z0-9]{2}|[A-Za-z0-9])")
_ESC_MAP = (("\\-", "-"), ("\\(em", "—"), ("\\(en", "–"), ("\\(aq", "'"), ("\\(cq", "'"), ("\\(oq", "`"), ("\\(dq", '"'),
            ("\\(lq", '"'), ("\\(rq", '"'), ("\\e", "\\"), ("\\ ", " "), ("\\&", ""), ("\\|", ""), ("\\^", ""), ("\\~", " "),
            ("\\0", " "), ("\\'", "'"), ("\\`", "`"))


def roff_to_text(raw: str) -> str:
    """A small roff/man/mdoc-to-text converter, enough to give a model readable documentation."""
    out: list[str] = []
    for line in raw.split("\n"):
        if line.startswith(('.\\"', "'\\\"", '\\"')) or line.strip() in ("", "."):
            if not line.strip() or line.strip() == ".":
                out.append("")
            continue
        if line.startswith((".", "'")):
            parts = line[1:].strip().split(None, 1)
            if not parts:
                continue
            macro, args = parts[0], (parts[1] if len(parts) > 1 else "")
            args = args.replace('"', "")
            if macro in ("SH", "Sh", "SS", "Ss"):
                out.append(f"\n## {args.upper() if macro in ('SH', 'Sh') else args}")
            elif macro in ("PP", "P", "LP", "TP", "IP", "HP", "Pp", "sp", "br", "bp"):
                out.append("")
            elif macro in ("B", "I", "BR", "IR", "RB", "RI", "BI", "IB", "SM", "SB", "Nm", "Ar", "Fl", "Cm", "Ic", "Pa", "Em", "Sy", "Va", "Li", "Ev"):
                text = args
                if macro == "Fl":
                    text = "-" + args
                out.append(text)
            elif macro in ("Op", "Oo"):
                out.append(f"[{args}]")
            elif macro in ("TH", "Dd", "Dt", "Os", "nf", "fi", "RS", "RE", "ad", "na", "ne", "in", "ti", "ft", "ps", "vs", "nh", "hy",
                           "EX", "EE", "UR", "UE", "MT", "ME", "de", "ds", "nr", "if", "ie", "el", "so", "tr", "Bd", "Ed", "Bl", "El", "Sh_"):
                continue
            elif macro == "It":
                out.append(f"- {args}")
            elif args and re.search(r"[A-Za-z]{3}", args):
                out.append(args)
            continue
        out.append(line)
    text = "\n".join(out)
    text = _FONT.sub("", text)
    for a, b in _ESC_MAP:
        text = text.replace(a, b)
    text = re.sub(r"\\\*\(?[A-Za-z]{1,2}|\\\(\w{2}|\\\[[^\]]*\]|\\[nsfN]\[?[+\-]?\w*\]?", "", text)
    text = text.replace("\\", "")
    return re.sub(r"\n{3,}", "\n\n", text).strip()


_PREFERRED = ("NAME", "SYNOPSIS", "DESCRIPTION", "OPTIONS", "EXAMPLES", "EXAMPLE", "USAGE")


def man_excerpt(name: str, root: Path = Path("/"), max_chars: int = 3200) -> str | None:
    """A trimmed, sanitized excerpt (NAME/SYNOPSIS/DESCRIPTION/OPTIONS/EXAMPLES) of a command's man page."""
    path = _find_man_file(name, root)
    if not path:
        return None
    text = roff_to_text(_read_man_raw(path, root))
    if not text:
        return None
    sections: dict[str, str] = {}
    current = "HEADER"
    buf: list[str] = []
    for line in text.split("\n"):
        if line.startswith("## "):
            sections[current] = "\n".join(buf).strip()
            current, buf = line[3:].strip().upper(), []
        else:
            buf.append(line)
    sections[current] = "\n".join(buf).strip()

    budget = max_chars
    pieces: list[str] = []
    for key in _PREFERRED:
        body = sections.get(key)
        if not body or budget <= 200:
            continue
        cap = min(budget, 900 if key in ("DESCRIPTION", "OPTIONS") else 700)
        chunk = f"[{key}]\n{body[:cap]}"
        pieces.append(chunk)
        budget -= len(chunk)
    return sanitize_context("\n\n".join(pieces), max_chars) if pieces else sanitize_context(text, max_chars)


def summarize(index: SystemIndex) -> str:
    s = index.stats()
    return f"{s['commands']} commands indexed ({s['kali_tools']} from Kali tool packages, {s['with_man_page']} with man pages)"
