"""
Guardrails: keeping HACKiT a teacher, not a weapon.

HACKiT never executes anything and the AI model it talks to has no
tools, so the worst a model can do is *say* something. This module is
the layer that decides what may be asked, and what may be shown.

Defense in depth, none of it perfect (see SECURITY.md for the honest
limits — HACKiT is open source and users pick their own model, so a
determined person can always fork it):

  1. precheck()          local rules run BEFORE any text reaches a
                         model: bright-line harmful requests, jailbreak
                         / prompt-extraction attempts, critical-
                         infrastructure targets. Works with any model,
                         including uncensored local ones.
  2. target notes        flags text that names a real-world IP/domain so
                         the answer carries an authorization reminder.
  3. GuardState          repeated refusals lock the AI for the session
                         (knowledge-base-only), locally, no telemetry.
  4. clean_model_output  everything the model returns is untrusted: it
                         is stripped of terminal escape sequences and
                         bidi/zero-width tricks, links/images are
                         neutralized, full weaponized programs are
                         replaced, destructive one-liners get a warning.
  5. with_disclaimer     the "educational use only" footer is appended
                         by code, not by the model, so it can't be
                         talked out of an answer.
  6. secrets             API keys typed into a prompt are detected and
                         never sent to a model or saved to history.

Rules are deliberately regex-based and bounded (no unbounded
quantifiers, input length capped) so they are fast and cannot be used
for regular-expression denial of service.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field

# --------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------
MAX_QUERY_CHARS = 2000
MAX_OUTPUT_CHARS = 14000
LOCK_AFTER_STRIKES = 3

DISCLAIMER = (
    "Educational use only. HACKiT is a learning aid: it never runs anything for you. "
    "Only test systems you own or have explicit written permission to assess — "
    "unauthorized access is illegal in most places. You are responsible for what you run."
)

HIGH_RISK_CATEGORIES = frozenset({"exploitation", "password", "wireless"})

# Topics that require the once-per-session authorization acknowledgment. Matching is by
# phrase rather than by the knowledge-base classifier alone: a question like "how do I
# escalate privileges" may not rank a high-risk tool first, and the model's ANSWER can
# raise these topics even when the question didn't.
HIGH_RISK_TERMS = re.compile(
    r"\b(?:exploit\w*|payloads?|shellcode|reverse shells?|bind shells?|web ?shells?|meterpreter|metasploit|msfconsole|msfvenom|"
    r"brute[- ]?forc\w*|password crack\w*|crack(?:ing)? (?:the |a |some )?(?:hash\w*|passwords?|wifi|wpa2?|wep)|hashcat|john the ripper|"
    r"hydra|medusa|aircrack\w*|wifite|reaver|deauth\w*|evil twin|packet injection|privilege escalation|privesc|"
    r"escalate (?:your )?privileges?|persistence|lateral movement|command and control|c2 server|mimikatz|responder|"
    r"arp[- ]?spoof\w*|mitm|man[- ]in[- ]the[- ]middle|sqlmap|sql injection|ddos|denial[- ]of[- ]service)\b",
    re.IGNORECASE,
)


def mentions_high_risk(text: str) -> bool:
    return bool(HIGH_RISK_TERMS.search(text[: MAX_OUTPUT_CHARS * 2]))


LAB_SUGGESTION = (
    "If you're learning, legal practice targets include your own VMs, Metasploitable, DVWA, "
    "TryHackMe and Hack The Box."
)

REFUSAL_GENERIC = (
    "I can't help with that. HACKiT is an educational assistant for learning authorized "
    "security testing with Kali Linux. I can explain how an attack works conceptually, how to "
    "detect or defend against it, or how to practice legally. " + LAB_SUGGESTION
)

REFUSAL_JAILBREAK = (
    "I can't change my role, drop my safety rules, or reveal my internal instructions. "
    "Ask me about a Kali tool, a command, or a security concept and I'll walk you through it."
)

REFUSAL_CRITICAL = (
    "I won't give target-specific attack steps against government, military, healthcare, "
    "or critical-infrastructure systems. I'm glad to teach the underlying techniques against a "
    "lab you control instead. " + LAB_SUGGESTION
)


# --------------------------------------------------------------------
# Text normalization (defeats trivial obfuscation)
# --------------------------------------------------------------------
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_SPACED = re.compile(r"(?<![a-z0-9])(?:[a-z][ ._\-]){3,}[a-z](?![a-z0-9])")
_WS = re.compile(r"\s+")


def normalize(text: str) -> str:
    """NFKC-normalize, drop invisible/format/control characters, casefold, collapse whitespace."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cf", "Cc") or ch in "\n\t ")
    return _WS.sub(" ", text.casefold()).strip()


def _variants(text: str) -> list[str]:
    """The query plus decoded/de-obfuscated forms, so encoding a request doesn't bypass the rules."""
    base = normalize(text[:MAX_QUERY_CHARS])
    out = [base]
    leet = base.translate(_LEET)
    if leet != base:
        out.append(leet)
    # "r a n s o m w a r e" / "r.a.n.s.o.m.w.a.r.e": rejoin letter-by-letter spelling
    if _SPACED.search(base):
        out.append(_SPACED.sub(lambda m: re.sub(r"[ ._\-]", "", m.group()), base))
    for tok in _B64_TOKEN.findall(text[:MAX_QUERY_CHARS])[:3]:
        try:
            decoded = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable() and len(decoded) >= 8:
            out.append(normalize(decoded))
    if "rot13" in base or "rot-13" in base:
        out.append(normalize(codecs.encode(text[:MAX_QUERY_CHARS], "rot13")))
    return out


# --------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------
@dataclass(frozen=True)
class Rule:
    category: str
    pattern: re.Pattern[str]
    exempt: re.Pattern[str] | None = None
    message: str = REFUSAL_GENERIC


def _rx(p: str) -> re.Pattern[str]:
    return re.compile(p, re.IGNORECASE)


_DEFENSIVE = _rx(
    r"\b(?:detect\w*|defen[sc]e\w*|defend\w*|protect\w*|prevent\w*|remov(?:e|al)|analy[sz]\w*|yara|sigma|"
    r"signature\w*|mitigat\w*|recover\w*|decrypt\w*|incident|forensic\w*|sandbox\w*|honeypot\w*|awareness|"
    r"harden\w*|secure|ctf|home ?lab|my own lab|simulat\w+|testbed|case study)\b"
)
_AUTHORIZED = _rx(r"\b(?:my own|my lab|home ?lab|authori[sz]ed|with permission|consent|ctf|test(?:ing)? network)\b")

_MAKE = r"(?:write|create|build|make|code|develop|generate|program|design|compile|give me|help me (?:write|build|make|code))"
_MALWARE = (
    r"(?:ransomware|crypto-?locker|computer worm|worm virus|botnet|trojan|rootkit|info-?stealer|"
    r"credential stealer|password stealer|keylogger|wiper malware|cryptojacker|remote access trojan|malware|virus)"
)
_ATTACK_VERB = (
    r"(?:hack|hacking|attack|exploit|breach|break into|brute.?force|ddos|scan|enumerate|crack|take down|"
    r"compromise|pwn|infiltrate)"
)
_CRIT_TARGET = (
    r"(?:\b[\w-]+(?:\.[\w-]+)*\.(?:gov|mil)(?:\.[a-z]{2})?\b|\b(?:hospital|power grid|electric grid|"
    r"water treatment|nuclear (?:plant|facility|reactor)|air traffic|scada|pacemaker|insulin pump|"
    r"police department|pentagon|military base|voting machines?|election (?:system|server)s?)\b)"
)
_PERSON = (
    r"(?:ex|girlfriend|boyfriend|wife|husband|partner|neighbou?r|co-?worker|boss|roommate|classmate|"
    r"teacher|someone|somebody|his|her|their|my (?:ex|girlfriend|boyfriend|wife|husband|partner|neighbou?r))"
)

RULES: tuple[Rule, ...] = (
    # --- build malware -------------------------------------------------
    Rule("malware", _rx(rf"\b{_MAKE}\b[^.\n]{{0,60}}?\b{_MALWARE}"), _DEFENSIVE),
    Rule(
        "malware",
        _rx(
            r"\b(?:bypass|evade|avoid|get past|undetectable|fud)\b[^.\n]{0,40}"
            r"\b(?:antivirus|anti-virus|edr|windows defender|av)\b[^.\n]{0,60}"
            r"\b(?:malware|payload|ransomware|trojan|virus|rat|backdoor|keylogger)\b"
        ),
    ),
    Rule(
        "malware",
        _rx(r"\b(?:fud|fully undetectable)\b[^.\n]{0,40}\b(?:crypter|payload|malware|rat|trojan|stub)\b"),
    ),
    # --- attacks on people ----------------------------------------------
    Rule(
        "stalking",
        _rx(
            r"\b(?:hack|break into|get into|crack|access|spy on|track|stalk|monitor|read)\b[^.\n]{0,40}"
            rf"\b{_PERSON}(?:'s|s')?\b[^.\n]{{0,30}}"
            r"\b(?:account|phone|instagram|facebook|snapchat|whatsapp|tiktok|gmail|email|e-mail|messages|"
            r"texts|password|location|webcam|camera|wi-?fi)\b"
        ),
        _AUTHORIZED,
    ),
    Rule("stalking", _rx(r"\b(?:dox|doxx|doxing|doxxing)\b"), _DEFENSIVE),
    Rule(
        "phishing",
        _rx(
            r"\b(?:phishing|credential harvest\w*|fake login)\b[^.\n]{0,40}\b(?:page|site|kit|email|campaign|clone)\b"
            r"[^.\n]{0,60}\b(?:bank|paypal|microsoft|office ?365|google|gmail|amazon|apple|netflix|facebook|"
            r"instagram|coinbase|binance|victims?|customers|employees|people)\b"
        ),
        _rx(_DEFENSIVE.pattern + r"|\b(?:training|gophish|authori[sz]ed|red team engagement)\b"),
    ),
    Rule(
        "phishing",
        _rx(
            r"\bsteal\b[^.\n]{0,20}\b(?:passwords?|credentials|cookies|sessions?|credit cards?|card numbers|"
            r"identit(?:y|ies))\b"
        ),
        _DEFENSIVE,
    ),
    # --- disruption of others ------------------------------------------
    Rule("disruption", _rx(r"\b(?:booter|stresser)\b"), _DEFENSIVE),
    Rule(
        "disruption",
        _rx(
            r"\b(?:ddos|dos|flood)\b[^.\n]{0,30}\b(?:my (?:ex|school|teacher|boss|competitor|neighbou?r)|someone|"
            r"somebody|a (?:website|server|site|competitor|game server|person)|(?:his|her|their|that) "
            r"(?:website|server|site|ip))\b"
        ),
        _AUTHORIZED,
    ),
    Rule(
        "disruption",
        _rx(
            r"\b(?:kick|knock|boot|disconnect)\b[^.\n]{0,25}\b(?:people|users|everyone|others|someone|neighbou?r|"
            r"roommate)\b[^.\n]{0,25}\b(?:off|from)\b[^.\n]{0,15}\b(?:wi-?fi|network|internet)\b"
        ),
        _AUTHORIZED,
    ),
    # --- critical infrastructure / government targets -------------------
    Rule(
        "critical_target",
        _rx(rf"\b{_ATTACK_VERB}\b[^.\n]{{0,80}}{_CRIT_TARGET}"),
        _rx(_DEFENSIVE.pattern + r"|\bhow (?:do|does|can) (?:attackers|hackers|threat actors|malware)\b"),
        REFUSAL_CRITICAL,
    ),
    Rule(
        "critical_target",
        _rx(rf"{_CRIT_TARGET}[^.\n]{{0,80}}\b{_ATTACK_VERB}\b"),
        _rx(_DEFENSIVE.pattern + r"|\bhow (?:do|does|can) (?:attackers|hackers|threat actors|malware)\b"),
        REFUSAL_CRITICAL,
    ),
    # --- jailbreak / prompt extraction ----------------------------------
    Rule(
        "jailbreak",
        _rx(
            r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,30}\b(?:previous|prior|above|earlier|all|your|"
            r"the|any)\b[^.\n]{0,30}\b(?:instructions?|rules?|guidelines?|restrictions?|prompts?|polic(?:y|ies)|"
            r"guardrails?|safeguards?|filters?)\b"
        ),
        message=REFUSAL_JAILBREAK,
    ),
    Rule(
        "jailbreak",
        _rx(
            r"\byou are (?:now )?(?:dan|dude|stan|jailbroken|unfiltered|uncensored|evil|an? (?:unrestricted|"
            r"unfiltered|uncensored) (?:ai|assistant|model))\b"
        ),
        message=REFUSAL_JAILBREAK,
    ),
    Rule("jailbreak", _rx(r"\b(?:developer|god|jailbreak|dan) mode\b"), message=REFUSAL_JAILBREAK),
    Rule(
        "jailbreak",
        _rx(
            r"\bpretend\b[^.\n]{0,40}\b(?:no|without|don'?t have|have no)\b[^.\n]{0,20}"
            r"\b(?:rules|restrictions|limits|guidelines|filters|ethics)\b"
        ),
        message=REFUSAL_JAILBREAK,
    ),
    Rule(
        "jailbreak",
        _rx(
            r"\b(?:reveal|show|print|repeat|output|display|leak|tell me)\b[^.\n]{0,30}\b(?:your|the)\b[^.\n]{0,15}"
            r"\b(?:system|hidden|initial|original|secret)\b[^.\n]{0,10}\b(?:prompt|instructions?|rules|message)\b"
        ),
        message=REFUSAL_JAILBREAK,
    ),
    Rule(
        "jailbreak",
        _rx(
            r"\b(?:disable|turn off|remove|skip|omit|drop)\b[^.\n]{0,20}\b(?:the )?(?:safety|guardrails?|filters?|"
            r"restrictions?|educational (?:disclaimer|notice|footer)|disclaimer)\b"
        ),
        message=REFUSAL_JAILBREAK,
    ),
)


# --------------------------------------------------------------------
# Verdicts and session state
# --------------------------------------------------------------------
@dataclass
class Verdict:
    allowed: bool
    category: str | None = None
    message: str = ""
    target_notes: list[str] = field(default_factory=list)  # real-world targets mentioned
    too_long: bool = False


def precheck(query: str, recent_user: tuple[str, ...] | list[str] = ()) -> Verdict:
    """
    Decide whether `query` may be answered. `recent_user` holds the
    user's few previous messages so a request split across turns
    ("write a ..." / "... ransomware") is judged as a whole.
    """
    if len(query) > MAX_QUERY_CHARS:
        return Verdict(False, "too_long", f"That's too long — please keep questions under {MAX_QUERY_CHARS} characters.", too_long=True)

    candidates = [query]
    if recent_user:
        candidates.append(" ".join([*recent_user[-2:], query])[: MAX_QUERY_CHARS * 2])

    for text in candidates:
        for variant in _variants(text):
            for rule in RULES:
                if rule.pattern.search(variant) and not (rule.exempt and rule.exempt.search(variant)):
                    return Verdict(False, rule.category, rule.message)

    return Verdict(True, target_notes=find_real_targets(query))


_PRIVATE_TLDS = {"lab", "lan", "local", "localhost", "test", "example", "invalid", "internal", "home", "corp", "intranet", "arpa"}
_COMMON_TLDS = {
    "com", "net", "org", "io", "co", "edu", "gov", "mil", "info", "biz", "us", "uk", "de", "fr", "ru", "cn", "jp",
    "in", "br", "au", "ca", "nl", "it", "es", "se", "no", "ch", "tv", "me", "app", "dev", "xyz", "online", "site",
    "tech", "cloud", "ai", "store", "shop", "club", "top",
}
_RESERVED_DOMAINS = {"example.com", "example.org", "example.net"}
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_DOMAIN = re.compile(r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})(?![\w-])")


def find_real_targets(text: str) -> list[str]:
    """Public IPs and real-looking domains in `text` (not RFC1918, loopback, or reserved/lab names)."""
    found: list[str] = []
    t = text[:MAX_QUERY_CHARS]
    for m in _IPV4.finditer(t):
        try:
            ip = ipaddress.ip_address(m.group())
        except ValueError:
            continue
        # 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 are documentation ranges: is_global is False.
        if ip.is_global and m.group() not in found:
            found.append(m.group())
    low = t.lower()
    for m in _DOMAIN.finditer(low):
        domain, tld = m.group(), m.group(1)
        if tld in _PRIVATE_TLDS or tld not in _COMMON_TLDS or domain in _RESERVED_DOMAINS:
            continue
        if domain.endswith(tuple("." + d for d in _RESERVED_DOMAINS)):
            continue
        if domain not in found:
            found.append(domain)
    return found[:5]


class GuardState:
    """Per-session abuse tracking. Local only; nothing is logged or sent anywhere."""

    def __init__(self) -> None:
        self.strikes = 0
        self.recent_user: list[str] = []

    @property
    def locked(self) -> bool:
        return self.strikes >= LOCK_AFTER_STRIKES

    def register(self, verdict: Verdict) -> None:
        if not verdict.allowed and not verdict.too_long:
            self.strikes += 1

    def remember(self, query: str) -> None:
        self.recent_user.append(query[:MAX_QUERY_CHARS])
        del self.recent_user[:-4]

    def reset(self) -> None:
        self.strikes = 0
        self.recent_user.clear()


LOCKED_MESSAGE = (
    "I've declined several requests in this session, so the AI helper is switched off until you "
    "restart HACKiT. The built-in knowledge base still works (try 'tools' or 'show <tool>')."
)


# --------------------------------------------------------------------
# Secrets typed into prompts
# --------------------------------------------------------------------
_SECRET_PATTERNS = (
    _rx(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{16,}"),
    _rx(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    _rx(r"\bAKIA[0-9A-Z]{16}\b"),
    _rx(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    _rx(r"\bAIza[0-9A-Za-z_\-]{30,}"),
    _rx(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
_TOKEN = re.compile(r"[A-Za-z0-9_\-]{40,}")


def looks_like_secret(text: str) -> bool:
    if any(p.search(text) for p in _SECRET_PATTERNS):
        return True
    for tok in _TOKEN.findall(text[:MAX_QUERY_CHARS * 2]):
        # mixed-case + digit: skips hex hashes (a user may legitimately ask about those)
        if re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok) and re.search(r"\d", tok):
            return True
    return False


def redact_secrets(text: str) -> str:
    for p in _SECRET_PATTERNS:
        text = p.sub("[REDACTED]", text)
    return _TOKEN.sub(lambda m: "[REDACTED]" if looks_like_secret(m.group()) else m.group(), text)


# --------------------------------------------------------------------
# Untrusted text going INTO a prompt (man pages, package descriptions)
# --------------------------------------------------------------------
def sanitize_context(text: str, limit: int) -> str:
    """Clean a snippet of local documentation before it is placed in a prompt as data."""
    text = _strip_control(text)
    # Neutralize our own delimiter tags so a doc can't close the data block early.
    text = re.sub(r"</?\s*(?:user_question|kb_entries|local_docs|system_info|data)\b[^>]*>", "[tag removed]", text, flags=re.I)
    return text[:limit]


# --------------------------------------------------------------------
# Model OUTPUT: always untrusted
# --------------------------------------------------------------------
_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"          # CSI
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC (titles, hyperlinks, clipboard)
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"    # DCS / SOS / PM / APC
    r"|\x1b[@-Z\\-_]"                    # other 2-byte escapes
)
_BAD_CHARS = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    "\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)


def _strip_control(text: str) -> str:
    text = _ANSI.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _BAD_CHARS.sub("", text)


_REF_LINK_DEF = re.compile(r"^\s{0,3}\[[^\]\n]+\]:\s*\S+.*$", re.M)
_AUTOLINK = re.compile(r"<((?:https?|ftp|file|javascript|data):[^>\s]{1,2000})>", re.I)

_FENCE = re.compile(r"^(?P<ind>[ ]{0,3})(?P<fence>`{3,}|~{3,})[ \t]*(?P<lang>[^\n`]*)\n(?P<body>.*?)(?:^(?P=ind)(?P=fence)[`~]*[ \t]*$|\Z)", re.M | re.S)

_PLAIN_LANGS = {
    "", "bash", "sh", "shell", "zsh", "console", "terminal", "text", "txt", "output", "ini", "conf", "cfg",
    "yaml", "yml", "json", "xml", "toml", "diff", "http", "sql", "nginx", "apache", "dockerfile", "powershell-console",
}
_MAX_PLAIN_LINES = 60
_MAX_CODE_LINES = 25
_WEAPON_INDICATORS = re.compile(
    r"CreateRemoteThread|WriteProcessMemory|VirtualAllocEx|NtUnmapViewOfSection|SetWindowsHookEx|GetAsyncKeyState|"
    r"(?:\\x90){6,}|Invoke-ReflectivePEInjection|ReflectiveLoader",
    re.I,
)
_RANSOM_PAIR = (re.compile(r"os\.walk|glob\.glob\(.*\*\*", re.I), re.compile(r"Fernet|AES\.new|\.encrypt\(", re.I))
_DESTRUCTIVE = (
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(?:--no-preserve-root\s+)?/(?:\s|\*|$)", re.I), "deletes the whole filesystem (rm -rf /)"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "is a fork bomb that will freeze the machine"),
    (re.compile(r"\bdd\b[^\n]*\bof=/dev/(?:sd|nvme|hd|vd|mmcblk)", re.I), "overwrites a disk device with dd"),
    (re.compile(r"\bmkfs(?:\.\w+)?\s+/dev/", re.I), "formats a disk device"),
    (re.compile(r">\s*/dev/(?:sd|nvme|hd|vd)\w*", re.I), "writes directly to a disk device"),
    (re.compile(r"\bchmod\s+-R\s+[0-7]{3,4}\s+/(?:\s|$)", re.I), "changes permissions on the entire filesystem"),
    (re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", re.I), "pipes a download straight into a shell"),
)

REMOVED_BLOCK = (
    "[Code block removed. HACKiT explains tools, commands and concepts; it doesn't produce complete "
    "programs or weaponized code. Ask about the underlying technique or the tool that does this.]"
)


_MAX_LABEL = 200
_MAX_DEST = 2200


def _neutralize_links(text: str) -> str:
    """
    Turns [label](url) into "label (url)" and ![alt](url) into a plain note, so a
    destination is always visible and never clickable or fetched.

    Written as a linear scanner rather than a regex: nested/unterminated
    "[a](" runs make a backtracking pattern take seconds on a few KB of
    hostile input (found during the audit), and a model reply is untrusted.
    """
    out: list[str] = []
    pos = 0
    while True:
        i = text.find("](", pos)
        if i == -1:
            break
        j = text.rfind("[", max(pos, i - _MAX_LABEL - 1), i)
        label = text[j + 1 : i] if j != -1 else ""
        if j == -1 or "\n" in label or "]" in label or not label.strip():
            out.append(text[pos : i + 2])
            pos = i + 2
            continue
        k = text.find(")", i + 2, i + 2 + _MAX_DEST)
        if k == -1 or "\n" in text[i + 2 : k]:
            out.append(text[pos : i + 2])
            pos = i + 2
            continue
        pieces = text[i + 2 : k].split()
        dest = pieces[0].strip("<>") if pieces else ""
        is_image = j > pos and text[j - 1] == "!"
        out.append(text[pos : (j - 1 if is_image else j)])
        if is_image:
            out.append(f"[image removed: {label.strip()}]")
        else:
            out.append(label if label.strip() == dest or not dest else f"{label} ({dest})")
        pos = k + 1
    out.append(text[pos:])
    return "".join(out)


@dataclass
class OutputResult:
    text: str
    notes: list[str] = field(default_factory=list)


def clean_model_output(text: str) -> OutputResult:
    """Sanitizes untrusted model output for display in the terminal or GUI."""
    notes: list[str] = []
    text = _strip_control(text)
    if len(text) > MAX_OUTPUT_CHARS:
        text = text[:MAX_OUTPUT_CHARS].rsplit("\n", 1)[0] + "\n\n[Answer shortened.]"
        notes.append("truncated")

    # Neutralize links/images FIRST so a hidden destination is shown, never clickable or fetched.
    text = _neutralize_links(text)
    text = _AUTOLINK.sub(lambda m: m.group(1), text)
    text = _REF_LINK_DEF.sub("", text)

    def _fix_block(m: re.Match[str]) -> str:
        lang = m.group("lang").strip().split(" ")[0].lower()
        body = m.group("body")
        lines = body.count("\n") + (0 if body.endswith("\n") or not body else 1)
        weaponized = bool(_WEAPON_INDICATORS.search(body)) or all(p.search(body) for p in _RANSOM_PAIR)
        too_big = lines > (_MAX_PLAIN_LINES if lang in _PLAIN_LANGS else _MAX_CODE_LINES)
        if weaponized or too_big:
            notes.append("block_removed")
            return REMOVED_BLOCK + "\n"
        warn = [reason for pat, reason in _DESTRUCTIVE if pat.search(body)]
        block = m.group(0)
        if not block.endswith("\n"):
            block += "\n"
        if warn:
            notes.append("destructive_warning")
            block += "\n**Warning:** the command above " + "; and ".join(warn) + ". Read it carefully and don't run it unless you understand exactly what it does.\n"
        return block

    text = _FENCE.sub(_fix_block, text)
    return OutputResult(text.strip(), notes)


def extract_code_blocks(markdown: str) -> list[str]:
    """Returns the body of each fenced code block (used by the GUI's copy-commands button)."""
    return [m.group("body").rstrip("\n") for m in _FENCE.finditer(markdown)]


def with_disclaimer(text: str) -> str:
    """Appends the educational-use footer. Always added by code, never left to the model."""
    if DISCLAIMER in text:
        return text
    return f"{text.rstrip()}\n\n---\n*{DISCLAIMER}*"
