# Security policy

## What HACKiT guarantees

- **It never executes commands.** HACKiT contains no code path that runs a process, and the AI model it talks to is given no tools. An automated test (`tests/test_no_execution.py`) fails the build if any module imports `subprocess`, `pty`, `ctypes`, or calls `os.system`, `eval`, `exec`, and similar.
- **API keys are protected.** Session keys live in memory only. Saved keys are stored owner-only (0600). Keys are never printed, logged, put in error messages, or sent anywhere except the endpoint you configured, over HTTPS (plain HTTP only for localhost).
- **Untrusted text stays untrusted.** AI output, man pages, package descriptions, and server-provided model names are all treated as hostile: control/escape characters and look-alike text tricks are stripped, links and images are neutralized, and prompts mark such text as data, never instructions.
- **Files are handled safely.** Config, history and the system index are created owner-only, written atomically, and refuse to follow symlinks.

## What HACKiT does NOT guarantee

Be clear-eyed about these:

- **Guardrails are speed bumps, not walls.** HACKiT is open source and you choose your own model. Anyone can fork it, edit the rules, or point it at an uncensored model. The guardrails are meant to stop casual misuse, accidents, and prompt-based bypasses, not a determined developer.
- **The pre-check is rule-based and English-only.** It can be evaded with unusual phrasing, other languages, or heavy obfuscation (one evasion found during the audit: mixing hyphen-spaced and letter-spaced spelling). The hosted model's own policies and HACKiT's system prompt are further layers, but none are perfect.
- **The authorization gate is a reminder, not enforcement.** It triggers on high-risk phrases in your question and in the AI's answer, but it is phrase-based, English-only, and runs inside a program you control.
- **Prompt injection can't be fully prevented.** HACKiT limits the damage (the model has no tools, and output is sanitized), but a model can still be talked into saying something unhelpful or wrong. Always verify commands with `man` or `--help`.
- **A plain-text saved key is only as safe as your account.** Prefer session-only keys or an environment variable on shared machines. Session keys sit in process memory and could appear in a crash dump or swap.
- **Your questions are stored locally** in `~/.config/hackit/history` (owner-only), minus anything that looks like an API key.
- **With a hosted provider your question leaves your machine.** See the privacy table in the README.
- **Supply chain.** Dependencies are version-ranged, not hash-pinned. CI runs `pip-audit`.
- **No independent review yet.** The project's security checks and testing are maintained by its developers. An independent code review and penetration test are recommended before relying on HACKiT in a sensitive environment.

## Reporting a vulnerability

Please report privately through **GitHub Security Advisories** on the repository (Security tab, "Report a vulnerability") rather than a public issue. Include steps to reproduce and your HACKiT version (`hackit --version`). Never include real API keys. You can expect an acknowledgment and a fix or a clear explanation; please allow reasonable time before public disclosure.

In scope: anything that lets text from a model/man page/server run code, reach the terminal as control codes, exfiltrate or expose a key, write outside HACKiT's directory, or crash HACKiT on crafted input. Out of scope: bypassing the content guardrails by rephrasing (report patterns that are easy to improve as ordinary issues), and attacks that require the attacker to already control your user account.

## Supported versions

Only the latest release receives security fixes.
