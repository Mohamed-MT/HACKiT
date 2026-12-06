"""
Authorization acknowledgment for high-risk guidance.

HACKiT is a teacher: it never executes anything. This module remains
as a speed bump for the topics where misuse matters most (exploitation,
password attacks, wireless attacks): before HACKiT explains those, the
user acknowledges, once per session, that they will only practise on
systems they own or are explicitly authorized to test.

It is a reminder and a friction point, not a technical barrier —
HACKiT is open source and cannot enforce what a person does with
knowledge. SECURITY.md is upfront about that.

Security note: any dynamic text interpolated into Rich output is passed
through rich.markup.escape() so a stray [tag] cannot restyle the
terminal or inject a link.
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass

from rich.console import Console
from rich.markup import escape as _esc
from rich.panel import Panel
from rich.prompt import Confirm, Prompt

console = Console()

MAX_SCOPE_CHARS = 200


@dataclass
class SessionScope:
    acknowledged: bool = False
    scope_statement: str = ""
    acknowledged_at: str | None = None


_session_scope = SessionScope()


SCOPE_NOTICE = (
    "You're asking about a topic where misuse can cause real harm (exploitation, password attacks, "
    "or wireless attacks). HACKiT is for learning only and never runs anything for you, but before it "
    "explains these it needs a quick acknowledgment that you will only practise on systems you own or "
    "are explicitly authorized to test — your own lab, a CTF, or a signed scope of work / bug-bounty "
    "program. Unauthorized access to systems you don't own or have permission to test is illegal in "
    "most jurisdictions."
)


def acknowledge(statement: str = "") -> None:
    """Records the acknowledgment for this session (used by the GUI dialog as well as the CLI prompt)."""
    _session_scope.acknowledged = True
    _session_scope.scope_statement = (statement or "unspecified")[:MAX_SCOPE_CHARS]
    _session_scope.acknowledged_at = _dt.datetime.now().isoformat(timespec="seconds")


def ensure_session_scope() -> bool:
    """
    Ensures the user has acknowledged authorization for this session.
    Returns True if acknowledged (now or previously), False if declined —
    callers must not explain high-risk topics if False.
    """
    if _session_scope.acknowledged:
        return True

    console.print(Panel(SCOPE_NOTICE, title="[bold yellow]Authorization check[/]", border_style="yellow"))
    confirmed = Confirm.ask(
        "[bold]Do you confirm you will only use this on systems you own or are authorized to test?[/]",
        default=False,
    )
    if not confirmed:
        console.print("[red]Understood — I'll hold off on that topic until you confirm. Other questions are fine.[/]")
        return False

    statement = Prompt.ask(
        "[dim]Briefly describe your authorized scope (e.g. 'my home lab', 'HackTheBox', 'ACME engagement per signed SOW')[/]",
        default="unspecified",
    )
    acknowledge(statement)
    console.print(f"[green]Thanks — noted for this session ({_esc(_session_scope.scope_statement)}). You remain responsible for staying within it.[/]\n")
    return True


def current_scope() -> SessionScope:
    return _session_scope


def reset_scope() -> None:
    global _session_scope
    _session_scope = SessionScope()
