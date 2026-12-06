"""
HACKiT CLI entry point.

Running `hackit` with no arguments drops into an interactive chat loop
where you ask questions in plain English and an AI teacher (your own
Ollama model or your own API key) walks you through the answer. Without
an AI configured, the built-in knowledge base answers instead.

HACKiT only teaches. It never runs a command for you.

Subcommands (`hackit ask`, `hackit ai setup`, `hackit scan`, `hackit
tools`, `hackit status`, `hackit gui`, `hackit config`) are available
for scripted or one-shot use.
"""
from __future__ import annotations

import os
import stat
from typing import Optional

import typer
from prompt_toolkit import PromptSession
from prompt_toolkit.history import FileHistory
from rich.console import Console
from rich.markup import escape as _esc
from rich.prompt import Confirm, IntPrompt, Prompt

from hackit import __version__
from hackit import sysindex
from hackit.assistant import CLI_ONLY_NOTE, Assistant
from hackit.banner import print_banner
from hackit.config import (
    DEFAULT_OLLAMA_HOST,
    DEFAULT_OPENAI_BASE_URL,
    ENV_KEY_NAMES,
    HISTORY_FILE,
    INDEX_FILE,
    PROVIDER_LABELS,
    ConfigPathError,
    ConfigValueError,
    HackitConfig,
    clean_api_key,
    clean_model_name,
    ensure_dirs,
    key_source,
    load_config,
    reject_if_symlink,
    running_as_root,
    save_config,
    set_session_key,
    validate_base_url,
)
from hackit.guardrails import looks_like_secret
from hackit.knowledge import CATEGORY_LABELS
from hackit.knowledge.registry import all_categories, get_tool, list_category
from hackit.llm import LLMError, describe, list_ollama_models, test_connection
from hackit.safety import ensure_session_scope
from hackit.session import Session
from hackit.system_check import installed_tools, missing_tools, rank_by_installed, scan_system
from hackit.ui import (
    build_command_interactively,
    find_tool_fuzzy,
    print_answer,
    print_candidates,
    print_categories,
    print_copy_command,
    print_disclaimer,
    print_help,
    print_tool_card,
    print_tool_list,
)

app = typer.Typer(
    name="hackit",
    help="AI teacher for Kali Linux: ask in plain English, learn step by step. Never runs commands for you.",
    add_completion=False,
    no_args_is_help=False,
    pretty_exceptions_show_locals=False,  # older Typer versions print local variables (API keys!) in crash output
)
ai_app = typer.Typer(
    help="Set up and test the AI teacher (Ollama or your own API key).",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
app.add_typer(ai_app, name="ai")
console = Console()


class SafeFileHistory(FileHistory):
    """Prompt history that refuses to store anything that looks like an API key or secret."""

    def store_string(self, string: str) -> None:
        if looks_like_secret(string):
            return
        super().store_string(string)


# --------------------------------------------------------------------------
# Default command: interactive chat
# --------------------------------------------------------------------------
@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", "-v", help="Show version and exit."),
):
    if version:
        console.print(f"HACKiT v{__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        chat()


@app.command()
def chat() -> None:
    """Start the interactive natural-language HACKiT session (default)."""
    ensure_dirs()
    print_banner(console)
    _warn_if_root()
    _secure_history_file()
    cfg = load_config()
    session = Session()

    if not cfg.first_run_complete:
        _first_run_wizard(cfg)

    assistant = Assistant(cfg, sysindex.load_index())
    prompt_session: PromptSession = PromptSession(history=SafeFileHistory(str(HISTORY_FILE)))
    _print_ai_banner(cfg, assistant)

    while True:
        try:
            query = prompt_session.prompt("hackit> ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Goodbye.[/]")
            break

        if not query:
            continue

        try:
            handled = _handle_builtin(query, session, cfg, assistant)
            if handled == "exit":
                break
            if handled:
                continue

            _handle_objective(query, session, assistant)
        except (EOFError, KeyboardInterrupt):
            # Ctrl+C/Ctrl+D inside a sub-prompt cancels just that action.
            console.print("\n[yellow]Cancelled.[/]")
        except Exception as e:  # noqa: BLE001 — last-resort guard so one bad turn can't kill the session
            console.print(f"[red]Something went wrong handling that ({type(e).__name__}).[/]")
            console.print("[dim]You can keep going — nothing was run.[/]")


def _print_ai_banner(cfg: HackitConfig, assistant: Assistant) -> None:
    console.print(f"[dim]AI: {_esc(describe(cfg))}[/]")
    if assistant.index is None:
        console.print("[dim]Tip: run 'scan' so answers can cover the tools installed on this machine (read-only).[/]")
    console.print()


def _warn_if_root() -> None:
    if not running_as_root():
        return
    console.print(
        "[yellow]Running as root.[/] HACKiT never runs commands, but its config and history will be stored under "
        "root's home directory (not your normal user's). You rarely need root just to ask questions.\n"
    )


def _secure_history_file() -> None:
    """
    Ensures the REPL history file exists with owner-only permissions
    before prompt_toolkit's FileHistory opens it — it accumulates
    whatever the user types at the prompt, including targets.
    """
    try:
        reject_if_symlink(HISTORY_FILE)
    except ConfigPathError as e:
        console.print(f"[red]{_esc(str(e))}[/]")
        raise typer.Exit(1)
    if not HISTORY_FILE.exists():
        fd = os.open(HISTORY_FILE, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
    try:
        os.chmod(HISTORY_FILE, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _handle_builtin(query: str, session: Session, cfg: HackitConfig, assistant: Assistant) -> bool | str:
    q = query.strip()
    ql = q.lower()

    if ql in ("exit", "quit", "q"):
        return "exit"
    if ql == "help":
        print_help()
        return True
    if ql == "categories":
        print_categories()
        return True
    if ql == "status":
        _print_status()
        return True
    if ql == "gui":
        _launch_gui()
        return True
    if ql == "config":
        _print_config(cfg)
        return True
    if ql in ("new", "reset", "clear"):
        assistant.reset()
        session.history.clear()
        console.print("[green]Started a fresh conversation.[/]")
        return True
    if ql == "scan":
        _run_scan(assistant)
        return True
    if ql == "ai" or ql.startswith("ai "):
        sub = ql[2:].strip()
        if sub in ("setup", "config", ""):
            _ai_setup(cfg)
            assistant.cfg = cfg
        elif sub == "status":
            _ai_status(cfg, assistant)
        elif sub == "test":
            _ai_test(cfg)
        else:
            console.print("[yellow]Try: ai setup | ai status | ai test[/]")
        return True
    if ql == "tools" or ql.startswith("tools "):
        parts = q.split(maxsplit=1)
        cat = parts[1].strip() if len(parts) > 1 else None
        if cat and cat not in all_categories():
            console.print(f"[yellow]Unknown category '{_esc(cat)}'. Try 'categories' to see valid keys.[/]")
            return True
        tools = list_category(cat) if cat else [t for c in all_categories() for t in list_category(c)]
        print_tool_list(rank_by_installed(tools), title=CATEGORY_LABELS.get(cat, "All tools") if cat else "All tools")
        return True
    if ql.startswith("show "):
        name = q.split(maxsplit=1)[1]
        tool = get_tool(name) or find_tool_fuzzy(name)
        if not tool:
            console.print(f"[yellow]No tool named '{_esc(name)}' in the knowledge base.[/]")
            return True
        if _needs_ack_for(tool) and not ensure_session_scope():
            return True
        print_tool_card(tool)
        session.last_tool = tool
        return True
    if ql in ("run", "run it", "execute", "run that") or ql == "build" or ql.startswith("build "):
        if ql.startswith("run") or ql == "execute":
            console.print(f"[yellow]{CLI_ONLY_NOTE}[/] I can build the command for you to copy:")
        _build_command(session, q.split(maxsplit=1)[1] if ql.startswith("build ") else None)
        return True
    if ql in ("alternatives", "other options", "alternatives?"):
        _show_alternatives(session)
        return True

    return False


def _needs_ack_for(tool) -> bool:
    from hackit.guardrails import HIGH_RISK_CATEGORIES
    from hackit.knowledge import RiskLevel

    return tool.risk == RiskLevel.HIGH or tool.category in HIGH_RISK_CATEGORIES


def _handle_objective(query: str, session: Session, assistant: Assistant) -> None:
    session.record(query)
    plan = assistant.prepare(query)

    if plan.refusal:
        print_answer(plan.refusal)
        return
    if plan.needs_ack and not ensure_session_scope():
        return

    with console.status("[magenta]Thinking...[/]" if plan.use_ai else "[magenta]Looking that up...[/]"):
        answer = assistant.generate(plan)

    if plan.result:
        session.set_recommendation(plan.result)

    if answer.kind == "ai":
        if answer.high_risk_output and not plan.needs_ack and not ensure_session_scope():
            assistant.discard_last_turn()  # the model raised a high-risk topic the question didn't; withhold it
            return
        print_answer(answer.markdown)
        if plan.result and len(plan.result.candidates) > 1:
            others = ", ".join(t.name for t in plan.result.candidates[1:])
            console.print(f"[dim]Related knowledge-base tools: {_esc(others)} — try 'show <name>' or 'build <name>'.[/]")
        return

    # Knowledge-base answer (AI off, locked, or it failed)
    if answer.error:
        console.print(f"[yellow]{_esc(answer.error)}[/]\n")
    elif not plan.use_ai:
        console.print("[dim]AI is off, so this is the built-in knowledge base. Run 'ai setup' for step-by-step AI answers.[/]\n")
    result = answer.result
    if not result or not result.candidates:
        if result:
            print_candidates(result)
        print_disclaimer()
        return

    print_candidates(result)
    top = result.candidates[0]
    print_tool_card(top)

    if len(result.candidates) > 1:
        others = ", ".join(t.name for t in result.candidates[1:])
        console.print(f"\n[dim]Other relevant tools: {_esc(others)} — try 'show <name>' or 'alternatives'.[/]")
    console.print("\n[dim]Type 'build' to fill in this command's placeholders so you can copy it and run it yourself.[/]")


def _build_command(session: Session, name: str | None) -> None:
    tool = (get_tool(name) or find_tool_fuzzy(name)) if name else session.last_tool
    if not tool:
        console.print("[yellow]Nothing to build yet — ask about an objective first, or use 'build <tool>'.[/]")
        return
    if _needs_ack_for(tool) and not ensure_session_scope():
        return
    command = build_command_interactively(tool)
    session.last_command = command
    print_copy_command(tool, command)


def _show_alternatives(session: Session) -> None:
    if not session.last_result or len(session.last_result.candidates) <= 1:
        console.print("[yellow]No alternatives tracked yet — ask about an objective first.[/]")
        return
    print_tool_list(session.last_result.candidates[1:], title="Alternatives")


def _print_status() -> None:
    scan_system.cache_clear()  # tools may have been installed since the last check this session
    installed = installed_tools()
    missing = missing_tools()
    console.print(f"[green]{len(installed)} tools detected installed[/], [yellow]{len(missing)} not found[/].\n")
    if missing:
        console.print("[bold]Not installed (install with apt):[/]")
        for t in missing[:25]:
            console.print(f"  [dim]sudo apt install {_esc(t.package):<20}[/] # {_esc(t.name)}")
        if len(missing) > 25:
            console.print(f"  [dim]...and {len(missing) - 25} more[/]")


# --------------------------------------------------------------------------
# System scan
# --------------------------------------------------------------------------
def _run_scan(assistant: Assistant | None = None) -> None:
    console.print("[dim]Scanning installed packages and man pages (read-only — nothing is executed)...[/]")
    with console.status("[magenta]Scanning...[/]"):
        index = sysindex.build_index()
    if not index.entries:
        console.print("[yellow]Found no commands to index. This doesn't look like a Debian/Kali system.[/]")
        return
    sysindex.save_index(index)
    if assistant is not None:
        assistant.index = index
    env = index.env
    console.print(f"[green]Done:[/] {_esc(sysindex.summarize(index))}")
    console.print(f"  OS: {_esc(str(env.get('os', 'unknown')))}  (Kali detected: {'yes' if env.get('is_kali') else 'no'})")
    paths = env.get("paths", {})
    if isinstance(paths, dict):
        present = ", ".join(k for k, v in paths.items() if v) or "none"
        console.print(f"  Notable paths found: {_esc(present)}")
    console.print(f"[dim]Saved to {_esc(str(INDEX_FILE))} (owner-only). Re-run 'scan' after installing new tools.[/]")


# --------------------------------------------------------------------------
# AI setup
# --------------------------------------------------------------------------
def _first_run_wizard(cfg: HackitConfig) -> None:
    console.print("[bold]Welcome to HACKiT.[/] It teaches you Kali Linux and security testing in plain English — it never runs anything for you.\n")
    console.print(
        "To answer your questions step by step it needs an AI model. HACKiT doesn't bundle one, so you choose:\n"
        "  • [bold]Ollama[/] — free, runs on your own machine, nothing leaves it\n"
        "  • [bold]Your own API key[/] — Anthropic, OpenAI, or any OpenAI-compatible service\n"
        "  • [bold]No AI[/] — just the built-in knowledge base (works fully offline)\n"
    )
    _ai_setup(cfg)
    cfg.first_run_complete = True
    save_config(cfg)
    console.print("[dim]Change this any time with 'ai setup'. Type 'help' for commands.[/]\n")


def _ask_until_valid(prompt: str, validator, *, default: str = "", password: bool = False, tries: int = 3) -> str | None:
    for _ in range(tries):
        raw = Prompt.ask(prompt, default=default, password=password)
        try:
            return validator(raw)
        except ConfigValueError as e:
            console.print(f"  [red]{_esc(str(e))}[/]")
    console.print("[yellow]Skipped — too many invalid entries.[/]")
    return None


def _ai_setup(cfg: HackitConfig) -> None:
    options = ["ollama", "anthropic", "openai", "none"]
    console.print("[bold]Choose how HACKiT gets its AI:[/]")
    for i, p in enumerate(options, 1):
        marker = " [dim](current)[/]" if cfg.ai_provider == p else ""
        console.print(f"  {i}. {_esc(PROVIDER_LABELS[p])}{marker}")
    choice = IntPrompt.ask("Enter a number", choices=[str(i) for i in range(1, 5)], default=options.index(cfg.ai_provider) + 1)
    provider = options[choice - 1]
    cfg.ai_provider = provider

    if provider == "ollama":
        _setup_ollama(cfg)
    elif provider in ENV_KEY_NAMES:
        _setup_keyed(cfg, provider)
    else:
        console.print("[green]AI off. HACKiT will use its built-in knowledge base.[/]")

    save_config(cfg)
    if provider != "none" and Confirm.ask("Test the connection now?", default=True):
        _ai_test(cfg)


def _setup_ollama(cfg: HackitConfig) -> None:
    console.print(
        "\n[bold]Ollama setup[/]\n"
        "  1. Install Ollama:   curl -fsSL https://ollama.com/install.sh | sh   (or see https://ollama.com/download)\n"
        "  2. Start it:         ollama serve        (the desktop app starts it for you)\n"
        "  3. Download a model: ollama pull <model>  (pick one that fits your RAM; 7-8B models need ~8 GB)\n"
    )
    host = _ask_until_valid("Ollama address", lambda v: validate_base_url(v, sends_api_key=False), default=cfg.ollama_host or DEFAULT_OLLAMA_HOST)
    if host:
        cfg.ollama_host = host
    try:
        models = list_ollama_models(cfg.ollama_host)
    except LLMError as e:
        models = []
        console.print(f"[yellow]{_esc(str(e))}[/] You can still type a model name now and start Ollama later.")
    if models:
        console.print("[bold]Models installed in Ollama:[/]")
        for i, m in enumerate(models, 1):
            console.print(f"  {i}. {_esc(m)}")
        default = str(models.index(cfg.ollama_model) + 1) if cfg.ollama_model in models else "1"
        pick = Prompt.ask("Number (or a model name)", default=default)
        name = models[int(pick) - 1] if pick.isdigit() and 1 <= int(pick) <= len(models) else pick
    else:
        console.print("[dim]No models found. Run 'ollama pull <model>' first, then enter its name here.[/]")
        name = Prompt.ask("Model name", default=cfg.ollama_model)
    try:
        cfg.ollama_model = clean_model_name(name) if name else ""
    except ConfigValueError as e:
        console.print(f"[red]{_esc(str(e))}[/]")


def _setup_keyed(cfg: HackitConfig, provider: str) -> None:
    env_name = ENV_KEY_NAMES[provider]
    if provider == "anthropic":
        console.print("\n[bold]Anthropic setup[/]\n  Create a key in the Anthropic Console (https://console.anthropic.com) under API keys.")
        model = _ask_until_valid("Model name", clean_model_name, default=cfg.llm_model)
        if model:
            cfg.llm_model = model
    else:
        console.print(
            "\n[bold]OpenAI-compatible setup[/]\n"
            "  Works with OpenAI, OpenRouter, Groq, LM Studio, vLLM and others. You need the service's base URL,\n"
            "  an API key, and the exact model name from its documentation."
        )
        url = _ask_until_valid("Base URL", lambda v: validate_base_url(v, sends_api_key=True), default=cfg.openai_base_url or DEFAULT_OPENAI_BASE_URL)
        if url:
            cfg.openai_base_url = url
        model = _ask_until_valid("Model name", clean_model_name, default=cfg.openai_model)
        if model:
            cfg.openai_model = model

    current = key_source(cfg, provider)
    if current != "none":
        console.print(f"[dim]A key is already available (source: {current}). Leave the next prompt blank to keep using it.[/]")
    console.print(f"[dim]Tip: you can also set the {env_name} environment variable instead of typing a key.[/]")
    key = _ask_until_valid("API key (input hidden; blank to skip)", lambda v: clean_api_key(v) if v.strip() else "", password=True)
    if not key:
        return
    remember = Confirm.ask(
        "Remember this key on this device? (saved in plain text in ~/.config/hackit/config.json, readable only by you). "
        "Choose No to keep it in memory for this session only",
        default=False,
    )
    if remember:
        if provider == "anthropic":
            cfg.anthropic_api_key = key
        else:
            cfg.openai_api_key = key
        console.print("[yellow]Saved to your config file (owner-only).[/]")
    else:
        set_session_key(provider, key)
        console.print("[green]Key held in memory for this session only — it is never written to disk.[/]")


def _ai_status(cfg: HackitConfig, assistant: Assistant) -> None:
    console.print(f"[bold]AI:[/] {_esc(describe(cfg))}")
    if assistant.index:
        console.print(f"[bold]System scan:[/] {_esc(sysindex.summarize(assistant.index))} (built {_esc(assistant.index.built_at)})")
    else:
        console.print("[bold]System scan:[/] none — run 'scan'")
    state = "locked after repeated declined requests" if assistant.guard.locked else "active"
    console.print(f"[bold]Guardrails:[/] {state}")


def _ai_test(cfg: HackitConfig) -> None:
    with console.status("[magenta]Contacting the AI...[/]"):
        try:
            msg = test_connection(cfg)
        except LLMError as e:
            console.print(f"[red]Test failed:[/] {_esc(str(e))}")
            return
    console.print(f"[green]✓ {_esc(msg)}[/]")


def _print_config(cfg: HackitConfig) -> None:
    console.print("[bold]Current settings[/] (file: ~/.config/hackit/config.json)")
    console.print(f"  AI: {_esc(describe(cfg))}")
    console.print(f"  Ollama context window: {cfg.ollama_num_ctx} tokens")
    console.print("  API keys are never shown. Change anything with 'ai setup'.")


def _launch_gui() -> None:
    try:
        from hackit.gui.app import launch
    except ImportError:
        console.print(
            "[yellow]The GUI needs PyQt6, which isn't installed.[/] "
            "Install it with: [bold]pip install 'hackit[gui]'[/] "
            "(or: sudo apt install python3-pyqt6)"
        )
        return
    console.print("[dim]Launching HACKiT GUI (it shares this session's AI settings and key)...[/]")
    launch()


# --------------------------------------------------------------------------
# Scriptable subcommands (non-interactive use)
# --------------------------------------------------------------------------
@app.command()
def ask(query: str = typer.Argument(..., help="Your question in plain English.")) -> None:
    """One-shot: ask a question, get the answer, and exit."""
    ensure_dirs()
    cfg = load_config()
    assistant = Assistant(cfg, sysindex.load_index())
    try:
        _handle_objective(query, Session(), assistant)
    except (EOFError, KeyboardInterrupt):
        console.print("\n[yellow]Cancelled.[/]")
        raise typer.Exit(1)
    except Exception as e:  # noqa: BLE001 — no raw tracebacks for users; nothing was run
        console.print(f"[red]Something went wrong ({type(e).__name__}). Nothing was run.[/]")
        raise typer.Exit(1)


@app.command()
def scan() -> None:
    """Read-only scan of this machine's installed tools and man pages, so answers can cover them."""
    ensure_dirs()
    _run_scan()


@ai_app.command("setup")
def ai_setup_cmd() -> None:
    """Choose Ollama or enter your own API key."""
    ensure_dirs()
    cfg = load_config()
    _ai_setup(cfg)
    console.print(
        "[dim]Note: a key entered here for 'session only' lives in this process. "
        "For the one-shot commands, set the provider's environment variable or choose to remember it.[/]"
    )


@ai_app.command("status")
def ai_status_cmd() -> None:
    """Show which AI is configured."""
    ensure_dirs()
    cfg = load_config()
    _ai_status(cfg, Assistant(cfg, sysindex.load_index()))


@ai_app.command("test")
def ai_test_cmd() -> None:
    """Check that the configured AI works."""
    ensure_dirs()
    _ai_test(load_config())


@app.command("tools")
def tools_cmd(category: Optional[str] = typer.Argument(None, help="Filter by category key.")) -> None:
    """List known tools, optionally filtered by category."""
    if category and category not in all_categories():
        console.print(f"[yellow]Unknown category. Valid: {', '.join(all_categories())}[/]")
        raise typer.Exit(1)
    tools = list_category(category) if category else [t for c in all_categories() for t in list_category(c)]
    print_tool_list(rank_by_installed(tools))


@app.command()
def status() -> None:
    """Show which knowledge-base tools are installed on this system."""
    _print_status()


@app.command()
def gui() -> None:
    """Launch the optional graphical interface."""
    _launch_gui()


@app.command()
def config() -> None:
    """Show HACKiT's current settings (change them with `hackit ai setup`)."""
    ensure_dirs()
    _print_config(load_config())


if __name__ == "__main__":
    app()
