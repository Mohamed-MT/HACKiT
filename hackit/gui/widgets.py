from __future__ import annotations

import html
import re
from typing import Any, Callable

from markdown_it import MarkdownIt
from PyQt6.QtCore import QObject, QRunnable, Qt, QThreadPool, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from hackit import guardrails
from hackit.config import (
    DEFAULT_OLLAMA_HOST,
    DEFAULT_OPENAI_BASE_URL,
    PROVIDER_LABELS,
    PROVIDERS,
    ConfigValueError,
    HackitConfig,
    clean_api_key,
    clean_model_name,
    key_source,
    save_config,
    set_session_key,
    validate_base_url,
)
from hackit.knowledge import RiskLevel, ToolInfo
from hackit.llm import LLMError, list_ollama_models, test_connection
from hackit.safety import SCOPE_NOTICE, acknowledge, current_scope
from hackit.system_check import is_installed
from hackit.validation import flag_injection_warning, render_command, shell_warning

PLACEHOLDER_RE = re.compile(r"<([a-zA-Z0-9_\- ]+)>")

RISK_OBJECT_NAMES = {
    RiskLevel.PASSIVE: "riskBadgePassive",
    RiskLevel.LOW: "riskBadgeLow",
    RiskLevel.MEDIUM: "riskBadgeMedium",
    RiskLevel.HIGH: "riskBadgeHigh",
}


def _e(text: str) -> str:
    """HTML-escape a piece of tool data before it goes into the detail panel's markup.

    QTextBrowser renders this content as real HTML, so without
    escaping, a literal '<' / '>' — most notably every command
    template's own <placeholder> syntax — is parsed as an (unknown,
    silently dropped) tag rather than shown to the user. Escaping
    fixes that correctness bug and, as a side effect, is also the
    right thing to do for any future knowledge-base text that happens
    to contain HTML-special characters.
    """
    return html.escape(text)


def render_tool_html(tool: ToolInfo) -> str:
    installed = is_installed(tool)
    install_line = (
        '<span style="color:#39f58a;">✓ installed</span>'
        if installed
        else f'<span style="color:#f5c542;">✗ not installed — sudo apt install {_e(tool.package)}</span>'
    )
    args_rows = "".join(
        f"<tr><td style='color:#00f0ff;padding:3px 10px 3px 0;'><code>{_e(k)}</code></td>"
        f"<td style='padding:3px 0;color:#d8e4f0;'>{_e(v)}</td></tr>"
        for k, v in tool.args_explained.items()
    )
    errors = "".join(f"<li>{_e(e)}</li>" for e in tool.common_errors)
    next_steps = "".join(f"<li>{_e(s)}</li>" for s in tool.next_steps)
    alternatives = ", ".join(tool.alternatives) if tool.alternatives else "—"

    return f"""
    <h2 style="color:#00f0ff;margin-bottom:0;">{_e(tool.name)}</h2>
    <p style="color:#7d8fa8;margin-top:2px;">{_e(tool.category)} · {install_line}</p>
    <p>{_e(tool.description)}</p>
    <p><b style="color:#ff2bd6;">When to use it</b><br>{_e(tool.when_to_use)}</p>
    <p><b style="color:#ff2bd6;">Risk level</b><br>{_e(tool.risk_label())}</p>
    <p><b style="color:#ff2bd6;">Command</b></p>
    <pre style="background:rgba(0,0,0,0.35);padding:10px;border-radius:8px;
                border:1px solid rgba(0,240,255,0.2);color:#7effc0;">{_e(tool.command_template)}</pre>
    <table>{args_rows}</table>
    <p><b style="color:#ff2bd6;">Example</b><br><code>{_e(tool.example)}</code></p>
    <p><b style="color:#ff2bd6;">Expected output</b><br>{_e(tool.expected_output)}</p>
    {"<p><b style='color:#ff2bd6;'>Common errors</b><ul>" + errors + "</ul></p>" if errors else ""}
    {"<p><b style='color:#ff2bd6;'>Next steps</b><ul>" + next_steps + "</ul></p>" if next_steps else ""}
    <p style="color:#7d8fa8;">Alternatives: {_e(alternatives)}</p>
    <p style="color:#7d8fa8;"><i>{_e(guardrails.DISCLAIMER)}</i></p>
    """


class ToolDetailPanel(QTextBrowser):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setOpenLinks(False)
        self.setOpenExternalLinks(False)
        self.show_placeholder()

    def show_placeholder(self) -> None:
        self.setHtml(
            '<p style="color:#45526b;">Select a tool from the list, or type an objective above '
            "and press Enter to get a recommendation.</p>"
        )

    def show_tool(self, tool: ToolInfo) -> None:
        self.setHtml(render_tool_html(tool))


# ----------------------------------------------------------------------
# Safe Markdown rendering for model/refusal text
# ----------------------------------------------------------------------
# Raw HTML is disabled, links/images were already neutralized by
# guardrails.clean_model_output, and any <a>/<img> that still slips
# through is stripped here too. The view never opens links.
_MD = MarkdownIt("commonmark", {"html": False, "linkify": False}).enable("table")
_ANCHOR_IMG = re.compile(r"</?a\b[^>]*>|<img\b[^>]*>", re.I)

ANSWER_CSS = (
    "p, li {color:#d8e4f0;} h1,h2,h3,h4 {color:#00f0ff;} strong {color:#ff2bd6;} "
    "pre {background-color:#05070c; color:#7effc0; padding:8px; font-family:monospace;} "
    "code {color:#7effc0; font-family:monospace;} blockquote {color:#f5c542;} "
    "table {border-collapse:collapse;} td, th {padding:3px 8px;}"
)


def markdown_to_html(markdown: str) -> str:
    return _ANCHOR_IMG.sub("", _MD.render(markdown))


class AnswerView(QTextBrowser):
    """Read-only transcript. Never follows links, never loads images or other resources."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setOpenLinks(False)
        self.setOpenExternalLinks(False)
        self.document().setDefaultStyleSheet(ANSWER_CSS)
        self.show_placeholder()

    def show_placeholder(self) -> None:
        self.setHtml(
            '<p style="color:#45526b;">Ask a question above in plain English, for example '
            "<i>how do I find open ports on my lab network?</i> HACKiT explains the steps and commands; "
            "you run them yourself.</p>"
        )

    def show_turns(self, turns: list[tuple[str, str]]) -> None:
        """turns: (user_text, answer_markdown). The user's text is HTML-escaped, never parsed."""
        parts = []
        for question, answer_md in turns:
            parts.append(f'<p style="color:#ff2bd6;"><b>You:</b> {html.escape(question)}</p>')
            parts.append(markdown_to_html(guardrails.with_disclaimer(answer_md)))
            parts.append("<hr>")
        self.setHtml("".join(parts))
        bar = self.verticalScrollBar()
        bar.setValue(bar.maximum())


# ----------------------------------------------------------------------
# Background work (network calls and the system scan must not freeze the UI)
# ----------------------------------------------------------------------
class _Signals(QObject):
    done = pyqtSignal(object, object)  # (result, error)


class _Task(QRunnable):
    def __init__(self, fn: Callable[[], Any], signals: _Signals) -> None:
        super().__init__()
        self._fn, self._signals = fn, signals

    def run(self) -> None:
        try:
            self._signals.done.emit(self._fn(), None)
        except Exception as e:  # noqa: BLE001 — surfaced to the UI thread, never swallowed silently
            self._signals.done.emit(None, e)


_live_signals: set[_Signals] = set()


def run_async(fn: Callable[[], Any], callback: Callable[[Any, Exception | None], None]) -> None:
    """Runs `fn` on a worker thread and calls `callback(result, error)` on the UI thread."""
    signals = _Signals()
    _live_signals.add(signals)  # keep alive until the task reports back

    def _finish(result: Any, error: Any) -> None:
        _live_signals.discard(signals)
        callback(result, error)

    signals.done.connect(_finish)
    QThreadPool.globalInstance().start(_Task(fn, signals))


# ----------------------------------------------------------------------
# Dialogs
# ----------------------------------------------------------------------
def warn(parent: QWidget | None, title: str, text: str) -> None:
    """Warning box that always renders `text` as plain text (QMessageBox's default auto-detects HTML)."""
    box = QMessageBox(QMessageBox.Icon.Warning, title, text, QMessageBox.StandardButton.Ok, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.exec()


class AuthorizationDialog(QDialog):
    """Session-level acknowledgment before high-risk guidance — mirrors hackit.safety's terminal flow."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Authorization check")
        self.setMinimumWidth(480)
        layout = QVBoxLayout(self)

        notice = QLabel(SCOPE_NOTICE)
        notice.setWordWrap(True)
        notice.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(notice)

        self.scope_input = QLineEdit()
        self.scope_input.setMaxLength(200)
        self.scope_input.setPlaceholderText("Describe your authorized scope, e.g. 'my home lab' or 'HackTheBox'")
        form = QFormLayout()
        form.addRow("Scope:", self.scope_input)
        layout.addLayout(form)

        self.confirm_box = QCheckBox("I will only use this on systems I own or am authorized to test.")
        layout.addWidget(self.confirm_box)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        if not self.confirm_box.isChecked():
            warn(self, "Confirmation required", "Please check the box to continue.")
            return
        acknowledge(self.scope_text())
        self.accept()

    def scope_text(self) -> str:
        return self.scope_input.text().strip() or "unspecified"


def ensure_acknowledged(parent: QWidget | None) -> bool:
    """Shows the authorization dialog once per session. Returns True if acknowledged."""
    if current_scope().acknowledged:
        return True
    return AuthorizationDialog(parent).exec() == QDialog.DialogCode.Accepted


class CommandBuilderDialog(QDialog):
    """
    Fills in <placeholders> for a tool's command template and shows the
    final command so the USER can copy it and run it themselves.
    HACKiT never executes it.
    """

    def __init__(self, tool: ToolInfo, parent: QWidget | None = None):
        super().__init__(parent)
        self.tool = tool
        self.setWindowTitle(f"Build command: {tool.name}")
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)

        risk_label = QLabel(f"Risk: {tool.risk_label()}")
        risk_label.setTextFormat(Qt.TextFormat.PlainText)
        risk_label.setObjectName(RISK_OBJECT_NAMES[tool.risk])
        layout.addWidget(risk_label)

        self.placeholders = list(dict.fromkeys(PLACEHOLDER_RE.findall(tool.command_template)))
        self.inputs: dict[str, QLineEdit] = {}
        form = QFormLayout()
        for ph in self.placeholders:
            edit = QLineEdit()
            edit.setMaxLength(500)
            hint = tool.args_explained.get(f"<{ph}>", "")
            if hint:
                edit.setPlaceholderText(hint)
            form.addRow(f"{ph}:", edit)
            self.inputs[ph] = edit
        layout.addLayout(form)

        self.preview = QLabel(tool.command_template)
        self.preview.setWordWrap(True)
        # Force plain-text rendering: QLabel auto-detects HTML-ish content by
        # default, so a value containing '<'/'>' could otherwise be shown as markup.
        self.preview.setTextFormat(Qt.TextFormat.PlainText)
        self.preview.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.preview.setStyleSheet(
            "background: rgba(0,0,0,0.35); border: 1px solid rgba(0,240,255,0.2); "
            "border-radius: 8px; padding: 10px; color: #7effc0; font-family: monospace;"
        )
        layout.addWidget(self.preview)

        self.warning_label = QLabel("")
        self.warning_label.setWordWrap(True)
        self.warning_label.setTextFormat(Qt.TextFormat.PlainText)
        self.warning_label.setStyleSheet("color: #f5c542;")
        layout.addWidget(self.warning_label)
        for edit in self.inputs.values():
            edit.textChanged.connect(self._update_preview)

        note = QLabel(
            "HACKiT never runs commands. Copy this one, read it, and run it yourself in your terminal"
            + (" — and only against systems you own or are authorized to test." if tool.requires_target_auth else ".")
        )
        note.setWordWrap(True)
        note.setTextFormat(Qt.TextFormat.PlainText)
        note.setStyleSheet("color:#7d8fa8;")
        layout.addWidget(note)

        row = QHBoxLayout()
        copy_btn = QPushButton("Copy command")
        copy_btn.clicked.connect(self._copy)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        row.addStretch()
        row.addWidget(copy_btn)
        row.addWidget(close_btn)
        layout.addLayout(row)

    def _update_preview(self) -> None:
        warnings: list[str] = []
        for ph, edit in self.inputs.items():
            for warning in (flag_injection_warning(ph, edit.text()), shell_warning(ph, edit.text())):
                if warning:
                    warnings.append(warning)
        self.preview.setText(self.final_command(placeholders_left=True))
        self.warning_label.setText(("⚠ " + "  |  ".join(warnings)) if warnings else "")

    def _copy(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self.final_command())

    def final_command(self, placeholders_left: bool = False) -> str:
        values = {ph: edit.text() for ph, edit in self.inputs.items()}
        return render_command(self.tool.command_template, values, keep_missing=placeholders_left)


class SettingsDialog(QDialog):
    """Choose the AI provider, enter a key (session-only by default), pick a model, test the connection."""

    HELP = {
        "ollama": (
            "Setup: install Ollama (ollama.com/download), start it (ollama serve), then download a model "
            "with: ollama pull <model>. Click 'Refresh models' to pick one. Everything stays on your computer."
        ),
        "anthropic": (
            "Create a key in the Anthropic Console (console.anthropic.com). Without 'Remember', the key "
            "stays in memory for this session only and is never written to disk."
        ),
        "openai": (
            "Works with OpenAI, OpenRouter, Groq, LM Studio and similar services. Enter the service's base "
            "URL, a key, and the exact model name from its documentation."
        ),
        "none": "AI is off: HACKiT answers from its built-in knowledge base.",
    }

    def __init__(self, cfg: HackitConfig, parent: QWidget | None = None):
        super().__init__(parent)
        self.cfg = cfg
        self.setWindowTitle("AI settings")
        self.setMinimumWidth(580)
        layout = QVBoxLayout(self)

        intro = QLabel(
            "HACKiT doesn't include an AI model. Use Ollama (free, runs on your computer) or your own API key. "
            "Without either, HACKiT answers from its built-in knowledge base."
        )
        intro.setWordWrap(True)
        intro.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(intro)

        top = QFormLayout()
        self.provider = QComboBox()
        for p in PROVIDERS:
            self.provider.addItem(PROVIDER_LABELS[p], p)
        self.provider.setCurrentIndex(max(0, PROVIDERS.index(cfg.ai_provider)))
        top.addRow("AI provider:", self.provider)
        layout.addLayout(top)

        self.stack = QStackedWidget()
        self._page_index: dict[str, int] = {}
        self.key_edits: dict[str, QLineEdit] = {}
        self.remember_boxes: dict[str, QCheckBox] = {}

        # --- Ollama page
        page, form = QWidget(), QFormLayout()
        self.ollama_host = QLineEdit(cfg.ollama_host or DEFAULT_OLLAMA_HOST)
        self.ollama_model = QComboBox()
        self.ollama_model.setEditable(True)
        self.ollama_model.setCurrentText(cfg.ollama_model)
        refresh = QPushButton("Refresh models")
        refresh.clicked.connect(self._refresh_models)
        model_row = QHBoxLayout()
        model_row.addWidget(self.ollama_model, stretch=1)
        model_row.addWidget(refresh)
        form.addRow("Ollama address:", self.ollama_host)
        form.addRow("Model:", model_row)
        page.setLayout(form)
        self._add_page("ollama", page)

        # --- keyed pages
        self.anthropic_model = QLineEdit(cfg.llm_model)
        self._add_page("anthropic", self._keyed_page("anthropic", [("Model:", self.anthropic_model)]))
        self.openai_base = QLineEdit(cfg.openai_base_url or DEFAULT_OPENAI_BASE_URL)
        self.openai_model = QLineEdit(cfg.openai_model)
        self._add_page("openai", self._keyed_page("openai", [("Base URL:", self.openai_base), ("Model:", self.openai_model)]))
        self._add_page("none", QWidget())
        layout.addWidget(self.stack)

        self.help_label = QLabel("")
        self.help_label.setWordWrap(True)
        self.help_label.setTextFormat(Qt.TextFormat.PlainText)
        self.help_label.setStyleSheet("color:#7d8fa8;")
        layout.addWidget(self.help_label)

        self.result_label = QLabel("")
        self.result_label.setWordWrap(True)
        self.result_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.result_label)

        row = QHBoxLayout()
        self.test_btn = QPushButton("Test connection")
        self.test_btn.clicked.connect(self._test)
        save_btn = QPushButton("Save")
        save_btn.clicked.connect(self._save)
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        row.addWidget(self.test_btn)
        row.addStretch()
        row.addWidget(save_btn)
        row.addWidget(cancel_btn)
        layout.addLayout(row)

        self.provider.currentIndexChanged.connect(self._on_provider_changed)
        self._on_provider_changed()

    # ----- layout helpers -----
    def _add_page(self, name: str, page: QWidget) -> None:
        self._page_index[name] = self.stack.addWidget(page)

    def _keyed_page(self, name: str, rows: list[tuple[str, QWidget]]) -> QWidget:
        page, form = QWidget(), QFormLayout()
        for label, widget in rows:
            form.addRow(label, widget)
        key = QLineEdit()
        key.setEchoMode(QLineEdit.EchoMode.Password)
        key.setMaxLength(512)
        src = key_source(self.cfg, name)
        key.setPlaceholderText(f"A key is already available (from {src}); leave blank to keep it" if src != "none" else "Paste your API key")
        remember = QCheckBox("Remember on this device (saved in plain text, readable only by you)")
        form.addRow("API key:", key)
        form.addRow("", remember)
        self.key_edits[name] = key
        self.remember_boxes[name] = remember
        page.setLayout(form)
        return page

    def _current(self) -> str:
        return str(self.provider.currentData())

    def _on_provider_changed(self) -> None:
        p = self._current()
        self.stack.setCurrentIndex(self._page_index[p])
        self.help_label.setText(self.HELP[p])
        self.result_label.setText("")

    # ----- actions -----
    def _refresh_models(self) -> None:
        self.result_label.setText("Looking for Ollama models...")
        host = self.ollama_host.text()

        def done(models: Any, err: Exception | None) -> None:
            if isinstance(err, LLMError):
                self.result_label.setText(str(err))
            elif err is not None or models is None:
                self.result_label.setText("Couldn't list models.")
            else:
                current = self.ollama_model.currentText()
                self.ollama_model.clear()
                self.ollama_model.addItems(models)
                self.ollama_model.setCurrentText(current or (models[0] if models else ""))
                self.result_label.setText(f"Found {len(models)} model(s)." if models else "No models yet. Run: ollama pull <model>")

        run_async(lambda: list_ollama_models(host), done)

    def _collect(self) -> HackitConfig:
        """Validates the form and returns a NEW config (the live one is only touched on Save)."""
        import dataclasses

        new = dataclasses.replace(self.cfg)
        p = self._current()
        new.ai_provider = p
        if p == "ollama":
            new.ollama_host = validate_base_url(self.ollama_host.text(), sends_api_key=False)
            text = self.ollama_model.currentText().strip()
            new.ollama_model = clean_model_name(text) if text else ""
        elif p == "anthropic":
            new.llm_model = clean_model_name(self.anthropic_model.text())
        elif p == "openai":
            new.openai_base_url = validate_base_url(self.openai_base.text(), sends_api_key=True)
            new.openai_model = clean_model_name(self.openai_model.text())
        return new

    def _typed_key(self, provider: str) -> str | None:
        edit = self.key_edits.get(provider)
        raw = edit.text().strip() if edit else ""
        return clean_api_key(raw) if raw else None

    def _test(self) -> None:
        try:
            candidate = self._collect()
            key = self._typed_key(candidate.ai_provider)
            if key:
                set_session_key(candidate.ai_provider, key)  # memory only
        except ConfigValueError as e:
            self.result_label.setText(str(e))
            return
        self.result_label.setText("Testing...")
        self.test_btn.setEnabled(False)

        def done(msg: Any, err: Exception | None) -> None:
            self.test_btn.setEnabled(True)
            if isinstance(err, LLMError):
                self.result_label.setText("✗ " + str(err))
            elif err is not None:
                self.result_label.setText("✗ Test failed.")
            else:
                self.result_label.setText("✓ " + str(msg))

        run_async(lambda: test_connection(candidate), done)

    def _save(self) -> None:
        try:
            new = self._collect()
            key = self._typed_key(new.ai_provider)
        except ConfigValueError as e:
            warn(self, "Check your settings", str(e))
            return
        p = new.ai_provider
        if key and p in self.key_edits:
            if self.remember_boxes[p].isChecked():
                if p == "anthropic":
                    new.anthropic_api_key = key
                else:
                    new.openai_api_key = key
            else:
                set_session_key(p, key)
        new.first_run_complete = True
        try:
            save_config(new)
        except OSError as e:
            warn(self, "Couldn't save", f"Settings could not be written ({type(e).__name__}).")
            return
        for name in new.__dataclass_fields__:
            setattr(self.cfg, name, getattr(new, name))
        self.accept()
