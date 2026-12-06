from __future__ import annotations

import sys
from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from hackit import __version__, sysindex
from hackit.assistant import Answer, Assistant, Plan
from hackit.config import HackitConfig, ensure_dirs, load_config
from hackit.gui.widgets import (
    AnswerView,
    CommandBuilderDialog,
    SettingsDialog,
    ToolDetailPanel,
    ensure_acknowledged,
    run_async,
)
from hackit.guardrails import DISCLAIMER, MAX_QUERY_CHARS, extract_code_blocks
from hackit.knowledge import CATEGORY_LABELS, RiskLevel, ToolInfo
from hackit.knowledge.registry import ALL_TOOLS, list_category
from hackit.llm import describe
from hackit.system_check import is_installed, rank_by_installed

STYLE_PATH = Path(__file__).parent / "styles.qss"


def _needs_ack(tool: ToolInfo) -> bool:
    from hackit.guardrails import HIGH_RISK_CATEGORIES

    return tool.risk == RiskLevel.HIGH or tool.category in HIGH_RISK_CATEGORIES


class MainWindow(QMainWindow):
    def __init__(self, cfg: HackitConfig | None = None) -> None:
        super().__init__()
        self.setWindowTitle(f"HACKiT v{__version__}")
        self.resize(1240, 800)

        ensure_dirs()
        self.cfg = cfg or load_config()
        self.assistant = Assistant(self.cfg, sysindex.load_index())
        self._current_tools: list[ToolInfo] = []
        self._selected_tool: ToolInfo | None = None
        self._turns: list[tuple[str, str]] = []
        self._busy = False

        central = QWidget()
        central.setObjectName("centralWidget")
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._build_header())

        body = QSplitter(Qt.Orientation.Horizontal)
        body.setContentsMargins(14, 14, 14, 14)
        body.addWidget(self._build_sidebar())
        body.addWidget(self._build_main_panel())
        body.setStretchFactor(0, 0)
        body.setStretchFactor(1, 1)
        root.addWidget(body, stretch=1)

        footer = QLabel(DISCLAIMER)
        footer.setWordWrap(True)
        footer.setTextFormat(Qt.TextFormat.PlainText)
        footer.setStyleSheet("color:#7d8fa8; padding:6px 20px; font-size:11px;")
        root.addWidget(footer)

        self._populate_category_list()
        self._load_tools(ALL_TOOLS)
        self._refresh_status()

    # ---------------------------------------------------------------- UI
    def _build_header(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("headerBar")
        bar.setFixedHeight(64)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(20, 0, 20, 0)

        title_box = QVBoxLayout()
        title = QLabel("HACKiT")
        title.setObjectName("appTitle")
        subtitle = QLabel("Your AI teacher for Kali Linux. It explains; you run.")
        subtitle.setObjectName("appSubtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        layout.addLayout(title_box)
        layout.addStretch()

        self.search_box = QLineEdit()
        self.search_box.setMaxLength(MAX_QUERY_CHARS)
        self.search_box.setPlaceholderText("Ask in plain English, e.g. 'how do I find open ports on my lab network?'")
        self.search_box.setFixedWidth(460)
        self.search_box.returnPressed.connect(self._on_ask)
        layout.addWidget(self.search_box)

        self.ask_btn = QPushButton("Ask")
        self.ask_btn.clicked.connect(self._on_ask)
        layout.addWidget(self.ask_btn)

        self.new_btn = QPushButton("New chat")
        self.new_btn.clicked.connect(self._on_new_chat)
        layout.addWidget(self.new_btn)

        self.scan_btn = QPushButton("Scan system")
        self.scan_btn.setToolTip("Read-only scan of installed tools and man pages so answers can cover this machine")
        self.scan_btn.clicked.connect(self._on_scan)
        layout.addWidget(self.scan_btn)

        settings_btn = QPushButton("AI settings")
        settings_btn.clicked.connect(self._on_settings)
        layout.addWidget(settings_btn)
        return bar

    def _build_sidebar(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("panel")
        frame.setMaximumWidth(260)
        layout = QVBoxLayout(frame)

        label = QLabel("CATEGORIES")
        label.setProperty("class", "sectionLabel")
        label.setStyleSheet("color:#ff2bd6; font-weight:600; letter-spacing:1.5px; font-size:11px;")
        layout.addWidget(label)

        self.category_list = QListWidget()
        self.category_list.itemClicked.connect(self._on_category_selected)
        layout.addWidget(self.category_list)
        return frame

    def _build_main_panel(self) -> QWidget:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(14, 0, 0, 0)

        splitter = QSplitter(Qt.Orientation.Vertical)
        top_splitter = QSplitter(Qt.Orientation.Horizontal)

        self.tool_table = QTableWidget(0, 4)
        self.tool_table.setHorizontalHeaderLabels(["Tool", "Risk", "Installed", "Summary"])
        self.tool_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.tool_table.verticalHeader().setVisible(False)
        self.tool_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tool_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tool_table.setAlternatingRowColors(True)
        self.tool_table.itemSelectionChanged.connect(self._on_tool_selected)
        top_splitter.addWidget(self.tool_table)

        right_panel = QFrame()
        right_panel.setObjectName("panel")
        right_layout = QVBoxLayout(right_panel)
        self.detail_panel = ToolDetailPanel()
        right_layout.addWidget(self.detail_panel, stretch=1)

        self.build_button = QPushButton("Build command (to copy)")
        self.build_button.setEnabled(False)
        self.build_button.clicked.connect(self._on_build_clicked)
        right_layout.addWidget(self.build_button)

        top_splitter.addWidget(right_panel)
        top_splitter.setStretchFactor(0, 1)
        top_splitter.setStretchFactor(1, 1)
        splitter.addWidget(top_splitter)

        answer_frame = QFrame()
        answer_frame.setObjectName("panel")
        answer_layout = QVBoxLayout(answer_frame)
        head = QHBoxLayout()
        label = QLabel("ANSWER")
        label.setStyleSheet("color:#ff2bd6; font-weight:600; letter-spacing:1.5px; font-size:11px;")
        head.addWidget(label)
        head.addStretch()
        self.copy_cmds_btn = QPushButton("Copy commands")
        self.copy_cmds_btn.setToolTip("Copies the command blocks from the latest answer so you can paste them into your terminal")
        self.copy_cmds_btn.clicked.connect(self._on_copy_commands)
        self.copy_cmds_btn.setEnabled(False)
        head.addWidget(self.copy_cmds_btn)
        answer_layout.addLayout(head)
        self.answer_view = AnswerView()
        answer_layout.addWidget(self.answer_view)
        splitter.addWidget(answer_frame)

        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        layout.addWidget(splitter)
        return container

    # ------------------------------------------------------------- data
    def _populate_category_list(self) -> None:
        self.category_list.clear()
        all_item = QListWidgetItem("All tools")
        all_item.setData(Qt.ItemDataRole.UserRole, None)
        self.category_list.addItem(all_item)
        for key, label in CATEGORY_LABELS.items():
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, key)
            self.category_list.addItem(item)
        self.category_list.setCurrentRow(0)

    def _load_tools(self, tools: list[ToolInfo]) -> None:
        self._current_tools = rank_by_installed(tools)
        self.tool_table.setRowCount(len(self._current_tools))
        for row, tool in enumerate(self._current_tools):
            self.tool_table.setItem(row, 0, QTableWidgetItem(tool.name))
            self.tool_table.setItem(row, 1, QTableWidgetItem(tool.risk.value))
            self.tool_table.setItem(row, 2, QTableWidgetItem("yes" if is_installed(tool) else "no"))
            self.tool_table.setItem(row, 3, QTableWidgetItem(tool.summary))

    def _refresh_status(self, extra: str = "") -> None:
        idx = self.assistant.index
        scan = sysindex.summarize(idx) if idx else "no system scan yet (click 'Scan system')"
        msg = f"AI: {describe(self.cfg)}   |   {scan}"
        self.statusBar().showMessage(f"{msg}   |   {extra}" if extra else msg)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for w in (self.ask_btn, self.new_btn, self.scan_btn):
            w.setEnabled(not busy)

    # ---------------------------------------------------------- handlers
    def _on_category_selected(self, item: QListWidgetItem) -> None:
        key = item.data(Qt.ItemDataRole.UserRole)
        tools = list_category(key) if key else ALL_TOOLS
        self._load_tools(tools)
        self._refresh_status(f"showing {len(tools)} tools" + (f" in {item.text()}" if key else ""))

    def _on_tool_selected(self) -> None:
        rows = self.tool_table.selectionModel().selectedRows()
        if not rows:
            self.build_button.setEnabled(False)
            return
        tool = self._current_tools[rows[0].row()]
        if _needs_ack(tool) and not ensure_acknowledged(self):
            self.detail_panel.setHtml(
                "<p style='color:#f5c542;'>I'll hold off on explaining this one until you confirm you'll only "
                "use it on systems you own or are authorized to test. Click it again when you're ready.</p>"
            )
            self.build_button.setEnabled(False)
            self._selected_tool = None
            self.tool_table.clearSelection()
            return
        self.detail_panel.show_tool(tool)
        self.build_button.setEnabled(True)
        self._selected_tool = tool

    def _on_ask(self) -> None:
        if self._busy:
            return
        query = self.search_box.text().strip()
        if not query:
            return
        plan = self.assistant.prepare(query)
        self.search_box.clear()

        if plan.refusal:
            self._add_turn(query if plan.refusal_kind != "secret" else "[hidden: looks like a secret]", plan.refusal)
            return
        if plan.needs_ack and not ensure_acknowledged(self):
            self._add_turn(query, "I'll hold off on that topic until you confirm you'll only use it on systems you own or are authorized to test. Other questions are fine.")
            return

        self._set_busy(True)
        self._refresh_status("thinking..." if plan.use_ai else "looking that up...")
        run_async(lambda: self.assistant.generate(plan), lambda ans, err: self._on_answer(plan, ans, err))

    def _on_answer(self, plan: Plan, answer: Answer | None, error: Exception | None) -> None:
        self._set_busy(False)
        self._refresh_status()
        if error is not None or answer is None:
            self._add_turn(plan.query, f"Something went wrong ({type(error).__name__ if error else 'unknown'}). Nothing was run. Please try again.")
            return

        if answer.kind == "ai":
            if answer.high_risk_output and not plan.needs_ack and not ensure_acknowledged(self):
                self.assistant.discard_last_turn()
                self._add_turn(plan.query, "I'll hold off on that topic until you confirm you'll only use it on systems you own or are authorized to test. Other questions are fine.")
                return
            self._add_turn(plan.query, answer.markdown)
            if plan.result and plan.result.candidates:
                self._load_tools(plan.result.candidates)
            return

        # Knowledge-base answer (AI off, locked, or it failed)
        result = answer.result
        notes: list[str] = []
        if answer.error:
            notes.append(f"> {answer.error}")
        elif not plan.use_ai:
            notes.append("> AI is off, so this answer comes from the built-in knowledge base. Open **AI settings** to turn on step-by-step AI answers.")
        if result and result.candidates:
            top = result.candidates[0]
            notes.append(f"Best match: **{top.name}** ({result.category_label or 'General'}). Its full details, command and flag explanations are in the panel above.")
            self._load_tools(result.candidates)
            self.tool_table.selectRow(0)
        else:
            notes.append("I couldn't confidently match that to a tool. Try browsing a category on the left, or rephrase.")
        self._add_turn(plan.query, "\n\n".join(notes))

    def _add_turn(self, question: str, answer_md: str) -> None:
        self._turns.append((question, answer_md))
        del self._turns[:-30]
        self.answer_view.show_turns(self._turns)
        self.copy_cmds_btn.setEnabled(bool(extract_code_blocks(answer_md)))

    def _on_copy_commands(self) -> None:
        if not self._turns:
            return
        blocks = extract_code_blocks(self._turns[-1][1])
        clipboard = QApplication.clipboard()
        if blocks and clipboard is not None:
            clipboard.setText("\n".join(blocks))
            self._refresh_status("commands copied to clipboard. Paste them into your own terminal")

    def _on_new_chat(self) -> None:
        if self._busy:
            return
        self.assistant.reset()
        self._turns.clear()
        self.answer_view.show_placeholder()
        self.copy_cmds_btn.setEnabled(False)

    def _on_scan(self) -> None:
        if self._busy:
            return
        self._set_busy(True)
        self._refresh_status("scanning (read-only)...")

        def work() -> sysindex.SystemIndex:
            index = sysindex.build_index()
            if index.entries:
                sysindex.save_index(index)
            return index

        def done(index, err) -> None:
            self._set_busy(False)
            if err is not None or index is None or not index.entries:
                self._refresh_status("scan found nothing to index (is this a Debian/Kali system?)")
                return
            self.assistant.index = index
            self._refresh_status("scan complete")

        run_async(work, done)

    def _on_settings(self) -> None:
        if SettingsDialog(self.cfg, self).exec():
            self.assistant.cfg = self.cfg
            self._refresh_status("settings saved")

    def _on_build_clicked(self) -> None:
        tool = self._selected_tool
        if tool is None:
            return
        if _needs_ack(tool) and not ensure_acknowledged(self):
            return
        CommandBuilderDialog(tool, self).exec()


def launch() -> None:
    app = QApplication.instance() or QApplication(sys.argv)
    try:
        app.setStyleSheet(STYLE_PATH.read_text())
    except OSError:
        pass
    window = MainWindow()
    window.show()
    app.exec()


if __name__ == "__main__":
    launch()
