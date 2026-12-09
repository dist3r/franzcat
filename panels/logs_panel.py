import html
from datetime import datetime

from PyQt6.QtWidgets import (
    QFileDialog, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout
)

from services import message_log
from widgets.log_pane import LogPane

# The window is a view, the file is the record: keep the window light.
DISPLAY_MAX_ENTRIES = 5000     # oldest entries scroll out of the window
DISPLAY_MAX_CHARS   = 20000    # longer entries are cut in the window only


class LogsPanel(QGroupBox):
    """
    Records every message read or sent by the READ / SEND tabs into a log file.

    The panels announce messages through their ``message_logged`` signal;
    MainWindow connects them to :meth:`record`. While logging is stopped
    those messages are simply ignored.
    """

    def __init__(self):
        super().__init__("[ MESSAGE LOG ]")
        self._file = None          # open log file, or None while stopped
        self._path = None
        self._count = 0            # entries written to the current file
        self._build()
        self._update_state()

    def settings_widgets(self) -> dict:
        return {"folder": self.inp_folder}

    # ── UI ───────────────────────────────────────────────────

    def _build(self):
        vbox = QVBoxLayout(self)
        vbox.setSpacing(8)

        folder_row = QHBoxLayout()
        lbl_folder = QLabel("Log Folder")
        lbl_folder.setObjectName("lbl_key")
        self.inp_folder = QLineEdit()
        self.inp_folder.setPlaceholderText(
            "folder for log files  (file name is generated from the current time)"
        )
        self.btn_browse = QPushButton("BROWSE")
        self.btn_browse.setFixedWidth(80)
        folder_row.addWidget(lbl_folder)
        folder_row.addWidget(self.inp_folder, 1)
        folder_row.addWidget(self.btn_browse)
        vbox.addLayout(folder_row)

        btns = QHBoxLayout()
        self.btn_start = QPushButton("START")
        self.btn_start.setObjectName("btn_accent")
        self.btn_stop = QPushButton("STOP")
        self.btn_stop.setObjectName("btn_danger")
        self.btn_reset = QPushButton("RESET")
        self.btn_reset.setToolTip(
            "Clear the window and continue logging to a new file"
        )
        self.lbl_state = QLabel("")
        self.lbl_state.setObjectName("lbl_status_inf")
        btns.addWidget(self.btn_start)
        btns.addWidget(self.btn_stop)
        btns.addWidget(self.btn_reset)
        btns.addSpacing(12)
        btns.addWidget(self.lbl_state, 1)
        vbox.addLayout(btns)

        self.output = LogPane("// logged messages will appear here")
        self.output.document().setMaximumBlockCount(DISPLAY_MAX_ENTRIES)
        vbox.addWidget(self.output, 1)

        self.btn_browse.clicked.connect(self._on_browse)
        self.btn_start.clicked.connect(self.start_logging)
        self.btn_stop.clicked.connect(self.stop_logging)
        self.btn_reset.clicked.connect(self.reset)

    def _update_state(self):
        running = self._file is not None
        self.btn_start.setEnabled(not running)
        self.btn_stop.setEnabled(running)
        self.inp_folder.setEnabled(not running)
        self.btn_browse.setEnabled(not running)
        self.lbl_state.setToolTip(str(self._path) if self._path else "")
        if running:
            self.lbl_state.setText(f"logging to {self._path.name}  —  {self._count} entries")
        elif self._path is not None:
            self.lbl_state.setText(f"stopped  —  {self._path.name}  —  {self._count} entries")
        else:
            self.lbl_state.setText("not logging")

    # ── controls ─────────────────────────────────────────────

    def _on_browse(self):
        folder = QFileDialog.getExistingDirectory(
            self, "Select log folder", self.inp_folder.text().strip()
        )
        if folder:
            self.inp_folder.setText(folder)

    def start_logging(self) -> bool:
        """Open a new log file in the chosen folder. Returns True when logging."""
        if self._file is not None:
            return True
        folder = self.inp_folder.text().strip()
        if not folder:
            self._note("! log folder is required", "error")
            return False
        try:
            path, self._file = message_log.open_new_log(folder)
        except OSError as exc:
            self._note(f"! cannot create log file: {exc}", "error")
            return False
        self._path = path
        self._count = 0
        self._note(f"// logging to {path}", "warn")
        self._update_state()
        return True

    def stop_logging(self):
        """Close the log file; the window keeps its content."""
        if self._file is None:
            return
        self._close_file()
        self._note(
            f"// logging stopped  —  {self._count} entries written to {self._path}", "warn"
        )
        self._update_state()

    def reset(self):
        """Clear the window and log to a new file from now on."""
        self._close_file()
        self.output.clear_log()
        self._path = None
        self._count = 0
        self.start_logging()
        self._update_state()

    def _close_file(self):
        if self._file is None:
            return
        try:
            self._file.close()
        except OSError as exc:
            self._note(f"! error closing log file: {exc}", "error")
        self._file = None

    def _note(self, text: str, kind: str):
        """Status / error line in the window (escaped: paths and errors may contain markup)."""
        self.output.append_line(html.escape(text), kind)

    # ── recording ────────────────────────────────────────────

    def ensure_logging(self) -> bool:
        """
        Make sure logging is active so another feature's entries are captured.
        Starts a new log file when a folder is configured but logging is stopped.
        Returns True if logging is active afterwards.
        """
        if self._file is not None:
            return True
        if self.inp_folder.text().strip():
            return self.start_logging()
        return False

    def record(self, mode: str, broker: str, topic: str, content: str):
        """Write one message entry (no-op unless logging is started)."""
        if self._file is None:
            return
        line = message_log.format_entry(
            datetime.now().astimezone(), mode, message_log.hostnames(broker), topic, content
        )
        self._write(line, "ok" if mode == message_log.READ else "info")

    def record_event(self, level: str, source: str, text: str):
        """
        Write one action-event entry (no-op unless logging is started).
        Used by features such as the fuzzer to log actions through this module.
        """
        if self._file is None:
            return
        line = message_log.format_event(datetime.now().astimezone(), level, source, text)
        kind = {
            message_log.INFO: "muted",
            message_log.WARN: "warn",
            message_log.ERROR: "error",
        }.get(level, "data")
        self._write(line, kind)

    def _write(self, line: str, kind: str):
        try:
            self._file.write(line + "\n")
        except (OSError, ValueError) as exc:
            self._close_file()
            self._note(f"! write to {self._path} failed, logging stopped: {exc}", "error")
            self._update_state()
            return
        self._count += 1
        self.output.append_line(self._display(line), kind)
        self._update_state()

    @staticmethod
    def _display(line: str) -> str:
        """HTML-safe text for the window; message content must never be parsed as markup."""
        extra = len(line) - DISPLAY_MAX_CHARS
        if extra > 0:
            line = line[:DISPLAY_MAX_CHARS] + f" … [+{extra} chars, full entry in file]"
        return html.escape(line)
