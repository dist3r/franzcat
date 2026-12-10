import json
import time

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QGroupBox,
    QHBoxLayout, QLabel, QLineEdit, QPushButton, QSpinBox, QTextEdit, QVBoxLayout,
)

from services import fuzzer as F
from services import message_log as ML
from widgets.kafka_broker_bar import KafkaBrokerBar
from workers.fuzz_worker import FuzzWorker

_LOG_SOURCE = "fuzzer"

# labels shown in the mode / strategy combos → internal constants
_MODES = {
    "Fuzz all fields": F.MODE_ALL,
    "Fuzz marked fields only": F.MODE_MARKED,
}
_STRATEGIES = {
    "Same payload in all fields": F.STRATEGY_SAME,
    "Sequential across fields": F.STRATEGY_SEQUENTIAL,
    "Random per field": F.STRATEGY_RANDOM,
    "Sequential, one field at a time": F.STRATEGY_ONE_SEQUENTIAL,
    "Random, one field at a time": F.STRATEGY_ONE_RANDOM,
}


class PasteSchemaDialog(QDialog):
    """Small dialog to paste a raw Avro schema; returns the parsed schema dict."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Use a different schema")
        self.resize(560, 420)
        self.schema = None

        vbox = QVBoxLayout(self)
        vbox.addWidget(QLabel("Paste an Avro schema (JSON). A sample message is generated from it."))
        self.edit = QTextEdit()
        self.edit.setFont(QFont("Courier New", 11))
        self.edit.setPlaceholderText('{\n  "type": "record",\n  "name": "Example",\n  "fields": []\n}')
        vbox.addWidget(self.edit, 1)

        self.err = QLabel("")
        self.err.setObjectName("lbl_status_err")
        self.err.setWordWrap(True)
        vbox.addWidget(self.err)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_ok)
        buttons.rejected.connect(self.reject)
        vbox.addWidget(buttons)

    def _on_ok(self):
        text = self.edit.toPlainText().strip()
        if not text:
            self.err.setText("schema is empty")
            return
        try:
            self.schema = json.loads(text)
        except json.JSONDecodeError as exc:
            self.err.setText(f"invalid JSON: {exc}")
            return
        self.accept()


class FuzzerPanel(QGroupBox):
    """
    Field fuzzer: builds a baseline sample from an Avro schema (reusing the
    Randomizer), lets the user mark fields and supply payloads, and sends a
    stream of fuzzed messages. All actions are logged through the LOGS tab.
    """

    def __init__(self):
        super().__init__("[ FIELD FUZZER ]")
        self._schema_panel = None
        self._rand_panel = None
        self._cert_panel = None
        self._logs_panel = None

        self._schema = None          # underlying Avro schema (never shown in the UI)
        self._schema_source = ""     # "fetched" / "pasted"
        self._worker = None
        self._run_start = 0.0
        self._final_elapsed = 0.0
        self._state = "Idle"
        self._last_error = ""
        self._sent = 0
        self._errors = 0
        self._attempted = 0
        self._bypasses = 0
        self._max_messages = None
        self._planned_total = None    # messages this run will send (= payload lines, capped by max)

        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(500)
        self._elapsed_timer.timeout.connect(self._refresh_status)

        self._build()
        self._refresh_status()

    # ── dependency injection (from MainWindow) ───────────────

    def set_schema_panel(self, p): self._schema_panel = p
    def set_rand_panel(self, p):   self._rand_panel = p
    def set_cert_panel(self, p):   self._cert_panel = p
    def set_logs_panel(self, p):   self._logs_panel = p

    def settings_widgets(self) -> dict:
        return {
            **{f"bar_{k}": w for k, w in self.broker_bar.settings_widgets().items()},
            "mode":        self.cmb_mode,
            "strategy":    self.cmb_strategy,
            "payload":     self.inp_payload,
            "delay":       self.inp_delay,
            "limit_on":    self.chk_limit,
            "limit_n":     self.inp_limit,
        }

    # ── UI ───────────────────────────────────────────────────

    def _build(self):
        vbox = QVBoxLayout(self)
        vbox.setSpacing(8)

        self.broker_bar = KafkaBrokerBar()
        vbox.addWidget(self.broker_bar)

        # schema source row
        src_row = QHBoxLayout()
        self.btn_from_schema = QPushButton("LOAD FROM SCHEMA TAB")
        self.btn_from_schema.setObjectName("btn_accent")
        self.btn_paste = QPushButton("PASTE SCHEMA…")
        self.lbl_schema = QLabel("no schema loaded")
        self.lbl_schema.setObjectName("lbl_status_inf")
        src_row.addWidget(self.btn_from_schema)
        src_row.addWidget(self.btn_paste)
        src_row.addSpacing(12)
        src_row.addWidget(self.lbl_schema, 1)
        vbox.addLayout(src_row)

        self.lbl_editor = QLabel(
            f"Sample message — edit values; set a field's value to  {F.MARKER}  to mark it for fuzzing"
        )
        self.lbl_editor.setObjectName("lbl_key")
        vbox.addWidget(self.lbl_editor)

        self.editor = QTextEdit()
        self.editor.setFont(QFont("Courier New", 11))
        self.editor.setPlaceholderText(
            "// load a schema above to generate an editable sample message here"
        )
        self.editor.setMinimumHeight(140)
        vbox.addWidget(self.editor, 1)

        # mode + strategy
        opts = QHBoxLayout()
        lbl_mode = QLabel("Target")
        lbl_mode.setObjectName("lbl_key")
        self.cmb_mode = QComboBox()
        self.cmb_mode.addItems(list(_MODES))
        lbl_strat = QLabel("Strategy")
        lbl_strat.setObjectName("lbl_key")
        self.cmb_strategy = QComboBox()
        self.cmb_strategy.addItems(list(_STRATEGIES))
        opts.addWidget(lbl_mode)
        opts.addWidget(self.cmb_mode)
        opts.addSpacing(16)
        opts.addWidget(lbl_strat)
        opts.addWidget(self.cmb_strategy)
        opts.addStretch()
        vbox.addLayout(opts)

        # payload file
        pay_row = QHBoxLayout()
        lbl_pay = QLabel("Payload File")
        lbl_pay.setObjectName("lbl_key")
        self.inp_payload = QLineEdit()
        self.inp_payload.setPlaceholderText("path to a text file — one payload per line")
        self.btn_browse = QPushButton("BROWSE")
        self.btn_browse.setFixedWidth(80)
        pay_row.addWidget(lbl_pay)
        pay_row.addWidget(self.inp_payload, 1)
        pay_row.addWidget(self.btn_browse)
        vbox.addLayout(pay_row)

        # run controls
        run_row = QHBoxLayout()
        lbl_delay = QLabel("Delay (ms)")
        lbl_delay.setObjectName("lbl_key")
        self.inp_delay = QSpinBox()
        self.inp_delay.setRange(0, 600000)
        self.inp_delay.setValue(500)
        self.inp_delay.setFixedWidth(90)
        self.chk_limit = QCheckBox("Max messages")
        self.inp_limit = QSpinBox()
        self.inp_limit.setRange(1, 10000000)
        self.inp_limit.setValue(100)
        self.inp_limit.setFixedWidth(100)
        self.inp_limit.setEnabled(False)
        self.chk_limit.toggled.connect(self.inp_limit.setEnabled)
        run_row.addWidget(lbl_delay)
        run_row.addWidget(self.inp_delay)
        run_row.addSpacing(16)
        run_row.addWidget(self.chk_limit)
        run_row.addWidget(self.inp_limit)
        run_row.addStretch()
        vbox.addLayout(run_row)

        btn_row = QHBoxLayout()
        self.btn_start = QPushButton("START FUZZING")
        self.btn_start.setObjectName("btn_accent")
        self.btn_stop = QPushButton("STOP FUZZING")
        self.btn_stop.setObjectName("btn_danger")
        self.btn_stop.setEnabled(False)
        btn_row.addWidget(self.btn_start)
        btn_row.addWidget(self.btn_stop)
        btn_row.addStretch()
        vbox.addLayout(btn_row)

        # status indicator
        self.lbl_status = QLabel("")
        self.lbl_status.setObjectName("lbl_status_inf")
        vbox.addWidget(self.lbl_status)

        self.lbl_notice = QLabel("")
        self.lbl_notice.setObjectName("lbl_status_err")
        self.lbl_notice.setWordWrap(True)
        vbox.addWidget(self.lbl_notice)

        # wire
        self.btn_from_schema.clicked.connect(self._on_load_from_schema)
        self.btn_paste.clicked.connect(self._on_paste_schema)
        self.btn_browse.clicked.connect(self._on_browse)
        self.btn_start.clicked.connect(self._on_start)
        self.btn_stop.clicked.connect(self._on_stop)

    # ── logging helper ───────────────────────────────────────

    def _event(self, level: str, text: str):
        if self._logs_panel is not None:
            self._logs_panel.record_event(level, _LOG_SOURCE, text)

    def _notice(self, text: str):
        self.lbl_notice.setText(text)

    # ── schema loading (reuses Randomizer's generation) ──────

    def _apply_schema(self, schema, source: str):
        if self._rand_panel is None:
            self._notice("randomizer not connected — cannot generate a sample")
            return
        try:
            sample = self._rand_panel.generate_sample(schema)
        except Exception as exc:
            self._notice(f"could not build a sample from this schema: {exc}")
            self._event(ML.ERROR, f"sample generation failed ({source}): {exc}")
            return
        self._schema = schema
        self._schema_source = source
        self.editor.setPlainText(json.dumps(sample, indent=2, ensure_ascii=False))
        name = schema.get("name") if isinstance(schema, dict) else None
        self.lbl_schema.setText(f"schema loaded ({source}){f'  —  {name}' if name else ''}")
        self._notice("")
        self._event(ML.INFO, f"schema obtained ({source}){f' name={name}' if name else ''}; sample generated")

    def _on_load_from_schema(self):
        if self._schema_panel is None:
            self._notice("schema panel not connected")
            return
        schema = self._schema_panel.get_loaded_schema()
        if schema is None:
            self._notice("no schema loaded — fetch one in the SCHEMA tab first, or paste a schema")
            return
        self._apply_schema(schema, "fetched")

    def _on_paste_schema(self):
        dlg = PasteSchemaDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.schema is not None:
            self._apply_schema(dlg.schema, "pasted")

    def _on_browse(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select payload file", "", "Text Files (*.txt);;All Files (*)"
        )
        if path:
            self.inp_payload.setText(path)

    # ── validation + start ───────────────────────────────────

    def _validate(self):
        """Run every pre-flight check (section 8). Returns (ok, parsed_sample, targets, payloads)."""
        problems = []

        broker = self.broker_bar.inp_broker.text().strip()
        topic = self.broker_bar.inp_topic.text().strip()
        if not broker or not topic:
            problems.append("broker and topic are required")

        if self._schema is None:
            problems.append("no schema loaded — load from the SCHEMA tab or paste one")

        parsed = None
        text = self.editor.toPlainText().strip()
        if not text:
            problems.append("sample message is empty")
        else:
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                problems.append(f"sample message is not valid JSON: {exc}")

        targets = []
        if parsed is not None and self._schema is not None:
            struct_errors = F.validate_structure(self._schema, parsed)
            if struct_errors:
                problems.append(
                    "sample no longer matches the schema structure: "
                    + "; ".join(struct_errors[:5])
                    + (" …" if len(struct_errors) > 5 else "")
                )
            else:
                mode = _MODES[self.cmb_mode.currentText()]
                targets = F.collect_targets(self._schema, parsed, mode)
                if mode == F.MODE_MARKED and not targets:
                    problems.append(
                        f"'marked fields only' is selected but no field contains the marker {F.MARKER}"
                    )
                elif not targets:
                    problems.append("no fuzzable fields found in the sample message")

        payloads = None
        path = self.inp_payload.text().strip()
        if not path:
            problems.append("payload file path is required")
        else:
            try:
                payloads = F.load_payloads(path)
            except (OSError, ValueError) as exc:
                problems.append(str(exc))

        if self.inp_delay.value() < 0:
            problems.append("delay must be a non-negative number")

        if problems:
            return False, problems, None, None, None
        return True, [], parsed, targets, payloads

    def _on_start(self):
        if self._worker is not None and self._worker.isRunning():
            return

        ok, problems, parsed, targets, payloads = self._validate()
        if not ok:
            self._notice("cannot start:  " + "   •  ".join(problems))
            self._event(ML.ERROR, "start blocked: " + "; ".join(problems))
            return
        self._notice("")

        mode = _MODES[self.cmb_mode.currentText()]
        strategy = _STRATEGIES[self.cmb_strategy.currentText()]

        # The marker only picks the scope. Fuzz a valid, marker-free baseline so
        # fields held constant carry real values — exactly like "fuzz all fields".
        # (targets were already collected from the marked sample above.)
        baseline = parsed
        if self._rand_panel is not None:
            try:
                baseline = F.fill_markers(self._schema, parsed, self._rand_panel.generate_sample)
            except Exception as exc:
                self._notice(f"could not prepare the fuzzing baseline: {exc}")
                self._event(ML.ERROR, f"start blocked: baseline preparation failed: {exc}")
                return

        broker = self.broker_bar.inp_broker.text().strip()
        topic = self.broker_bar.inp_topic.text().strip()
        delay = self.inp_delay.value()
        max_messages = self.inp_limit.value() if self.chk_limit.isChecked() else None

        schema_id = 0
        if self._schema_source == "fetched" and self._schema_panel is not None:
            schema_id = self._schema_panel.inp_schema_id.value()

        tls_cfg = None
        if self._cert_panel is not None:
            tls_cfg = self._cert_panel.get_tls_config().get("broker")

        # make sure logging captures this run (starts a file if a folder is set)
        logging_on = bool(self._logs_panel and self._logs_panel.ensure_logging())

        target_paths = [F.render_path(t.path) for t in targets]
        if mode == F.MODE_MARKED:
            self._event(ML.INFO, f"marker scan found {len(targets)} field(s): {target_paths}")
        self._event(
            ML.INFO,
            f"run started: mode={mode} strategy={strategy} delay={delay}ms "
            f"max={max_messages if max_messages else 'none'} "
            f"payload_file={self.inp_payload.text().strip()} lines={len(payloads)} "
            f"fields={len(targets)} broker={broker} topic={topic} wire_schema={self._schema_source}"
        )
        if not logging_on:
            self._notice(
                "note: file logging is off — set a folder and START in the LOGS tab to record this run"
            )

        self._worker = FuzzWorker(
            schema=self._schema,
            schema_id=schema_id,
            baseline=baseline,
            targets=targets,
            payloads=payloads,
            strategy=strategy,
            delay_ms=delay,
            max_messages=max_messages,
            broker=broker,
            topic=topic,
            tls_cfg=tls_cfg,
        )
        self._worker.tick.connect(self._on_tick)
        self._worker.fatal.connect(self._on_fatal)
        self._worker.finished_run.connect(self._on_finished)

        self._state = "Running"
        self._last_error = ""
        self._sent = 0
        self._errors = 0
        self._attempted = 0
        self._bypasses = 0
        self._max_messages = max_messages
        # a full run gives every field every payload line once: that is one
        # message per line for the "per field" strategies, or one per line per
        # field for the "one field at a time" strategies; a max cap shortens it
        one_at_a_time = strategy in (F.STRATEGY_ONE_SEQUENTIAL, F.STRATEGY_ONE_RANDOM)
        full = len(payloads) * (len(targets) if one_at_a_time else 1)
        self._planned_total = full if max_messages is None else min(full, max_messages)
        self._run_start = time.monotonic()
        self._final_elapsed = 0.0
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self._set_inputs_enabled(False)
        self._elapsed_timer.start()
        self._refresh_status()
        self._worker.start()

    def _on_stop(self):
        if self._worker is not None and self._worker.isRunning():
            self._state = "Stopping"
            self.btn_stop.setEnabled(False)
            self._worker.stop()
            self._refresh_status()

    # ── worker signal handlers ───────────────────────────────

    def _on_tick(self, info: dict):
        self._sent = info["sent"]
        self._errors = info["errors"]
        self._attempted = info["seq"]
        self._bypasses += len(info["bypasses"])

        broker, topic = info["broker"], info["topic"]
        if self._logs_panel is not None:
            # the fuzzed message itself, in the message log alongside READ / WRITE
            self._logs_panel.record(ML.FUZZ, broker, topic, info["content"])

        # each coercion bypass is a warning
        for path, declared, raw in info["bypasses"]:
            self._event(
                ML.WARN,
                f"type-coercion bypass msg #{info['seq']} path={path} "
                f"declared_type={declared} raw_value={raw!r} (sent as-is)",
            )

        # the field→payload mapping and result
        result = "ok" if info["ok"] else f"error: {info['error']}"
        self._event(
            ML.INFO if info["ok"] else ML.ERROR,
            f"msg #{info['seq']} wire={info['wire']} result={result} "
            f"mapping={json.dumps(info['mapping'], ensure_ascii=False)}",
        )

        if not info["ok"]:
            self._last_error = info["error"]
        self._refresh_status()

    def _on_fatal(self, msg: str):
        self._state = "Error"
        self._last_error = msg
        if self._run_start:
            self._final_elapsed = time.monotonic() - self._run_start
        self._event(ML.ERROR, f"run error: {msg}")
        self._notice(f"fuzzing error: {msg}")
        self._refresh_status()

    def _on_finished(self, summary: dict):
        self._elapsed_timer.stop()
        if self._run_start:
            self._final_elapsed = time.monotonic() - self._run_start
        if self._state != "Error":
            self._state = {
                "completed": "Completed",
                "exhausted": "Completed",
                "stopped": "Stopped",
                "error": "Error",
            }.get(summary["reason"], "Stopped")
        self._sent = summary["sent"]
        self._errors = summary["errors"]
        self._attempted = summary["attempted"]
        self._event(
            ML.INFO,
            f"run {summary['reason']}: sent={summary['sent']} errors={summary['errors']} "
            f"bypasses={summary['bypasses']} attempted={summary['attempted']}",
        )
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self._set_inputs_enabled(True)
        self._worker = None
        self._refresh_status()

    # ── status indicator ─────────────────────────────────────

    def _set_inputs_enabled(self, enabled: bool):
        for w in (
            self.broker_bar, self.btn_from_schema, self.btn_paste, self.editor,
            self.cmb_mode, self.cmb_strategy, self.inp_payload, self.btn_browse,
            self.inp_delay, self.chk_limit,
        ):
            w.setEnabled(enabled)
        self.inp_limit.setEnabled(enabled and self.chk_limit.isChecked())

    def _refresh_status(self):
        count = f"{self._sent} / {self._planned_total}" if self._planned_total else f"{self._sent}"

        if self._state in ("Running", "Stopping"):
            elapsed = time.monotonic() - self._run_start
        else:
            elapsed = self._final_elapsed

        parts = [
            f"state: {self._state}",
            f"sent: {count}",
            f"elapsed: {elapsed:5.1f}s",
            f"errors: {self._errors}",
        ]
        self.lbl_status.setText("   |   ".join(parts))
        if self._last_error:
            self.lbl_status.setToolTip(f"last error: {self._last_error}")
        else:
            self.lbl_status.setToolTip("")

    # ── shutdown (called by MainWindow on close) ─────────────

    def shutdown(self):
        if self._worker is not None and self._worker.isRunning():
            self._worker.stop()
            self._worker.wait(6000)
