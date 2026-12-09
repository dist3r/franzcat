"""
Message log helpers: entry formatting and log-file handling (UI-free).

One entry per line, fields separated by " | ", content last:

    2026-12-04T10:15:32.123+01:00 | READ  | kafka1.example.com | my-topic | {"id":1}

Timestamps, hostnames and valid Kafka topic names contain neither whitespace
nor " | ", so a line splits with ``line.split(" | ", 4)``. Newlines inside the
content (and any other character that splits lines, such as U+2028) are written
as escape sequences (``\\n``, ``\\r``, ``\\u2028`` ...), so every entry stays on
exactly one line.
"""

import json
import re
from datetime import datetime
from pathlib import Path

READ = "READ"
WRITE = "WRITE"
FUZZ = "FUZZ"

# event log levels (used by the EVENT channel, e.g. the fuzzer's action log)
EVENT = "EVENT"
INFO = "INFO"
WARN = "WARN"
ERROR = "ERROR"

SEPARATOR = " | "
FILE_PREFIX = "franzcat"

# C0/C1 control characters other than tab, LF and CR
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

# every character str.splitlines() (and many editors) treat as a line break
_LINE_BREAKS = str.maketrans({
    "\r": "\\r",
    "\n": "\\n",
    **{c: f"\\u{ord(c):04x}" for c in "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"},
})


# ── field helpers ────────────────────────────────────────────

def hostnames(bootstrap: str) -> str:
    """Host part(s) of a ``host:port[,host:port...]`` broker string, ports removed."""
    hosts = []
    for part in bootstrap.split(","):
        part = part.strip()
        if "://" in part:                       # e.g. SSL://host:9093
            part = part.split("://", 1)[1]
        if not part:
            continue
        if part.startswith("["):                # [::1]:9092
            host = part[1:].split("]", 1)[0]
        elif part.count(":") == 1:              # host:9092
            host = part.split(":", 1)[0]
        else:                                   # bare host or bare IPv6
            host = part
        if host:
            hosts.append(host)
    return ",".join(hosts)


def one_line(text: str) -> str:
    """Escape CR / LF and other line-breaking characters so the text fits on one line."""
    return text.translate(_LINE_BREAKS)


def content_from_object(obj) -> str:
    """Compact JSON for an already-parsed payload (e.g. a decoded Avro record)."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str)


def content_from_bytes(raw: bytes | None) -> str:
    """
    Text for a raw payload: the UTF-8 text as-is (newlines escaped), or, for
    binary data, ``<binary N bytes> <hex>``. The text is deliberately not
    re-serialized, so malformed or unusual payloads are logged as they were.
    """
    if not raw:
        return "<empty>"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None or _CONTROL.search(text):
        return f"<binary {len(raw)} bytes> {raw.hex()}"
    return one_line(text)


def _safe(line: str) -> str:
    # lone surrogates (e.g. from a JSON "\\ud800" escape) cannot be encoded: make them visible
    return line.encode("utf-8", "backslashreplace").decode("utf-8")


def format_entry(when: datetime, mode: str, host: str, topic: str, content: str) -> str:
    """Build one message-log line (without the trailing newline)."""
    stamp = when.isoformat(timespec="milliseconds")
    line = SEPARATOR.join((stamp, f"{mode:<5}", host, topic, one_line(content)))
    return _safe(line)


def format_event(when: datetime, level: str, source: str, text: str) -> str:
    """
    Build one event-log line: ``timestamp | EVENT | <level> | <source> | <text>``.

    Shares the message log's one-line-per-entry, " | "-separated format; the
    literal ``EVENT`` in field 2 (where a message carries its mode) marks the
    line as an action event rather than a message.
    """
    stamp = when.isoformat(timespec="milliseconds")
    line = SEPARATOR.join((stamp, EVENT, f"{level:<5}", source, one_line(text)))
    return _safe(line)


# ── file handling ────────────────────────────────────────────

def open_new_log(folder: str, now: datetime | None = None):
    """
    Create a new log file ``franzcat-YYYYmmdd-HHMMSS.log`` in ``folder`` and
    return ``(path, file)``. The folder is created when missing. An existing
    file is never reused: on a name clash ``-1``, ``-2``, ... is appended.
    Raises OSError if the folder or file cannot be created.
    """
    directory = Path(folder).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    stem = f"{FILE_PREFIX}-{(now or datetime.now()).strftime('%Y%m%d-%H%M%S')}"
    for n in range(1000):
        path = directory / (f"{stem}.log" if n == 0 else f"{stem}-{n}.log")
        try:
            # 'x' = exclusive create; line-buffered so each entry reaches the disk at once
            return path, open(path, "x", encoding="utf-8", buffering=1)
        except FileExistsError:
            continue
    raise OSError(f"could not find a free log file name in {directory}")
