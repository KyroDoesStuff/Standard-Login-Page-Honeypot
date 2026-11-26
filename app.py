#!/usr/bin/env python3
"""Admin Portal - local login-page honeypot.

Runs a fake login page on http://127.0.0.1:5000. Every submitted credential is
recorded and always rejected; there is no real authentication.

Logs:
    logs/attempts.jsonl  one JSON object per submitted login
    logs/visits.jsonl    one JSON object per GET request (page views / recon)

Keep the UI in templates/ and static/ so it can be restyled without touching
the capture logic below.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sys
import threading
import uuid
from datetime import datetime, timezone

from flask import Flask, render_template, request
from werkzeug.serving import run_simple

# -------------------------------------------------------------------------
# Configuration
# -------------------------------------------------------------------------
HOST = "127.0.0.1"          # localhost only - do not expose this to a network
PORT = 5000
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
ATTEMPTS_LOG = os.path.join(LOG_DIR, "attempts.jsonl")
VISITS_LOG = os.path.join(LOG_DIR, "visits.jsonl")
INVALID_MESSAGE = "Invalid username or password"

# Cap what an attacker can push into the log files. Bodies larger than this are
# rejected by Flask (HTTP 413) before the login handler runs, and the credential
# fields are clipped below so a single oversized POST cannot bloat the logs.
MAX_CONTENT_LENGTH = 4096        # bytes, whole request body
MAX_USERNAME_LENGTH = 128        # characters, stored/logged
MAX_PASSWORD_LENGTH = 256        # characters, stored/logged

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
app.debug = False                # never enable Flask's interactive debugger
_write_lock = threading.Lock()


# -------------------------------------------------------------------------
# Logging helpers
# -------------------------------------------------------------------------
def now_pair() -> tuple[str, str]:
    """Return the same instant as (ISO-8601 UTC, ISO-8601 local)."""
    utc = datetime.now(timezone.utc)
    return (
        utc.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        utc.astimezone().isoformat(timespec="milliseconds"),
    )


def ensure_log_dir() -> None:
    os.makedirs(LOG_DIR, exist_ok=True)


def append_json(path: str, record: dict) -> None:
    """Append one JSON object as a single line, with a lock for thread safety."""
    ensure_log_dir()
    line = json.dumps(record, ensure_ascii=True, default=str)
    with _write_lock:
        try:
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError as exc:
            # Never let a logging failure change what the attacker sees.
            print(f"[honeypot] could not write {path}: {exc}", flush=True)


def request_headers() -> dict[str, str]:
    """Full header set. Duplicate header names collapse to the last value."""
    return {name: value for name, value in request.headers.items()}


def clip(text: str, limit: int) -> tuple[str, bool]:
    """Cut attacker-supplied text to limit characters.

    Returns the clipped text and whether anything was dropped, so the record
    can note that the value was shortened rather than silently misleading.
    """
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def base_record(kind: str) -> dict:
    utc, local = now_pair()
    return {
        "id": uuid.uuid4().hex,
        "type": kind,
        "timestamp_utc": utc,
        "timestamp_local": local,
        "client_ip": request.remote_addr,
        "x_forwarded_for": request.headers.get("X-Forwarded-For"),
        "method": request.method,
        "path": request.path,
        "query_string": request.query_string.decode("utf-8", "replace"),
        "user_agent": request.headers.get("User-Agent", ""),
        "referer": request.headers.get("Referer", ""),
        "accept_language": request.headers.get("Accept-Language", ""),
    }


# -------------------------------------------------------------------------
# Live terminal display
# -------------------------------------------------------------------------
ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_RED = "\033[31m"
ANSI_YELLOW = "\033[33m"
ANSI_MAGENTA = "\033[35m"
ANSI_CYAN = "\033[36m"


def _enable_windows_ansi() -> None:
    """Turn on virtual-terminal escape handling in the Windows console."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


class TerminalDisplay:
    """Real-time attempt table.

    On a terminal it redraws the last attempts in place (ANSI). When stdout is
    redirected it falls back to appending one plain line per attempt, so logs
    and pipes stay readable.
    """

    MAX_ROWS = 12
    _FIXED_COLUMNS = (
        ("TIME", 8, ANSI_DIM),
        ("SOURCE IP", 15, ANSI_CYAN),
        ("USERNAME", 16, ANSI_YELLOW),
        ("PASSWORD", 16, ANSI_RED),
        ("PATH", 8, ANSI_MAGENTA),
    )

    def __init__(self, stream=None) -> None:
        self.stream = stream if stream is not None else sys.stdout
        self.interactive = bool(getattr(self.stream, "isatty", lambda: False)())
        self.rows: list[tuple[str, ...]] = []
        self.attempts = 0
        self._rendered = 0
        self._lock = threading.Lock()

        # Widen/shrink the UA column to roughly fit the terminal.
        columns = shutil.get_terminal_size((100, 24)).columns
        self._ua_width = max(10, min(40, columns - 73))
        self.columns = self._FIXED_COLUMNS + (
            ("USER-AGENT", self._ua_width, ANSI_DIM),
        )
        if self.interactive:
            _enable_windows_ansi()

    @staticmethod
    def _safe(value, width: int) -> str:
        """Escape control characters (terminal injection) and fit the cell."""
        text = "" if value is None else str(value)
        text = "".join(
            char if char.isprintable() else f"\\x{ord(char):02x}"
            for char in text
        )
        text = text.encode("ascii", "backslashreplace").decode("ascii")
        if len(text) > width:
            text = text[: max(0, width - 3)] + "..."
        return text

    def _cell(self, text: str, width: int, color: str, colored: bool) -> str:
        padded = text.ljust(width)
        return f"{color}{padded}{ANSI_RESET}" if colored else padded

    def _header(self, colored: bool) -> str:
        return "  ".join(
            self._cell(title, width, ANSI_BOLD, colored)
            for title, width, _color in self.columns
        )

    def _separator(self) -> str:
        total = sum(width for _title, width, _color in self.columns)
        total += 2 * (len(self.columns) - 1)
        return "-" * total

    def _row(self, row: tuple[str, ...], colored: bool) -> str:
        return "  ".join(
            self._cell(text, width, color, colored)
            for text, (_title, width, color) in zip(row, self.columns)
        )

    def _redraw(self) -> None:
        lines = [
            f"{ANSI_BOLD}LIVE LOGIN ATTEMPTS{ANSI_RESET} "
            f"{ANSI_DIM}({self.attempts}){ANSI_RESET}",
            self._header(True),
            f"{ANSI_DIM}{self._separator()}{ANSI_RESET}",
        ]
        if self.rows:
            lines.extend(self._row(row, True) for row in self.rows)
        else:
            lines.append(f"{ANSI_DIM}waiting for login attempts...{ANSI_RESET}")

        if self._rendered:
            self.stream.write(f"\033[{self._rendered}A")  # back to table top
        self.stream.write("\033[J")  # clear what we drew before
        self.stream.write("\n".join(lines) + "\n")
        self.stream.flush()
        self._rendered = len(lines)

    def start(self) -> None:
        if self.interactive:
            self._redraw()
        else:
            self.stream.write(f"{self._header(False)}\n")
            self.stream.flush()

    def note_attempt(self, record: dict) -> None:
        row = (
            self._safe(record.get("timestamp_local", "")[11:19], 8),
            self._safe(record.get("client_ip") or "-", 15),
            self._safe(record.get("username", ""), 16),
            self._safe(record.get("password", ""), 16),
            self._safe(record.get("path", ""), 8),
            self._safe(record.get("user_agent", ""), self._ua_width),
        )
        with self._lock:
            self.attempts += 1
            if self.interactive:
                self.rows.append(row)
                if len(self.rows) > self.MAX_ROWS:
                    self.rows = self.rows[-self.MAX_ROWS :]
                self._redraw()
            else:
                self.stream.write(self._row(row, False) + "\n")
                self.stream.flush()

    def stop(self) -> None:
        self.stream.write("\n")
        self.stream.flush()


display = TerminalDisplay()


# -------------------------------------------------------------------------
# Request capture
# -------------------------------------------------------------------------
@app.before_request
def log_page_visit():
    """Record every GET (including 404s) as a visit, separately from logins."""
    if request.method == "GET":
        record = base_record("visit")
        record["headers"] = request_headers()
        append_json(VISITS_LOG, record)


# -------------------------------------------------------------------------
# Routes
# -------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("login.html", error=None, username="")


@app.errorhandler(413)
def too_large(_error):
    """Oversized body: look like a normal rejection, log nothing."""
    return render_template("login.html", error=INVALID_MESSAGE, username=""), 413


@app.post("/login")
def login():
    username, username_cut = clip(
        request.form.get("username", ""), MAX_USERNAME_LENGTH
    )
    password, password_cut = clip(
        request.form.get("password", ""), MAX_PASSWORD_LENGTH
    )

    record = base_record("login_attempt")
    record["username"] = username
    record["password"] = password
    if username_cut or password_cut:
        record["credentials_truncated"] = True
    record["headers"] = request_headers()
    append_json(ATTEMPTS_LOG, record)
    display.note_attempt(record)

    # Always reject - there is no valid credential.
    return render_template("login.html", error=INVALID_MESSAGE, username=""), 200


# -------------------------------------------------------------------------
# Entry point
# -------------------------------------------------------------------------
def main() -> None:
    ensure_log_dir()
    # The live table replaces Werkzeug's per-request access log.
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    print(f"[honeypot] logs     : {LOG_DIR}", flush=True)
    print(f"[honeypot] listening: http://{HOST}:{PORT}", flush=True)
    print("[honeypot] Ctrl+C to stop.", flush=True)

    display.start()
    try:
        # run_simple instead of app.run(): Flask's startup banner would corrupt
        # the live table. Werkzeug's own messages are silenced above.
        # use_debugger/use_reloader are explicit: the interactive debugger is a
        # remote code-execution risk and must stay off.
        run_simple(
            HOST,
            PORT,
            app,
            threaded=True,
            use_debugger=False,
            use_reloader=False,
        )
    except KeyboardInterrupt:
        pass
    finally:
        display.stop()
        print(
            f"[honeypot] stopped. {display.attempts} attempt(s) "
            f"logged to {ATTEMPTS_LOG}",
            flush=True,
        )


if __name__ == "__main__":
    main()
