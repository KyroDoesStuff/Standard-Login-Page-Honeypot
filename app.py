#!/usr/bin/env python3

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

# Cap request metadata too: headers are logged for every request, so an
# oversized User-Agent or a flood of headers must not be able to bloat a record.
MAX_UA_LENGTH = 512              # characters, user agent
MAX_URL_LENGTH = 2048            # characters, query string
MAX_HEADER_VALUE_LENGTH = 512    # characters, per header value
MAX_HEADER_COUNT = 64            # headers stored per request
MAX_HEADER_BYTES = 8192          # characters, all stored headers combined

# Keep one rotated backup per log file so long scans cannot fill the disk.
MAX_LOG_BYTES = 5 * 1024 * 1024

STATIC_ENDPOINT = "static"
IGNORED_VISIT_PATHS = {"/favicon.ico"}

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
    os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)


def _notify(message: str) -> None:
    """Report a logging error. Replaced with display.notice() once it exists."""
    print(message, file=sys.stderr, flush=True)


def _rotate_if_needed(path: str) -> None:
    """Rename the log to <path>.1 once it reaches MAX_LOG_BYTES."""
    try:
        if os.path.getsize(path) < MAX_LOG_BYTES:
            return
        os.replace(path, path + ".1")
    except FileNotFoundError:
        return
    except OSError:
        # A reader (e.g. view_logs.py) may hold the file on Windows; keep
        # appending instead of losing the record.
        return


def append_json(path: str, record: dict) -> None:
    """Append one JSON object as a single line, with a lock for thread safety."""
    ensure_log_dir()
    line = json.dumps(record, ensure_ascii=True, default=str) + "\n"
    with _write_lock:
        _rotate_if_needed(path)
        try:
            # 0o600: logs hold submitted credentials, so keep them owner-only
            # where the OS honours mode bits.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(line)
        except OSError as exc:
            # Never let a logging failure change what the attacker sees.
            _notify(f"[honeypot] could not write {path}: {exc}")


def clip_field(value: str | None, limit: int) -> str:
    """Clip one attacker-controlled field for storage."""
    if not value:
        return ""
    return value if len(value) <= limit else value[:limit]


def request_headers() -> dict[str, str]:
    """Header set, bounded in count and size. Duplicate names collapse to one."""
    headers: dict[str, str] = {}
    used = 0
    for name, value in request.headers.items():
        if len(headers) >= MAX_HEADER_COUNT:
            break
        name = clip_field(name, 64)
        value = clip_field(value, MAX_HEADER_VALUE_LENGTH)
        if used + len(name) + len(value) > MAX_HEADER_BYTES:
            break
        headers[name] = value
        used += len(name) + len(value)
    return headers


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
        "x_forwarded_for": clip_field(
            request.headers.get("X-Forwarded-For"), MAX_HEADER_VALUE_LENGTH
        ),
        "method": request.method,
        "path": clip_field(request.path, MAX_URL_LENGTH),
        "query_string": clip_field(
            request.query_string.decode("utf-8", "replace"), MAX_URL_LENGTH
        ),
        "user_agent": clip_field(request.headers.get("User-Agent"), MAX_UA_LENGTH),
        "referer": clip_field(request.headers.get("Referer"), MAX_HEADER_VALUE_LENGTH),
        "accept_language": clip_field(
            request.headers.get("Accept-Language"), MAX_HEADER_VALUE_LENGTH
        ),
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

    def notice(self, message: str) -> None:
        """Print a one-off message above the table without corrupting it."""
        with self._lock:
            if self.interactive and self._rendered:
                self.stream.write(f"\033[{self._rendered}A\033[J")
            self.stream.write(f"{ANSI_RED}{message}{ANSI_RESET}\n")
            self.stream.flush()
            if self.interactive:
                self._rendered = 0
                self._redraw()

    def stop(self) -> None:
        self.stream.write("\n")
        self.stream.flush()


display = TerminalDisplay()
_notify = display.notice


# -------------------------------------------------------------------------
# Request capture
# -------------------------------------------------------------------------
@app.before_request
def capture_request():
    """Record every request except login submissions and static assets.

    POST /login is stored by login() because it owns the credential fields.
    Static files and the favicon are browser noise, not recon, so skipping
    them keeps the visit log meaningful.
    """
    if request.endpoint == STATIC_ENDPOINT:
        return
    if request.path in IGNORED_VISIT_PATHS:
        return
    if request.method == "POST" and request.endpoint == "login":
        return
    record = base_record("visit")
    record["headers"] = request_headers()
    append_json(VISITS_LOG, record)


@app.after_request
def add_response_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


# -------------------------------------------------------------------------
# Routes
# -------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("login.html", error=None, username="")


@app.errorhandler(413)
def too_large(_error):
    """Oversized body: look like an ordinary failed login, log nothing."""
    return render_template("login.html", error=INVALID_MESSAGE, username="")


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
    return render_template("login.html", error=INVALID_MESSAGE, username=username)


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
