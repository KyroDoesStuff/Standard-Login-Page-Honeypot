#!/usr/bin/env python3
"""Print captured honeypot data from logs/*.jsonl as a readable table.

    python view_logs.py                 # last 50 login attempts
    python view_logs.py --limit 200     # last 200 attempts
    python view_logs.py --visits        # page views / recon instead
    python view_logs.py --json          # raw JSON lines
"""

from __future__ import annotations

import argparse
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ATTEMPTS_LOG = os.path.join(BASE_DIR, "logs", "attempts.jsonl")
VISITS_LOG = os.path.join(BASE_DIR, "logs", "visits.jsonl")


def load_records(path: str) -> list[dict] | None:
    """Read JSON-lines, skipping blank or malformed lines. None if no file."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            records = []
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict):
                    records.append(record)
            return records
    except FileNotFoundError:
        return None
    except OSError as exc:
        print(f"error: cannot read {path}: {exc}", file=sys.stderr)
        return None


def clean(value, width: int) -> str:
    text = "" if value is None else str(value)
    text = (
        text.replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    # Keep table output ASCII so any console encoding can print it.
    text = text.encode("ascii", "backslashreplace").decode("ascii")
    if len(text) > width:
        text = text[: max(0, width - 3)] + "..."
    return text


def print_table(records: list[dict], columns: list[tuple[str, int]]) -> None:
    header = "  ".join(title.ljust(width) for title, width in columns)
    print(header)
    print("-" * len(header))
    for record in records:
        cells = [
            clean(record.get(key, ""), width).ljust(width)
            for key, width in columns
        ]
        print("  ".join(cells).rstrip())


ATTEMPT_COLUMNS = [
    ("timestamp_utc", 24),
    ("client_ip", 15),
    ("username", 18),
    ("password", 18),
    ("path", 12),
    ("user_agent", 40),
]

VISIT_COLUMNS = [
    ("timestamp_utc", 24),
    ("client_ip", 15),
    ("method", 7),
    ("path", 20),
    ("query_string", 20),
    ("referer", 28),
    ("user_agent", 36),
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="View captured honeypot logs.")
    parser.add_argument("--visits", action="store_true",
                        help="show page visits instead of login attempts")
    parser.add_argument("--log", default=None,
                        help="override the log file path")
    parser.add_argument("--limit", type=int, default=50,
                        help="show the last N rows (0 = everything)")
    parser.add_argument("--json", action="store_true",
                        help="print raw JSON instead of a table")
    args = parser.parse_args(argv)

    path = args.log or (VISITS_LOG if args.visits else ATTEMPTS_LOG)
    records = load_records(path)
    if records is None:
        print(f"no log file at {path}")
        print("start the app and submit a login first.")
        return 1
    if not records:
        print(f"{path} is empty")
        return 0

    total = len(records)
    if args.limit and args.limit > 0:
        records = records[-args.limit :]

    print(f"{'visits' if args.visits else 'login attempts'}: {path}")
    print(f"showing {len(records)} of {total}\n")

    if args.json:
        for record in records:
            print(json.dumps(record, ensure_ascii=True))
        return 0

    print_table(records, VISIT_COLUMNS if args.visits else ATTEMPT_COLUMNS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
