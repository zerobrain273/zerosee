"""Offline release journal for a single application and policy per series."""
import argparse
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERDICTS = {0: "PASS", 1: "FAIL", 3: "UNKNOWN"}
COLORS = {"PASS": 32, "FAIL": 31, "UNKNOWN": 33}


@dataclass(frozen=True)
class Entry:
    build: str
    verdict: str
    recorded: str
    detail: str = ""


def identifier(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}", value):
        raise argparse.ArgumentTypeError("use 1–48 letters, digits, dots, underscores or dashes")
    return value


def transitions(entries):
    """Keep the last conclusive decision across gaps in evidence."""
    last = None
    for entry in entries:
        current = entry.verdict
        if current == "UNKNOWN":
            yield "Inconclusive"
            continue
        if last is None:
            yield "Baseline"
        elif current == last:
            yield "Unchanged"
        else:
            yield "Regression" if current == "FAIL" else "Recovered"
        last = current


def journal(path, series, digest, entry=None):
    if entry is None and not path.is_file():
        raise ValueError("No history yet. Record a decision first.")
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS decisions (
            id INTEGER PRIMARY KEY, series TEXT NOT NULL, policy TEXT NOT NULL,
            build TEXT NOT NULL, verdict TEXT NOT NULL CHECK(verdict IN ('PASS','FAIL','UNKNOWN')),
            recorded TEXT NOT NULL, UNIQUE(series, policy, build))""")
        if entry:
            try:
                db.execute("INSERT INTO decisions(series, policy, build, verdict, recorded) VALUES(?,?,?,?,?)",
                           (series, digest, entry.build, entry.verdict, entry.recorded))
            except sqlite3.IntegrityError as exc:
                raise ValueError("Build already recorded. Use a distinct ID for a retry.") from exc
        rows = db.execute("""SELECT build, verdict, recorded FROM decisions
                             WHERE series=? AND policy=? ORDER BY id""", (series, digest))
        return [Entry(*row) for row in rows]


def write_html(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        tmp = Path(temp.name)
    try:
        tmp.write_text(content, encoding="utf-8")
        os.link(tmp, path)  # Publish only a complete file and never replace an existing one.
    finally:
        tmp.unlink(missing_ok=True)


def display(series, digest, entries):
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb"
    print(f"zerosee  /  {series}    policy {digest[:12]}")
    for entry, change in zip(entries, transitions(entries)):
        verdict = entry.verdict.ljust(8)
        if color:
            verdict = f"\033[{COLORS[entry.verdict]}m{verdict}\033[0m"
        print(f"  {entry.build:<16}  {verdict}  {change:<14}  {entry.detail or entry.recorded}")


def demo(binary):
    sys.path.insert(0, str(ROOT / "lab"))
    from policy_demo import POLICY, replay
    entries = [Entry("build-" + number, verdict, "", f"{label} · HTTP {status} · {flags}")
               for number, label, status, flags, verdict, _ in replay(binary)]
    return "login-demo", sha256(POLICY.read_bytes()).hexdigest(), entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    sample = commands.add_parser("demo", help="replay synthetic releases without touching SQLite")
    sample.add_argument("--binary", type=Path, default=ROOT / "build/zerosee")
    record = commands.add_parser("record", help="save a completed policy decision and return its code")
    show = commands.add_parser("show", help="read one series under one policy")
    for command in (record, show):
        command.add_argument("series", type=identifier, help="stable application, environment and route ID")
        command.add_argument("--policy", type=Path, required=True)
        command.add_argument("--db", type=Path, default=ROOT / "reports/history.sqlite3")
    record.add_argument("build", type=identifier)
    record.add_argument("--exit-code", type=int, choices=VERDICTS, required=True)
    for command in (show, sample):
        command.add_argument("--html", type=Path, help="create a new standalone file")
    args = parser.parse_args()
    if args.action == "demo":
        series, digest, entries = demo(args.binary)
    else:
        series = args.series
        digest = sha256(args.policy.read_bytes()).hexdigest()
        entry = None
        if args.action == "record":
            entry = Entry(args.build, VERDICTS[args.exit_code],
                          datetime.now(timezone.utc).isoformat(timespec="seconds"))
        entries = journal(args.db, series, digest, entry)
    if not entries:
        raise ValueError("No decisions for this series and policy.")
    display(series, digest, entries)
    if args.action == "record":
        return args.exit_code
    if args.html:
        from release_report import render
        write_html(args.html, render(series, digest, entries, list(transitions(entries)), args.action == "demo"))
        print(f"Saved {args.html}")
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main())
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"zerosee: {error}", file=sys.stderr)
        sys.exit(2)
