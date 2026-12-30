"""Replay synthetic releases through the offline cookie policy checker."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "examples/zerosee.yml"
URL = "https://app.test/login"
VERDICTS = {0: "PASS", 1: "FAIL", 3: "UNKNOWN"}


def cookie(secure=True, http_only=True, name="session"):
    return dict(name=name, parsed=True, secure=secure, http_only=http_only)


def report(cookies, status=200):
    hop = dict(url=URL, status=status, tls={"state": "verified"},
               headers_complete=True, error="", cookies=cookies)
    return dict(tool="zerosee", schema_version=1, target=URL,
                stop_reason="complete", hops=[hop], findings=[])


def check(binary, path, data, policy=POLICY):
    path.write_text(json.dumps(data), encoding="utf-8")
    return subprocess.run([binary.resolve(), "check", path, "--policy", policy],
                          capture_output=True, text=True, timeout=5)


@dataclass(frozen=True)
class Release:
    label: str
    data: dict
    expected: str
    evidence: str


RELEASES = (
    Release("Baseline", report([cookie()]), "PASS", "cookie=session"),
    Release("Flag removed", report([cookie(False)]), "FAIL", "missing: Secure"),
    Release("Two cookies", report([cookie(), cookie(True, False)]), "FAIL", "missing: HttpOnly"),
    Release("No session", report([]), "UNKNOWN", "not issued"),
    Release("Outage", report([], 503), "UNKNOWN", "HTTP 503"),
    Release("Restored", report([cookie()]), "PASS", "cookie=session"),
)


def replay(binary):
    rows = []
    with tempfile.TemporaryDirectory() as directory:
        for index, release in enumerate(RELEASES, 1):
            result = check(binary, Path(directory) / "login.json", release.data)
            # One response can produce several lines. Only the exit code is aggregate.
            verdict = VERDICTS.get(result.returncode)
            if verdict != release.expected or release.evidence not in result.stdout:
                raise SystemExit(f"{release.label}: expected {release.expected}, got "
                                 f"{result.returncode}\n{result.stdout}{result.stderr}")
            hop = release.data["hops"][0]
            flags = " / ".join(("S" if c["secure"] else "-") +
                               ("H" if c["http_only"] else "-") for c in hop["cookies"])
            rows.append((f"{index:02}", release.label, str(hop["status"]), flags or "—",
                         verdict, str(result.returncode)))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build/zerosee")
    parser.add_argument("--svg", type=Path, help="write the README figure")
    args = parser.parse_args()
    rows = replay(args.binary)
    layout = "{:4} {:16} {:6} {:12} {:10} {}"
    print(layout.format("#", "Release", "HTTP", "session", "Result", "Exit"))
    for row in rows:
        print(layout.format(*row))
    print("\nS = Secure    H = HttpOnly    / = another Set-Cookie")
    if args.svg:
        from policy_figure import render
        args.svg.write_text(render(rows), encoding="utf-8")


if __name__ == "__main__":
    main()
