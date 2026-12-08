"""Offline demo of three releases of the same /login endpoint (synthetic reports)."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build/zerosee")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "login.json"
        for label, status, secure, expected, code in [
            ("baseline", 200, True, "PASS", 0),
            ("regression", 200, False, "FAIL", 1),
            ("unavailable", 503, False, "UNKNOWN", 3),
        ]:
            url = "https://app.test/login"
            cookies = [{"name": "session", "parsed": True, "secure": secure, "http_only": True}]
            hop = {"url": url, "status": status, "tls": {"state": "verified"},
                   "headers_complete": True, "error": "", "cookies": cookies if status == 200 else []}
            path.write_text(json.dumps({"tool": "zerosee", "schema_version": 1, "target": url,
                                        "stop_reason": "complete", "hops": [hop], "findings": []}))
            result = subprocess.run([args.binary.resolve(), "check", path, "--policy", ROOT / "examples/zerosee.yml"],
                                    capture_output=True, text=True)
            print(label, result.stdout.strip())
            if result.returncode != code or not result.stdout.startswith(expected + " "):
                raise SystemExit(result.stderr or f"Unexpected outcome: {result.returncode}")


if __name__ == "__main__":
    main()
