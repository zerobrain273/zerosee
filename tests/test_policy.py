"""Offline contract tests. No HTTP client or server is needed."""
from itertools import product
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "build/zerosee"
sys.path.insert(0, str(ROOT / "lab"))
from policy_demo import POLICY, check, cookie, replay, report
from policy_figure import render


class PolicyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "report.json"

    def expect(self, data, code, policy=POLICY):
        result = check(BINARY, self.path, data, policy)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result.stdout

    def test_repeated_headers(self):
        # Exhaust all ordered pairs, including identical and unparseable fields.
        states = [cookie(s, h) for s, h in product((False, True), repeat=2)]
        states.append({"parsed": False})
        for a, b in product(states, repeat=2):
            with self.subTest(first=a, second=b):
                pair = [a, b]
                known = [c for c in pair if c["parsed"]]
                if any(c != cookie() for c in known):
                    code = 1
                elif len(known) < 2:
                    code = 3
                else:
                    code = 0
                self.expect(report(pair), code)

    def test_mixed_output(self):
        output = self.expect(report([cookie(), cookie(True, False)]), 1)
        self.assertEqual(output.splitlines(), [
            "PASS https://app.test/login cookie=session",
            "FAIL https://app.test/login cookie=session missing: HttpOnly",
        ])

    def test_two_rules(self):
        policy = self.path.with_suffix(".yml")
        policy.write_text("cookies:\n  session: {required_flags: [Secure]}\n"
                          "  refresh: {required_flags: [HttpOnly]}\n")
        session = cookie(True, False)
        refresh = cookie(False, True, "refresh")
        self.expect(report([session, refresh]), 0, policy)
        self.expect(report([session]), 3, policy)
        self.expect(report([cookie(False)]), 1, policy)
        self.expect(report([cookie(name="Session"), refresh]), 3, policy)

    def test_incomplete_response(self):
        for field in ("headers_complete", "tls", "error"):
            with self.subTest(field=field):
                data = report([cookie(False)])
                data["hops"][0][field] = dict(headers_complete=False,
                                              tls={"state": "failed"}, error="timeout")[field]
                self.expect(data, 3)

    def test_final_response_only(self):
        data = report([cookie()])
        data["hops"].insert(0, report([cookie(False)], 302)["hops"][0])
        self.expect(data, 0)
        data["stop_reason"] = "limit"
        self.expect(data, 3)

    def test_policy_errors(self):
        policy = self.path.with_suffix(".yml")
        for flags in ("[]", "[Secure, Secure]", "[Typo]"):
            with self.subTest(flags=flags):
                policy.write_text(f"cookies:\n  session:\n    required_flags: {flags}\n")
                self.expect(report([cookie()]), 2, policy)

    def test_readme_figure(self):
        figure = (ROOT / "docs/releases.svg").read_text(encoding="utf-8")
        self.assertEqual(figure, render(replay(BINARY)),
                         "Regenerate with python3 lab/policy_demo.py --svg docs/releases.svg")


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        BINARY = Path(sys.argv.pop(1))
    unittest.main()
