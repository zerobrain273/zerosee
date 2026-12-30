"""Integration tests for the standalone release journal."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/release_history.py"
sys.path.insert(0, str(SCRIPT.parent))
from release_history import Entry, transitions
from release_report import render


class HistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.policy = self.root / "policy.yml"
        self.policy.write_bytes((ROOT / "examples/zerosee.yml").read_bytes())
        self.db = self.root / "test.sqlite3"

    def cli(self, *args, expected=0, series="login"):
        result = subprocess.run([sys.executable, SCRIPT, args[0], series, *args[1:],
                                 "--db", self.db, "--policy", self.policy],
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertNotIn("\033", result.stdout)
        return result.stdout

    def test_decisions(self):
        entries = [Entry("", status, "") for status in
                   ("UNKNOWN", "PASS", "UNKNOWN", "FAIL", "FAIL", "UNKNOWN", "PASS")]
        self.assertEqual(list(transitions(entries)), [
            "Inconclusive", "Baseline", "Inconclusive", "Regression",
            "Unchanged", "Inconclusive", "Recovered"])

    def test_persistence(self):
        for index, code in enumerate((0, 1, 3, 0)):
            self.cli("record", f"b{index}", "--exit-code", str(code), expected=code)
        self.cli("record", "b3", "--exit-code", "1", expected=2)
        self.cli("record", "invalid", "--exit-code", "2", expected=2)
        output = self.cli("show")
        self.assertIn("Recovered", output)
        self.assertEqual(output.count("b3"), 1)
        self.assertNotIn("invalid", output)

    def test_isolation(self):
        self.cli("record", "old", "--exit-code", "0")
        self.cli("show", series="other", expected=2)
        self.policy.write_text("# revised\n" + self.policy.read_text())
        self.cli("show", expected=2)
        result = self.cli("record", "new", "--exit-code", "1", expected=1)
        self.assertIn("Baseline", result)
        self.assertNotIn("old", result)

    def test_export(self):
        path = self.root / "export.html"
        self.cli("record", "b1", "--exit-code", "0")
        self.cli("show", "--html", path)
        self.assertIn("Local journal", path.read_text())
        self.assertNotIn("session", path.read_text())
        path.write_text("keep")
        self.cli("show", "--html", path, expected=2)
        self.assertEqual(path.read_text(), "keep")

    def test_escape(self):
        html = render("<script>", "abc", [Entry("<script>", "PASS", "a&b")], ["Baseline"])
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("a&amp;b", html)


if __name__ == "__main__":
    unittest.main()
