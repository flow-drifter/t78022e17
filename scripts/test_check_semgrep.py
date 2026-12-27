"""Tests for check-semgrep.py. The rules have their own, which the check runs with Semgrep."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check", HERE / "check-semgrep.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class Problems(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def lines(self, src: str, line: int, errors: list | None = None) -> list[int]:
        (self.root / "a.rs").write_text(src, encoding="utf-8")
        hit = {"path": "a.rs", "start": {"line": line}, "check_id": "scripts.semgrep.r", "extra": {"message": "m"}}
        return [p[1] for p in check.problems({"results": [hit], "errors": errors or []}, self.root)]

    def test_only_a_reason_allows_a_finding(self):
        self.assertEqual(self.lines("a();\n", 1), [1])
        self.assertEqual(self.lines("a(); // semgrep-ok: runs before the runtime\n", 1), [])
        self.assertEqual(self.lines("// semgrep-ok: runs before the runtime\na();\n", 2), [])
        self.assertEqual(self.lines("a(); // semgrep-ok:\n", 1), [1])
        self.assertEqual(self.lines("a(); // nosemgrep\n", 1), [1])
        self.assertEqual(self.lines("a(); // semgrep-ok: this one\na();\n", 2), [2])

    def test_a_file_that_was_not_checked_is_a_problem(self):
        def found(kind) -> list:
            error = {"type": kind, "path": "big.rs", "message": "m"}
            return check.problems({"results": [], "errors": [error]}, self.root)

        self.assertEqual(found("Timeout"), [("big.rs", 1, "not checked: m")])
        self.assertEqual(found("Out of memory"), [("big.rs", 1, "not checked: m")])
        self.assertEqual(found("Syntax error"), [("big.rs", 1, "not checked: m")])
        self.assertEqual(found(["PartialParsing", []]), [])


if __name__ == "__main__":
    unittest.main()
