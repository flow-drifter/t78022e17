"""Tests for check-core-test-sleeps.py: CI rejects a direct sleep in a core integration test and
accepts the shared bounded polling helpers (#309)."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check", HERE / "check-core-test-sleeps.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def findings(src: str) -> list[str]:
    return check.check_source("t.rs", src)


class Rejects(unittest.TestCase):
    def assert_found(self, src: str, line: int = 1) -> None:
        got = findings(src)
        self.assertTrue(got, f"no finding in {src!r}")
        self.assertTrue(got[0].startswith(f"t.rs:{line}:"), got)

    def test_full_paths(self):
        for p in [
            "tokio::time::sleep(d).await",
            "::tokio::time::sleep(d).await",
            "tokio :: time :: sleep_until(t).await",
            "tokio::time::interval(d)",
            "std::thread::sleep(d)",
            "std::thread::park_timeout(d)",
        ]:
            self.assert_found(f"fn f() {{ {p}; }}")

    def test_module_paths_whatever_the_root(self):
        self.assert_found("use tokio::time;\nfn f() { time::sleep(d); }", 2)
        self.assert_found("use std::thread;\nfn f() { thread::sleep(d); }", 2)
        self.assert_found("fn f() { crate::common::time::sleep(d); }")

    def test_aliases(self):
        self.assert_found("use tokio::time as t;\nfn f() { t::sleep(d); }", 2)
        self.assert_found("use tokio as tk;\nfn f() { tk::time::sleep(d); }", 2)

    def test_paths_across_lines(self):
        self.assert_found("fn f() {\n    tokio::time::\n        sleep(d);\n}", 2)
        self.assert_found("fn f() {\n    tokio\n        ::time\n        ::sleep(d);\n}", 2)

    def test_code_after_a_c_string(self):
        self.assert_found('fn f() {\n    let _ = c"x-";\n    std::thread::sleep(d);\n    let _ = "y";\n}', 3)

    def test_imports_through_an_alias(self):
        self.assert_found("use tokio::time as t;\nuse t::sleep as nap;\nfn f() { nap(d); }", 2)
        self.assert_found("use tokio::time as t;\nuse t::*;", 2)

    def test_imports(self):
        for u in [
            "use tokio::time::sleep;",
            "use tokio::time::{self, sleep};",
            "use tokio::time::{Instant, sleep as nap};",
            "use tokio::{time::{sleep}, sync::watch};",
            "pub use std::thread::sleep;",
            "use tokio::time::*;",
            "use std::thread::*;",
        ]:
            self.assert_found(u)

    def test_import_inside_a_function(self):
        self.assert_found("fn f() {\n    use tokio::time::sleep;\n    sleep(d);\n}", 2)

    def test_passed_as_a_value(self):
        self.assert_found("fn f() { let pause = tokio::time::sleep; }")

    def test_message_names_the_line(self):
        got = findings("fn f() {}\n\nfn g() { tokio::time::sleep(d); }")
        self.assertEqual(got, ["t.rs:3: calls `tokio::time::sleep`"])


class Accepts(unittest.TestCase):
    def test_helpers_and_other_time_functions(self):
        src = """
use std::time::Duration;
use tokio::time::{Instant, timeout};
use crate::common::wait::{self, poll, Retry};
async fn f() {
    wait::poll("x", || async { true }).await;
    poll("x", || async { true }).await;
    timeout(Duration::from_secs(1), g()).await.unwrap();
    tokio::time::Instant::now();
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    self.sleep(); x.thread.sleep;
    let time = 3; let sleep = time;
}
"""
        self.assertEqual(findings(src), [])

    def test_comments_and_strings(self):
        src = r"""
// tokio::time::sleep(d)
/* std::thread::sleep(d) /* nested */ tokio::time::sleep */
/// use tokio::time::sleep;
fn f() {
    let a = "tokio::time::sleep(d)";
    let b = r#"use std::thread::sleep; "quoted""#;
    let c = '"'; let d = b"thread::sleep";
    let e: &'static str = "x";
}
"""
        self.assertEqual(findings(src), [])

    def test_raw_identifiers_and_unbalanced_braces(self):
        src = "fn f() -> u8 { let r#use = 1; r#use }\nfn g() { let x = 1; }\n"
        self.assertEqual(findings(src), [])
        self.assertEqual(check.use_bindings("a::b}, c"), [(("a", "b}"), "b}"), (("c",), "c")])

    def test_wait_rs_is_the_only_exemption(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            common = root / check.TESTS / "common"
            common.mkdir(parents=True)
            (common / "wait.rs").write_text("fn p() { tokio::time::sleep(d); }")
            self.assertEqual(check.main(["x", str(root)]), 0)
            (common / "edge.rs").write_text("fn p() { tokio::time::sleep(d); }")
            self.assertEqual(check.main(["x", str(root)]), 1)


if __name__ == "__main__":
    unittest.main()
