"""Tests for check-flaky-patterns.py."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check", HERE / "check-flaky-patterns.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def lines(name: str, src: str) -> list[int]:
    return check.hits(check.PATTERNS[name], src, name.startswith("r"))


class Patterns(unittest.TestCase):
    def test_a_released_port(self):
        dropped = 'let p = TcpListener::bind("127.0.0.1:0")\n  .unwrap().local_addr().unwrap().port();'
        self.assertEqual(lines("released-port", dropped), [1])
        soon = "let p = l.local_addr().unwrap().port();\ndrop(l);"
        self.assertEqual(lines("released-port", soon), [1])
        held = 'let l = TcpListener::bind("127.0.0.1:0").unwrap(); let p = l.local_addr().unwrap().port();'
        self.assertEqual(lines("released-port", held), [])

    def test_rust_sleeps_and_clocks(self):
        self.assertEqual(lines("rust-sleep", "// sleep(d)\ntokio::time::sleep(d).await;"), [2])
        self.assertEqual(lines("rust-clock", "let t = jiff::Timestamp::now();"), [1])
        self.assertEqual(lines("rust-clock", "let t = c.state.clock.now();"), [])

    def test_a_blocking_handler(self):
        def server(handler: str) -> str:
            return f"let s = TestServer::start(&[HOST], move |_| {{\n  {handler}\n}})\n.await;\n"

        for wait in (
            "rx.lock().unwrap().recv().unwrap();",
            "rx.recv_timeout(d).ok();",
            "thread::sleep(d);",
            "barrier.wait();",
        ):
            self.assertEqual(lines("rust-blocking-handler", server(wait)), [1], wait)
        held = server('Reply::ok("a").held(&release)') + "rx.recv_timeout(d).unwrap();"
        self.assertEqual(lines("rust-blocking-handler", held), [])

    def test_ui_sleeps_are_not_deadlines(self):
        for src in (
            "await page.waitForTimeout(100);",
            "await new Promise((r) => setTimeout(r, 100));",
            "await new Promise<void>((resolve) => { setTimeout(resolve, 5); });",
        ):
            self.assertEqual(lines("ui-sleep", src), [1], src)
        self.assertEqual(lines("ui-sleep", "const timer = setTimeout(() => fail(), 5_000);"), [])

    def test_ui_clock(self):
        self.assertEqual(lines("ui-clock", "const t = Date.now();"), [1])
        self.assertEqual(lines("ui-clock", "// not Date.now()\nconst t = new Date(0);"), [])

    def test_a_fake_clock_that_still_runs(self):
        install = "await page.clock.install();\n"
        moved = "await page.clock.fastForward(3000);\n"
        self.assertEqual(lines("ui-running-clock", install + moved), [2])
        self.assertEqual(lines("ui-running-clock", install + "await page.clock.runFor(10);"), [2])
        paused = "await page.clock.pauseAt(start);\n"
        self.assertEqual(lines("ui-running-clock", install + paused + moved + moved), [])
        resumed = install + paused + moved + "await page.clock.resume();\n" + moved
        self.assertEqual(lines("ui-running-clock", resumed), [5])
        self.assertEqual(lines("ui-running-clock", install + paused + "\n" + install + moved), [5])
        other = "await phone.clock.pauseAt(start);\n"
        self.assertEqual(lines("ui-running-clock", install + other + moved), [3])

    def test_files_in_the_shared_output(self):
        page = 'const file = new URL("../../target/console/Fixture.html", import.meta.url);\n'
        self.assertEqual(lines("ui-shared-output", page + "await writeFile(file, html);"), [2])
        self.assertEqual(lines("ui-shared-output", page + "await readFile(file);"), [])
        own = 'const dir = await mkdtemp(join(tmpdir(), "picket-"));\nconst own = join(dir, "a.html");\n'
        self.assertEqual(lines("ui-shared-output", page + own + "await writeFile(own, html);"), [])
        name = 'const file = "../target/console/a.html";\nawait writeFile(file, html);'
        self.assertEqual(lines("ui-shared-output", name), [2])
        direct = 'writeFileSync("../target/console/a.html", html);'
        self.assertEqual(lines("ui-shared-output", direct), [1])

    def test_a_reason_allows_a_use(self):
        self.assertEqual(lines("rust-sleep", "// flaky-ok: paces the load\nsleep(d);"), [])
        self.assertEqual(lines("rust-sleep", "sleep(d); // flaky-ok: paces the load"), [])
        self.assertEqual(lines("rust-sleep", "sleep(d); // flaky-ok:"), [1])
        self.assertEqual(lines("rust-sleep", "sleep(d); // flaky-ok: paces\nsleep(d);"), [2])


class Files(unittest.TestCase):
    def test_every_rust_test_module_is_searched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = "apps/picket-edge/src/dns"
            tests = ["tests.rs", "route_tests.rs", "tests/cache.rs"]
            for name in (*tests, "pipeline.rs"):
                path = root / src / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("sleep(d);\n")
            self.assertEqual(set(check.scan(root)["rust-sleep"]), {f"{src}/{name}" for name in tests})

    def test_only_the_test_modules_of_a_source_file_are_searched(self):
        src = (
            "async fn run() { sleep(d).await; }\n"
            "#[cfg(test)]\n"
            "#[allow(dead_code)]\n"
            "mod tests {\n"
            '    fn a() { let s = "}"; } // }\n'
            "    async fn b() { sleep(d).await; }\n"
            "    // flaky-ok: paces the load\n"
            "    async fn c() { sleep(d).await; }\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod more_tests;\n"
            "async fn retry() { sleep(d).await; }\n"
            "#[cfg(all(test, unix))]\n"
            "pub(crate) mod testutil { fn d() { sleep(d); } }\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = ("apps/picket-edge/src/run.rs", "crates/picket-lookup/src/lib.rs",
                     "providers/lookup/dns/src/lib.rs")
            for name in files:
                path = root / name
                path.parent.mkdir(parents=True)
                path.write_text(src)
            self.assertEqual(check.scan(root)["rust-sleep"], {name: [6, 14] for name in files})

    def test_providers_are_searched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            name = "providers/lookup/dns/src/tests/mod.rs"
            path = root / name
            path.parent.mkdir(parents=True)
            path.write_text(
                "sleep(d);\nlet p = l.local_addr().unwrap().port();\ndrop(l);\n"
                "TestServer::start(&[HOST], move |_| rx.recv()).await;\n"
            )
            found = check.scan(root)
            for pattern in ("rust-sleep", "released-port", "rust-blocking-handler"):
                self.assertEqual(set(found[pattern]), {name}, pattern)


class Baseline(unittest.TestCase):
    def test_a_count_may_fall_but_not_rise(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tests = root / "apps/picket-edge/tests"
            tests.mkdir(parents=True)
            baseline = root / check.BASELINE
            baseline.parent.mkdir()
            key = "apps/picket-edge/tests/a.rs"
            baseline.write_text(json.dumps({"rust-sleep": {key: 2}}))

            def run(uses: int, *args: str) -> int:
                (tests / "a.rs").write_text("sleep(d);\n" * uses)
                with contextlib.redirect_stdout(io.StringIO()):
                    return check.main([*args, str(root)])

            self.assertEqual(run(3), 1)
            self.assertEqual(run(3, "--update"), 1)
            self.assertEqual(json.loads(baseline.read_text())["rust-sleep"], {key: 2})
            self.assertEqual(run(1, "--update"), 0)
            self.assertEqual(json.loads(baseline.read_text())["rust-sleep"], {key: 1})
            self.assertEqual(run(2), 1)


if __name__ == "__main__":
    unittest.main()
