"""No network, npm install or Rust toolchain needed for these tests."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
import subprocess
from tempfile import NamedTemporaryFile
import unittest
from datetime import date
from unittest.mock import patch

import check
import report
import upstream


class HealthTests(unittest.TestCase):
    @patch("check.footprint")
    @patch("check.unused", return_value=["local"])
    @patch("check.weekly", return_value=["remote"])
    @patch("check.inconsistent", return_value=["pins"])
    def test_weekly_lookups_never_run_local_analysis(self, pins, weekly, unused, footprint):
        self.assertEqual(list(check.collect("weekly")), ["pins", "remote"])
        unused.assert_not_called()
        footprint.assert_not_called()
        with redirect_stdout(StringIO()):
            self.assertEqual(list(check.collect("inventory")), ["local"])
        footprint.assert_called_once_with()
        weekly.assert_called_once()
        pins.assert_called_once()

    @patch("report.npm_footprint")
    def test_changed_licence_already_used_by_another_package(self, _footprint):
        old = {("first", "1"): "MIT", ("second", "2"): "Apache-2.0"}
        new = {**old, ("first", "1"): "Apache-2.0"}
        with redirect_stdout(StringIO()) as output:
            report.report_inventory(report.NPM_LOCK, new, old, True)
        self.assertIn("Licence change: first 1 MIT -> Apache-2.0", output.getvalue())

    @patch.dict(os.environ, GH_TOKEN="placeholder", GITHUB_TOKEN="placeholder", GITHUB_OUTPUT="steps")
    @patch("report.subprocess.check_output", side_effect=[b'{"issues":[]}', b'[]'] * 2)
    @patch("report.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "{}", ""))
    def test_clean_machete_continues_to_js_without_credentials(self, run, output):
        self.assertEqual(list(report.unused()), [])
        self.assertEqual(output.call_count, 4)
        for call in [run.call_args, *output.call_args_list]:
            self.assertTrue({"GH_TOKEN", "GITHUB_TOKEN", "GITHUB_OUTPUT"}.isdisjoint(call.kwargs["env"]))

    @patch("report.subprocess.run")
    def test_machete_skipped_manifest_or_processing_failure(self, run):
        for code in (0, 1):
            run.return_value = subprocess.CompletedProcess([], code, "{}", "error when handling x/Cargo.toml")
            with self.assertRaisesRegex(RuntimeError, "x/Cargo.toml"):
                list(report.unused_rust())
        run.return_value = subprocess.CompletedProcess([], 2, "{}", "")
        with self.assertRaises(subprocess.CalledProcessError):
            list(report.unused_rust())

    @patch("sys.argv", ["check.py", "daily"])
    @patch("upstream.fetch")
    def test_partial_daily_scan_preserves_security_alert_and_fails(self, fetch):
        major = report.pins()["Node"].split(".")[0]
        fetch.side_effect = [[{"version": f"v{major}.999.0", "security": True}], OSError("offline")]
        with NamedTemporaryFile() as out, redirect_stdout(StringIO()) as summary:
            with patch.dict(os.environ, GITHUB_OUTPUT=out.name), self.assertRaises(OSError):
                check.main()
            self.assertEqual(out.read(), b"security=true\n")
        self.assertIn("Incomplete scan", summary.getvalue())
        self.assertIn("Node security release", summary.getvalue())

    def test_hoisting_peers_optional_aliases_and_cycles(self):
        packages = {
            "": {"dependencies": {"a": "1"}, "devDependencies": {"b": "1"}},
            "node_modules/a": {"dependencies": {"shared": "1", "leaf": "1"}},
            "node_modules/b": {"peerDependencies": {"shared": "1"}, "dependencies": {"leaf": "2"}},
            "node_modules/shared": {"optionalDependencies": {"missing": "1"}},
            "node_modules/leaf": {"dependencies": {"a": "1"}},
            "node_modules/b/node_modules/leaf": {"name": "aliased"},
        }
        self.assertEqual(report.npm_exclusive(packages), {"a": 2, "b": 2})

    def test_inventory_distinguishes_versions_and_ignores_local_packages(self):
        lock = """
[[package]]
name = "local"
version = "1"
[[package]]
name = "lib"
version = "1"
source = "registry"
[[package]]
name = "lib"
version = "2"
source = "registry"
"""
        self.assertEqual(set(report.inventory("Cargo.lock", lock)), {("lib", "1"), ("lib", "2")})
        packages = {"": {}, "node_modules/alias": {"name": "actual", "license": "MIT", "version": "2"}}
        self.assertEqual(report.inventory("package-lock.json", json.dumps({"packages": packages})),
                         {("actual", "2"): "MIT"})

    @patch("upstream.fetch", return_value={"Version": "v1.2.3"})
    @patch("upstream.GO")
    def test_go_inventory_and_weekly_check_use_the_same_requirements(self, go, fetch):
        go.read_text.return_value = """
require example.org/lib v1.0.0
require (
    github.com/org/pkg v1.2.3 // indirect
)
exclude (
    example.org/lib v0.9.0
)
"""
        expected = {("example.org/lib", "v1.0.0"), ("github.com/org/pkg", "v1.2.3")}
        self.assertEqual(set(report.inventory("go.mod", go.read_text())), expected)
        repos = {}
        self.assertEqual(list(upstream.go_packages(repos)), ["Go example.org/lib v1.0.0, latest v1.2.3"])
        self.assertEqual(repos, {"example.org/lib": None, "github.com/org/pkg": "github.com/org/pkg"})
        self.assertEqual(fetch.call_count, 2)

    def test_base_commit_is_not_an_empty_inventory(self):
        self.assertIn("Cargo.lock", report.files("HEAD"))
        self.assertIn("browser-extension/package-lock.json", report.files("HEAD"))

    def test_pins_reflect_toolchain_inputs(self):
        versions = report.pins()
        self.assertIn("cargo-machete", versions)
        findings = list(report.inconsistent({**versions, "Node": "0.0.1", "Rust": "0.0.1"}))
        self.assertTrue(any("ui/package.json" in s for s in findings))
        self.assertTrue(any("Provider image" in s for s in findings))

    def test_security_release_between_current_and_latest(self):
        releases = [
            {"version": "v27.1.0", "security": True},
            {"version": "v26.16.0", "security": False},
            {"version": "v26.15.0", "security": True},
            {"version": "v0.1.0-alpha"},
        ]
        self.assertIn("security", next(upstream.node_status("26.13.1", releases)))
        self.assertEqual(list(upstream.node_status("26.16.0", releases)), [])

    def test_group_failure_and_staleness(self):
        def run(name, result, when="2026-12-10"):
            return dict(display_title=name + " - Update #1", status="completed", conclusion=result,
                        created_at=when, html_url="link")

        runs = [run("cargo in /. for serde", "success"), run("cargo in /.", "failure"),
                run("cargo in /.", "success"), run("docker in /packaging", "success", "2026-11-10"),
                run("npm_and_yarn in /ui", "success")]
        findings = list(upstream.dependabot(runs, date(2026, 12, 12)))
        self.assertIn("Dependabot cargo failure: link", findings)
        self.assertTrue(any("docker has no recent" in s for s in findings))
        self.assertFalse(any("npm_and_yarn" in s for s in findings))

    def test_notice_is_about_the_project(self):
        self.assertTrue(upstream.NOTICE.search("This library is no longer maintained"))
        self.assertFalse(upstream.NOTICE.search("The host part of an address is no longer maintained"))

    @patch("upstream.github")
    def test_archive_and_support_notice(self, github):
        github.return_value = {"archived": True}
        self.assertIn("Archived", upstream.project_status("org/archived"))
        github.return_value = {"archived": False, "pushed_at": date.today().isoformat()}
        with patch("upstream.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, "Project in maintenance\nmode")
            self.assertIn("maintenance", upstream.project_status("org/repo"))
            run.return_value = subprocess.CompletedProcess([], 1, "", "HTTP 503")
            with self.assertRaises(subprocess.CalledProcessError):
                upstream.project_status("org/repo")
