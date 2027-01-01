"""No network, npm install or Rust toolchain needed for these tests."""
import json
import os
import subprocess
import unittest
from contextlib import redirect_stdout
from datetime import UTC, date, datetime, timedelta
from io import StringIO
from tempfile import NamedTemporaryFile
from unittest.mock import patch

import check
import report
import upstream


def days_ago(days):
    return (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        self.assertEqual(run.call_args.args[0], ["cargo-machete", "--with-metadata", "--json"])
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

    @patch("upstream.fetch", return_value={"Version": "v1.2.3", "Time": days_ago(9)})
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
        self.assertEqual(list(upstream.go_packages(repos)), ["Go example.org/lib update: v1.0.0 -> v1.2.3"])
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

    def test_node_minimum_may_trail_the_pin_but_not_exceed_it(self):
        def findings(pin, manifest, lock):
            def read(path):
                if str(path).endswith(report.NPM_LOCK):
                    return {"packages": {"": {"engines": {"node": lock}}}}
                return {"engines": {"node": manifest}, "devDependencies": {"@playwright/test": "0"}}

            with patch("report.read_json", side_effect=read):
                return [s for s in report.inconsistent({**report.pins(), "Node": pin}) if s.startswith("ui/")]

        for pin in ("26.9.0", "26.9.1", "26.10.0"):
            self.assertEqual(findings(pin, ">=26.9.0", ">=26.9.0"), [])
        above = ["ui/package.json should require Node >= a version no newer than 26.9.1"]
        for minimum in (">=26.10.0", "^26.9.0", "", 26, None):
            self.assertEqual(findings("26.9.1", minimum, minimum), above)
        self.assertEqual(findings("26.9.1", ">=26.9.0", ">=26.9.1"),
                         ["ui/package.json and package-lock.json disagree on the Node minimum"])

    def test_security_release_between_current_and_latest(self):
        releases = [
            {"version": "v27.1.0", "security": True, "date": days_ago(9)[:10]},
            {"version": "v26.16.0", "security": False, "date": days_ago(9)[:10]},
            {"version": "v26.15.0", "security": True, "date": days_ago(9)[:10]},
            {"version": "v0.1.0-alpha"},
        ]
        self.assertIn("security", next(upstream.node_status("26.13.1", releases)))
        self.assertEqual(list(upstream.node_status("26.16.0", releases)), [])

    def test_only_node_security_releases_skip_the_minimum_age(self):
        today = days_ago(0)[:10]
        security = {"version": "v26.15.0", "security": True, "date": today}
        routine = {"version": "v26.16.0", "security": False, "date": today}
        self.assertEqual(list(upstream.node_status("26.13.1", [routine, security])),
                         ["Node security release available on pinned major: 26.13.1 -> v26.15.0"])
        self.assertEqual(list(upstream.node_status("26.15.0", [routine, security])), [])

    def test_newest_release_past_the_minimum_age(self):
        published = {"1.10.0": days_ago(1), "1.9.0": days_ago(4), "1.8.0": days_ago(9), "2.0.0-rc.1": days_ago(9)}
        self.assertEqual(upstream.newest_aged("1.7.0", published, published.__getitem__), "1.9.0")
        self.assertIsNone(upstream.newest_aged("1.9.0", published, published.__getitem__))
        # The final release updates a pre-release pin, but a build suffix alone is no update.
        self.assertEqual(upstream.newest_aged("1.9.0-rc.1", published, published.__getitem__), "1.9.0")
        self.assertIsNone(upstream.newest_aged("1.9.0+build.1", published, published.__getitem__))
        # A source with only a day may mean its last minute.
        self.assertFalse(upstream.aged(days_ago(3)[:10]))
        self.assertTrue(upstream.aged(days_ago(4)[:10]))
        with self.assertRaises(KeyError):
            upstream.newest_aged("1.0.0", ["1.1.0"], {}.__getitem__)

    @patch("upstream.github")
    def test_tool_release_tags(self, github):
        def release(tag, days, **flags):
            return {"tag_name": tag, "published_at": days_ago(days), "draft": False, "prerelease": False, **flags}

        latest = release("tool-0.9.154", 1)
        github.side_effect = [latest, [
            release("runner-9.0.0", 9), latest, release("tool-0.9.153", 9),
            release("tool-0.9.155", 9, prerelease=True), release("tool-0.9.152", 30)]]
        self.assertEqual(upstream.github_update("tool", "0.9.152", "org/tool"), "0.9.153")
        github.side_effect = [latest]
        self.assertIsNone(upstream.github_update("tool", "0.9.154", "org/tool"))
        github.side_effect = [release("release-0.9.155", 9)]
        with self.assertRaisesRegex(ValueError, "Unexpected tool release: release-0.9.155"):
            upstream.github_update("tool", "0.9.152", "org/tool")

    @patch("upstream.dependabot", return_value=[])
    @patch("upstream.go_toolchain_date", return_value=days_ago(0))
    @patch("upstream.github")
    @patch("upstream.fetch")
    def test_daily_gives_renovate_time_to_propose_its_tools(self, fetch, github, _go, _dependabot):
        def scan(days):
            release = {"tag_name": "v999.0.0", "published_at": days_ago(days), "draft": False, "prerelease": False}
            crate = {"versions": [{"num": "999.0.0", "created_at": days_ago(days), "yanked": False}]}
            fetch.side_effect = lambda url: (
                [] if "go.dev" in url else {"999.0.0": {"date": days_ago(days)}} if "ziglang" in url
                else crate if "crates.io" in url else [{"version": f"v{pins['Node']}", "security": False, "date": days_ago(99)}])
            github.side_effect = lambda path: (
                {"workflows": [{"path": "dynamic/dependabot/dependabot-updates", "id": 1}]} if path.endswith("workflows?per_page=100")
                else {"workflow_runs": []} if "/runs" in path else release if path.endswith("latest") else [release])
            return {finding.split(" update")[0] for finding in upstream.daily(pins)}

        pins = report.pins()
        self.assertEqual(scan(5), {"Rust", "cargo-deny", *upstream.SURICATA})
        self.assertEqual(scan(1), {"suricata"})
        self.assertLessEqual({"Rust", "cargo-deny", "typos", "cargo-nextest", "Zig", "cargo-deb"}, scan(15))

    def test_yanked_crate_is_not_an_update(self):
        versions = [{"num": "1.2.0", "created_at": days_ago(9), "yanked": True},
                    {"num": "1.1.0", "created_at": days_ago(9), "yanked": False}]
        self.assertEqual(upstream.crate_update("1.0.0", {"versions": versions}), "1.1.0")

    @patch("upstream.fetch")
    def test_npm_update_stays_on_the_latest_channel(self, fetch):
        self.assertIsNone(upstream.npm_update("pkg", "1.0.0", "1.0.0"))
        fetch.assert_not_called()
        fetch.return_value = {
            "versions": {"1.0.0": {}, "1.1.0": {}, "1.2.0": {"deprecated": "broken"}, "1.3.0": {}, "2.0.0": {}},
            "time": {"1.1.0": days_ago(9), "1.2.0": days_ago(9), "1.3.0": days_ago(1), "2.0.0": days_ago(9)},
        }
        self.assertEqual(upstream.npm_update("pkg", "1.0.0", "1.3.0"), "1.1.0")

    @patch("upstream.download")
    @patch("upstream.fetch")
    def test_go_module_falls_back_to_an_older_tag(self, fetch, download):
        times = {"@latest": {"Version": "v1.2.0", "Time": days_ago(1)}, "v1.2.0.info": {"Time": days_ago(1)},
                 "v1.1.0.info": {"Time": days_ago(9)}}
        fetch.side_effect = lambda url: times[url.rsplit("/", 1)[1]]
        download.return_value = b"v1.2.0\nv1.0.0\nv1.1.0\n"
        self.assertEqual(upstream.go_update("example.org/lib", "v1.0.0"), "v1.1.0")
        download.return_value = b""
        self.assertIsNone(upstream.go_update("example.org/untagged", "v0.0.0-20260101000000-abcdef123456"))

    @patch("upstream.fetch")
    def test_go_commit_pins(self, fetch):
        fetch.return_value = {"Version": "v1.2.3", "Time": days_ago(9)}
        self.assertIsNone(upstream.go_update("example.org/lib", "v1.2.4-0.20260101000000-abcdef123456"))
        newer = "v0.0.0-20260201000000-abcdef123456"
        fetch.return_value = {"Version": newer, "Time": days_ago(9)}
        self.assertEqual(upstream.go_update("example.org/untagged", "v0.0.0-20260101000000-abcdef123456"), newer)

    def test_group_failure_and_staleness(self):
        def run(name, result, when="2026-12-10"):
            return {"display_title": name + " - Update #1", "status": "completed", "conclusion": result,
                    "created_at": when, "html_url": "link"}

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

    @patch("upstream.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "A library"))
    def test_accepting_a_quiet_project_keeps_its_other_risks(self, run):
        info = {"archived": False, "pushed_at": days_ago(400)}
        self.assertEqual(upstream.project_status("org/repo", info), "No push in a year: org/repo")
        with patch.dict(upstream.ACCEPTED, quiet={"org/repo": "reviewed"}):
            self.assertIsNone(upstream.project_status("org/repo", info))
            self.assertEqual(upstream.project_status("org/repo", {"archived": True}), "Archived: org/repo")
            run.return_value = subprocess.CompletedProcess([], 0, "This library is no longer maintained")
            self.assertIn("maintenance notice", upstream.project_status("org/repo", info))

    def test_every_accepted_risk_has_a_reason(self):
        self.assertEqual(set(upstream.ACCEPTED),
                         {"low-stars", "quiet", "stale-release", "archived", "maintenance-notice", "unmapped", "deprecated"})
        for entries in upstream.ACCEPTED.values():
            for name, reason in entries.items():
                self.assertTrue(reason.strip(), name)

    def test_accepted_rejects_empty_names(self):
        with patch.dict(upstream.ACCEPTED, unmapped={"": "bad", "   ": "bad"}):
            self.assertFalse(upstream.accepted("unmapped", ""))
            self.assertFalse(upstream.accepted("unmapped", "   "))
            self.assertFalse(upstream.accepted("unmapped", None))

    def test_docker_digests_and_lockfile_sync_on_isolated_fixtures(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "packaging/docker/sub").mkdir(parents=True)
            (root / "packaging/docker/Dockerfile").write_text(
                "FROM debian:13-slim@sha256:" + "a" * 64 + " AS build\nFROM build\n"
            )
            (root / "packaging/docker/sub/compose.test.yml").write_text(
                "services:\n  a:\n    image: python:3.13@sha256:" + "b" * 64 + "\n  b:\n    image: ${IMAGE:?}\n"
            )
            old_cwd = os.getcwd()
            try:
                os.chdir(root)
                self.assertEqual(list(report.docker_digests()), [])
                (root / "packaging/docker/Dockerfile").write_text("FROM debian:13-slim AS build\nFROM build\n")
                (root / "packaging/docker/sub/compose.test.yml").write_text(
                    "services:\n  a:\n    image: python:3.13\n  b:\n    image: ${IMAGE:?}\n"
                )
                findings = list(report.docker_digests())
            finally:
                os.chdir(old_cwd)
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(any("debian:13-slim" in f for f in findings))
        self.assertTrue(any("python:3.13" in f for f in findings))

        lock_root = '[[package]]\nname = "serde"\nversion = "1.0.230"\nsource = "registry"\n'
        lock_match = lock_root
        lock_drift = '[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry"\n'
        with patch("report.files", return_value=["Cargo.lock", "fuzz/core/Cargo.lock"]), \
             patch("report.Path.read_text", side_effect=[lock_root, lock_match]):
            self.assertEqual(list(report.cargo_lock_sync()), [])
        with patch("report.files", return_value=["Cargo.lock", "fuzz/core/Cargo.lock"]), \
             patch("report.Path.read_text", side_effect=[lock_root, lock_drift]):
            drift = list(report.cargo_lock_sync())
        self.assertEqual(len(drift), 1, drift)
        self.assertIn("serde", drift[0])

    def _run_health_publisher(self, *, gh_list_exit="0", result="success", inv_result="success", roots_result="success",
                              security="false"):
        import stat
        from pathlib import Path
        from tempfile import TemporaryDirectory
        wf = Path(".github/workflows/dependency-health.yml").read_text()
        marker = '          title="Dependency health review ($MODE)"\n'
        start = wf.index(marker)
        script = "\n".join(line[10:] for line in wf[start:].splitlines())
        fake_gh = """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$FAKE_GH_LOG"
case "$1 $2" in
  "issue list")
    if [ "${FAKE_LIST_EXIT:-0}" != "0" ]; then
      exit "$FAKE_LIST_EXIT"
    fi
    jq_expr=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "--jq" ]; then jq_expr="$2"; break; fi
      shift
    done
    printf '%s\\n' '[{"number":10,"title":"Dependency health review (weekly)"},{"number":25,"title":"Dependency health review (weekly)"},{"number":30,"title":"Dependency health review (daily)"}]' | jq -r "$jq_expr"
    ;;
  "api -X")
    echo "open"
    ;;
  *)
    exit 0
    ;;
esac
"""
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            gh = bin_dir / "gh"
            gh.write_text(fake_gh)
            gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
            log = tmp_path / "gh.log"
            env = {
                **os.environ,
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "FAKE_GH_LOG": str(log),
                "FAKE_LIST_EXIT": gh_list_exit,
                "GH_REPO": "owner/repo",
                "RUN_URL": "https://example.invalid/run/1",
                "RESULT": result,
                "ROOTS_RESULT": roots_result,
                "COUNT": "2",
                "INVENTORY_RESULT": inv_result,
                "INVENTORY_COUNT": "1",
                "MODE": "weekly",
                "SECURITY": security,
            }
            res = subprocess.run(["bash", "-euo", "pipefail", "-c", script], env=env, capture_output=True, text=True, check=False)
            return res, log.read_text() if log.exists() else ""

    def test_duplicate_tracker_reconciliation_keeps_newest_and_preserves_cadence(self):
        res, calls = self._run_health_publisher()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("api -X PATCH repos/owner/repo/issues/25", calls)
        self.assertIn("issue comment 25 --body Reconciled duplicate tracker(s) #10", calls)
        self.assertIn("issue comment 10 --body Superseded by #25", calls)
        self.assertIn("issue close 10 --reason not planned", calls)
        self.assertNotIn("30", calls)

    def test_tracker_lookup_failure_aborts_without_creating_duplicate(self):
        res, calls = self._run_health_publisher(gh_list_exit="42")
        self.assertEqual(res.returncode, 42)
        self.assertNotIn("issue create", calls)
        self.assertNotIn("issue close", calls)

    def test_incomplete_scan_comments_without_closing_duplicates(self):
        for failed in ({"result": "failure"}, {"roots_result": "failure"}):
            with self.subTest(failed):
                res, calls = self._run_health_publisher(**failed)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("issue comment 25", calls)
                self.assertNotIn("issue close 10", calls)
                self.assertNotIn("api -X PATCH", calls)
