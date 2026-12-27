"""Offline policy checks for both pull requests and main pushes."""
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import NamedTemporaryFile
from unittest.mock import patch

import changes
import report
import upstream


def npm_lock(direct, transitive=()):
    packages = {"": {"dependencies": dict.fromkeys(direct, "1")}}
    for name in [*direct, *transitive]:
        packages["node_modules/" + name] = {"version": "1", "license": "MIT"}
    return json.dumps({"packages": packages})


class ChangeTests(unittest.TestCase):
    def setUp(self):
        self.result = changes.Result()
        self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(redirect_stderr(StringIO()))
        self.env = self.enterContext(patch.dict(os.environ, GITHUB_OUTPUT=""))

    def test_scope_avoids_unrelated_installs(self):
        self.assertEqual(changes.usage_scope(["docs/ci-security.md"]), [])
        self.assertEqual(changes.usage_scope(["apps/core/src/lib.rs"]), ["rust"])
        self.assertEqual(changes.usage_scope(["ui/eslint.config.js"]), ["ui"])

    def test_push_uses_before_not_single_parent(self):
        with patch.dict(os.environ, GITHUB_EVENT_NAME="push", BEFORE="a" * 40):
            self.assertEqual(changes.base_revision(), "a" * 40)
        with patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request"):
            self.assertEqual(changes.base_revision(), "HEAD^1")

    @patch("report.files", return_value=set())
    @patch("changes.git", side_effect=["b" * 40 + "\n", ""])
    def test_usage_receives_the_exact_metadata_base(self, git, files):
        with NamedTemporaryFile() as out, patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request", GITHUB_OUTPUT=out.name):
            changes.metadata(self.result)
            self.assertIn("base=" + "b" * 40, out.read().decode().splitlines())
        git.assert_any_call("rev-parse", "--verify", "HEAD^1")
        self.assertEqual(git.call_args.args[-2:], ("b" * 40, "HEAD"))
        files.assert_any_call("b" * 40)

    @patch("report.npm_footprint")
    def test_promoted_transitive_is_new_but_existing_direct_is_not(self, _footprint):
        previous = npm_lock(["existing"], ["promoted"])
        data = npm_lock(["existing", "promoted"], [f"child{i}" for i in range(11)])
        additions = list(changes.compare_lock(self.result, report.NPM_LOCK, data, previous))
        self.assertEqual(additions, [("npm", "promoted", "1", "MIT", "", False)])
        self.assertTrue(any("grew" in w for w in self.result.warnings))
        self.assertFalse(self.result.blocks)

    def test_cargo_tracks_each_declaring_package_and_explicit_version(self):
        data = """
[[package]]
name = "local"
version = "1"
dependencies = ["shared 1"]
[[package]]
name = "shared"
version = "1"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "shared"
version = "2"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
        self.assertEqual(changes.direct("Cargo.lock", data), {("local", "shared", "1", upstream.CRATES_IO): ""})
        list(changes.compare_lock(self.result, "Cargo.lock", data, None))
        self.assertTrue(any("multiple versions" in w for w in self.result.warnings))
        self.assertFalse(self.result.blocks)

    @patch("changes.project", return_value={"archived": True})
    @patch("upstream.fetch")
    def test_switch_to_git_fork_checks_selected_upstream_even_with_bare_name(self, fetch, project):
        lock = """
[[package]]
name = "local"
version = "1"
dependencies = ["shared"]
[[package]]
name = "shared"
version = "1"
source = "{}"
"""
        old = lock.format(upstream.CRATES_IO)
        fork = lock.format("git+https://github.com/org/fork.git#abc")
        added, = changes.compare_lock(self.result, report.CARGO_LOCK, fork, old)
        changes.inspect_dependency(self.result, *added)
        fetch.assert_not_called()
        project.assert_called_once_with("org/fork")
        self.assertIn("Cargo shared 1: archived org/fork", self.result.blocks)

    def test_cargo_source_qualifier_disambiguates_same_version(self):
        fork = "git+https://github.com/org/fork?branch=main"
        packages = [
            {"name": "local", "version": "1", "dependencies": [f"shared 1 ({fork})"]},
            {"name": "shared", "version": "1", "source": fork + "#abc"},
            {"name": "shared", "version": "1", "source": upstream.CRATES_IO},
        ]
        self.assertEqual(list(upstream.rust_declarations(packages)), [("local", "shared", "1", fork)])
        packages[0]["dependencies"] = ["shared 1"]
        packages.insert(1, {"name": "shared", "version": "1"})
        self.assertEqual(list(upstream.rust_declarations(packages)), [])

    @patch("upstream.fetch")
    def test_custom_registry_needs_manual_review(self, fetch):
        changes.inspect_dependency(self.result, "Cargo", "lib", "1", "", "registry+https://github.com/org/index")
        fetch.assert_not_called()
        self.assertTrue(self.result.warnings)
        self.assertFalse(self.result.blocks)

    @patch("changes.project")
    def test_non_github_fork_with_github_path_needs_manual_review(self, project):
        source = "git+https://mirror.example.org/github.com/owner/project"
        changes.inspect_dependency(self.result, "Cargo", "lib", "1", "", source)
        project.assert_not_called()
        self.assertTrue(self.result.warnings)
        self.assertFalse(self.result.errors)
        self.assertFalse(self.result.blocks)

    def test_repository_mapping_checks_the_host(self):
        for url in ("github.com/org/repo/v2", "git@github.com:org/repo.git",
                    "git+ssh://git@github.com/org/repo.git", "https://GitHub.com/org/repo?branch=main"):
            self.assertEqual(upstream.github_repo(url), "org/repo")
        for url in ("https://example.org/?mirror=/github.com/org/repo",
                    "https://github.com.example.org/org/repo", "https://[broken"):
            self.assertIsNone(upstream.github_repo(url))

    def test_go_skips_indirect_only_for_direct_review(self):
        data = "require (\n a.dev/one v1.2.3\n a.dev/two v1.2.4 // indirect\n)"
        self.assertEqual(len(report.inventory("go.mod", data)), 2)
        self.assertEqual(changes.direct("go.mod", data), {("go.mod", "a.dev/one", "v1.2.3", ""): ""})

    @patch("changes.project", return_value={"archived": True})
    @patch("upstream.npm_info", return_value=(None, {"repository": "git+https://github.com/org/app.git", "version": "1"}))
    def test_archived_blocks(self, _npm, project):
        changes.inspect_dependency(self.result, "npm", "app", "1", "MIT")
        project.assert_called_once_with("org/app")
        self.assertIn("npm app 1: archived org/app", self.result.blocks)

    @patch.dict(upstream.ACCEPTED, {"low-stars": {"org/app": "reviewed"}, "archived": {"org/app": "reviewed"}})
    @patch("changes.project")
    @patch("upstream.project_status", return_value=None)
    @patch("upstream.npm_info", return_value=(None, {"repository": "https://github.com/org/app", "version": "1"}))
    def test_accepted_stars_hide_only_that_warning(self, _npm, status, project):
        project.return_value = {"archived": False, "stargazers_count": 44, "pushed_at": "2026-12-14"}
        changes.inspect_dependency(self.result, "npm", "app", "1", "MIT")
        self.assertFalse(self.result.warnings)
        status.return_value = "Check maintenance notice"
        changes.inspect_dependency(self.result, "npm", "app", "1", "MIT")
        self.assertEqual(self.result.warnings, {"npm app 1: Check maintenance notice"})
        project.return_value = {"archived": True}
        changes.inspect_dependency(self.result, "npm", "app", "1", "MIT")
        self.assertIn("npm app 1: archived org/app", self.result.blocks)

    @patch.dict(upstream.ACCEPTED, unmapped={"https://example.org/lib": "reviewed"})
    @patch("upstream.npm_info")
    def test_accepted_host_covers_neither_a_move_nor_a_missing_repository(self, npm):
        npm.return_value = (None, {"repository": "https://example.org/lib", "version": "1"})
        changes.inspect_dependency(self.result, "npm", "lib", "1", "MIT")
        self.assertFalse(self.result.warnings | self.result.errors)
        for moved in ("https://example.net/lib", None):
            self.result.warnings.clear()
            npm.return_value = (None, {"repository": moved, "version": "1"})
            changes.inspect_dependency(self.result, "npm", "lib", "1", "MIT")
            self.assertEqual(self.result.warnings, {"npm lib 1: verify maintenance manually"})

    @patch("upstream.npm_info", side_effect=OSError("unavailable"))
    def test_outage_alone_warns(self, _npm):
        changes.inspect_dependency(self.result, "npm", "pkg", "1", "MIT")
        self.assertTrue(self.result.errors)
        self.assertFalse(self.result.blocks)

    @patch("upstream.npm_info", side_effect=[(None, {"deprecated": "retired"}), OSError("offline")])
    def test_outage_keeps_confirmed_deprecation(self, _npm):
        with NamedTemporaryFile() as out, patch.dict(os.environ, GITHUB_OUTPUT=out.name):
            changes.inspect_dependency(self.result, "npm", "pkg", "1", "MIT")
            self.result.finish()
            outputs = dict(line.split("=", 1) for line in out.read().decode().splitlines())
        self.assertEqual(outputs["blocked"], "yes")
        self.assertEqual(outputs["status"], "error")
        self.assertIn("deprecated", outputs["details"])

    @patch("upstream.fetch", return_value={"Version": "v2"})
    @patch("upstream.download")
    def test_only_module_deprecation_blocks(self, download, _fetch):
        download.return_value = b"module example.com/foo\n// Deprecated: old requirement\nrequire a v1"
        changes.inspect_dependency(self.result, "Go", "example.com/foo", "v1", "")
        self.assertFalse(self.result.blocks)
        download.return_value = b"// Deprecated: retired\nmodule example.com/foo\n"
        changes.inspect_dependency(self.result, "Go", "example.com/foo", "v1", "")
        self.assertTrue(self.result.blocks)

    @patch("changes.subprocess.run", side_effect=changes.subprocess.TimeoutExpired("npm", 60))
    def test_hanging_install_leaves_the_scan_incomplete(self, run):
        changes.compare_usage(self.result, ["ui"], Path("base"))
        self.assertEqual(self.result.errors, {"ui install"})
        self.assertIsNotNone(run.call_args.kwargs.get("timeout"))

    @patch("changes.npm_install")
    @patch("changes.run_tool", side_effect=[OSError("Knip failed"), {"already disabled"}, {"already disabled", "new"}])
    def test_plugin_regression_survives_another_tool_failure(self, _tool, _install):
        changes.compare_usage(self.result, ["ui"], Path("base"))
        self.assertEqual(self.result.blocks, {"new"})
        self.assertTrue(self.result.errors)

    @patch("changes.unreferenced", side_effect=[True, False])
    @patch("changes.run_tool", side_effect=[{"old"}, {"old", "a", "b"}])
    def test_only_new_corroborated_unused_findings_block(self, _tool, _check):
        changes.compare_usage(self.result, ["rust"], Path("base"))
        self.assertEqual(len(self.result.blocks), 1)
        self.assertEqual(len(self.result.warnings), 1)
        self.assertEqual(self.result.blocks | self.result.warnings, {"a", "b"})

    @patch("changes.time.sleep")
    @patch("upstream.fetch")
    def test_upgraded_cargo_crate_warns_if_yanked(self, fetch, _sleep):
        changes.cargo_crate.cache_clear()
        lock_tpl = """
[[package]]
name = "local"
version = "1"
dependencies = ["lib"]
[[package]]
name = "lib"
version = "{}"
source = "{}"
"""
        old = lock_tpl.format("1.0.0", upstream.CRATES_IO)
        new = lock_tpl.format("1.0.1", upstream.CRATES_IO)
        fetch.return_value = {"versions": [{"num": "1.0.1", "yanked": True}]}
        items = list(changes.compare_lock(self.result, report.CARGO_LOCK, new, old))
        self.assertEqual(items, [("Cargo", "lib", "1.0.1", "", upstream.CRATES_IO, True)])
        changes.inspect_dependency(self.result, *items[0])
        self.assertIn("Cargo lib 1.0.1: yanked", self.result.warnings)

    @patch("changes.time.sleep")
    @patch("changes.subprocess.run")
    @patch("upstream.fetch")
    def test_new_cargo_crate_warns_on_missing_github_owner(self, fetch, run, _sleep):
        changes.cargo_crate.cache_clear()
        fetch.side_effect = [
            {"crate": {"max_stable_version": "1.0.0", "repository": None, "trustpub_only": True},
             "versions": [{"num": "1.0.0", "yanked": False, "license": "MIT"}]},
            {"users": [{"kind": "user", "login": "ghost-user"}]},
        ]
        run.return_value = changes.subprocess.CompletedProcess([], 1, "", "gh: Not Found (HTTP 404)")
        changes.inspect_dependency(self.result, "Cargo", "demo", "1.0.0", "", upstream.CRATES_IO)
        self.assertIn("Cargo demo 1.0.0: crates.io owner 'ghost-user' missing on GitHub", self.result.warnings)
        self.assertIn("Cargo demo 1.0.0: crates.io trusted publishing only", self.result.notes)

    @patch("changes.time.sleep")
    @patch("changes.subprocess.run")
    @patch("upstream.fetch")
    def test_owner_503_and_missing_upgrade_version_record_incomplete(self, fetch, run, _sleep):
        changes.cargo_crate.cache_clear()
        fetch.side_effect = [
            {"crate": {"max_stable_version": "1.0.0", "repository": None},
             "versions": [{"num": "1.0.0", "yanked": False, "license": "MIT"}]},
            {"users": [{"kind": "user", "login": "alice"}]},
        ]
        run.return_value = changes.subprocess.CompletedProcess([], 1, "", "HTTP 503 Service Unavailable")
        changes.inspect_dependency(self.result, "Cargo", "demo2", "1.0.0", "", upstream.CRATES_IO)
        self.assertTrue(any("demo2 1.0.0 owners" in err for err in self.result.errors), self.result.errors)

        changes.cargo_crate.cache_clear()
        fetch.side_effect = [{"versions": [{"num": "1.0.0", "yanked": False}]}]
        changes.inspect_dependency(self.result, "Cargo", "demo3", "9.9.9", "", upstream.CRATES_IO, is_upgrade=True)
        self.assertTrue(any("demo3 9.9.9 upgrade" in err for err in self.result.errors), self.result.errors)
