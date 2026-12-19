#!/usr/bin/env python3
"""Tests for the empty-allowlist guard in scripts/check-updater-deps.sh (#150, decision 0001).

cargo-deny allows every crate when `[bans] allow` is empty or missing, so the wrapper must refuse
such a policy before it runs cargo-deny, judging the list as TOML parses it. A stand-in `cargo`
on PATH records whether the wrapper got as far as `cargo deny ... check bans`.
"""

from __future__ import annotations

import os
import pathlib
import re
import stat
import subprocess
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent
WRAPPER = SCRIPTS / "check-updater-deps.sh"
POLICY = SCRIPTS.parent / "apps" / "picket-edge-update" / "deny.toml"

FAKE_CARGO = """#!/bin/sh
# Stand-in for cargo: `cargo deny --version` succeeds; `cargo tree` returns resolved rustix features.
[ "$1 $2" = "deny --version" ] && { echo "cargo-deny 0.0.0-test"; exit 0; }
echo "$*" >> "$FAKE_CARGO_LOG"
if [ "$1" = "tree" ]; then
    printf '%s\\n' 'rustix v1.1.6' 'rustix feature "alloc"' 'rustix feature "default"' 'rustix feature "fs"' 'rustix feature "std"'
    if [ -n "${FAKE_EXTRA_RUSTIX_FEATURE:-}" ]; then
        printf 'rustix feature "%s"\\n' "$FAKE_EXTRA_RUSTIX_FEATURE"
    fi
    exit 0
fi
exit 0
"""


class CheckUpdaterDepsGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        root = pathlib.Path(self.dir.name)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        cargo = bin_dir / "cargo"
        cargo.write_text(FAKE_CARGO)
        cargo.chmod(cargo.stat().st_mode | stat.S_IXUSR)
        self.root = root
        self.log = root / "cargo.log"
        self.env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}", FAKE_CARGO_LOG=str(self.log))

    def run_guard(self, policy_text: str) -> subprocess.CompletedProcess[str]:
        policy = self.root / "deny.toml"
        policy.write_text(policy_text)
        env = dict(self.env, CHECK_UPDATER_DEPS_POLICY=str(policy))
        return subprocess.run(["sh", str(WRAPPER)], env=env, capture_output=True, text=True, check=False)

    def deny_ran(self) -> bool:
        return self.log.exists() and "check bans" in self.log.read_text()

    def assert_refused(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("check-updater-deps:", result.stderr)
        self.assertFalse(self.deny_ran(), "cargo-deny ran with a policy the guard should refuse")

    def test_the_checked_in_policy_passes(self) -> None:
        result = self.run_guard(POLICY.read_text())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.deny_ran())
        log = self.log.read_text()
        self.assertIn(f"--config {self.root / 'deny.toml'}", log)
        self.assertIn("--features package-ci", log)
        self.assertIn("apps/picket-edge-helper/deny.toml", log)
        self.assertIn("apps/picket-unifi-guard/deny.toml", log)

    def test_an_empty_allow_list_fails(self) -> None:
        text = re.sub(r"(?ms)^allow = \[.*?^\]", "allow = []", POLICY.read_text())
        self.assertIn("allow = []", text)
        self.assert_refused(self.run_guard(text))

    def test_an_allow_list_of_comments_only_fails(self) -> None:
        # Every entry kept, as a comment: TOML reads an empty array.
        text = re.sub(r"(?m)^(\s*)(\{ crate = )", r"\1# \2", POLICY.read_text())
        self.assertIn('# { crate = "serde"', text)
        self.assert_refused(self.run_guard(text))

    def test_a_missing_allow_list_fails(self) -> None:
        text = re.sub(r"(?ms)^allow = \[.*?^\]\n", "", POLICY.read_text())
        self.assertNotIn("allow =", text)
        self.assert_refused(self.run_guard(text))

    def test_a_policy_that_is_not_toml_fails(self) -> None:
        self.assert_refused(self.run_guard(POLICY.read_text() + "\nallow = [\n"))

    def test_disallowed_resolved_rustix_feature_fails(self) -> None:
        policy = self.root / "deny.toml"
        policy.write_text(POLICY.read_text())
        env = dict(self.env, CHECK_UPDATER_DEPS_POLICY=str(policy), FAKE_EXTRA_RUSTIX_FEATURE="net")
        result = subprocess.run(["sh", str(WRAPPER)], env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("disallowed rustix feature", result.stderr)
        self.assertFalse(self.deny_ran())


if __name__ == "__main__":
    unittest.main()
