"""Unit tests for scripts/releases.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("releases", ROOT / "scripts" / "releases.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class ReleasesTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "work"
        origin = pathlib.Path(tmp.name) / "origin"
        self.root.mkdir()
        (self.root / "packaging").mkdir()
        self.policy("1.0.0", ["1.0.0", "1.0.1", "1.1.0", "1.1.1"])
        for v in ("1.0.0", "1.0.1", "1.1.0"):
            (self.root / "fixtures/releases" / v).mkdir(parents=True)
            (self.root / "fixtures/releases" / v / "about.json").write_text("{}", encoding="utf-8")
        (self.root / "code.rs").write_text("// until-floor: 1.0.1\n// until-floor: 1.1.0\n// until-floor: 2.0.0\n", encoding="utf-8")
        self.git("init", "-q", "--bare", origin, at=pathlib.Path(tmp.name))
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.org", "commit", "-qm", "x")
        self.git("remote", "add", "origin", origin)
        self.release("1.0.0", "1.0.1", "1.1.0")

    def git(self, *args: object, at: pathlib.Path | None = None) -> None:
        subprocess.run(["git", "-C", at or self.root, *args], check=True, capture_output=True)

    def release(self, *versions: str) -> None:
        for v in versions:
            self.git("push", "-q", "origin", f"HEAD:refs/tags/v{v}")

    def policy(self, floor: str, releases: list[str], version: str | None = None) -> None:
        manifest = f'[workspace.package]\nversion = "{version or releases[-1]}"\n'
        (self.root / "Cargo.toml").write_text(manifest, encoding="utf-8")
        doc = {"upgrade_floor": floor, "releases": releases}
        (self.root / "packaging/upgrade.json").write_text(json.dumps(doc), encoding="utf-8")

    def run_it(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = MOD.main(list(args), self.root)
        return code, out.getvalue().strip(), err.getvalue()

    def test_earlier_releases_are_those_from_the_floor_on(self) -> None:
        self.assertEqual(self.run_it("earlier")[1], '["1.0.0", "1.0.1", "1.1.0"]')
        self.policy("1.1.1", ["1.0.0", "1.1.1"])
        self.assertEqual(self.run_it("earlier")[1], "[]")

    def test_a_release_needs_a_version_without_a_tag_and_earlier_ones_with(self) -> None:
        self.assertEqual(self.run_it("check")[:2], (0, "1.1.1"))
        self.policy("1.0.0", ["1.0.0", "1.0.5", "1.1.1"])
        code, _, err = self.run_it("check")
        self.assertEqual(code, 1)
        self.assertIn("never released: 1.0.5", err)
        self.policy("1.0.0", ["1.0.0", "1.1.0", "1.1.1"])
        code, _, err = self.run_it("check")
        self.assertEqual(code, 1)
        self.assertIn("nothing tests updates from it: 1.0.1", err)
        self.policy("1.0.0", ["1.0.0", "1.0.1"])
        code, _, err = self.run_it("check")
        self.assertEqual(code, 1)
        self.assertIn("released already", err)
        self.policy("1.0.0", ["1.0.0", "1.0.1", "1.1.0", "1.1.1"], version="1.1.1-rc.1")
        code, _, err = self.run_it("check")
        self.assertEqual(code, 1)
        self.assertIn("the version is 1.1.1-rc.1", err)

    def test_the_next_version(self) -> None:
        self.assertEqual(self.run_it("next")[1], "1.1.2")
        self.assertEqual(self.run_it("next", "")[1], "1.1.2")
        self.assertEqual(self.run_it("next", "2.0.0")[1], "2.0.0")
        for bad in ("1.1.1", "1.0.9", "v2.0.0", "2.0"):
            self.assertEqual(self.run_it("next", bad)[0], 1, bad)

    def test_the_floor_goes_up_to_a_release(self) -> None:
        before = (self.root / "packaging/upgrade.json").read_text(encoding="utf-8")
        for bad in ("1.0.0", "0.9.0", "1.1.1", "1.0.2", "x"):
            self.assertEqual(self.run_it("floor", bad)[0], 1, bad)
        self.assertEqual((self.root / "packaging/upgrade.json").read_text(encoding="utf-8"), before)
        code, out, _ = self.run_it("floor", "1.1.0")
        self.assertEqual((code, out), (0, "code.rs:1:// until-floor: 1.0.1\ncode.rs:2:// until-floor: 1.1.0"))
        policy = json.loads((self.root / "packaging/upgrade.json").read_text(encoding="utf-8"))
        self.assertEqual(policy, {"upgrade_floor": "1.1.0", "releases": ["1.0.0", "1.0.1", "1.1.0", "1.1.1"]})
        self.assertEqual([p.name for p in (self.root / "fixtures/releases").iterdir()], ["1.1.0"])


if __name__ == "__main__":
    unittest.main()
