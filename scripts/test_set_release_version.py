"""Unit tests for scripts/set-release-version.py, on this repository's own files."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("set_release_version", ROOT / "scripts" / "set-release-version.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)
NPM = [f"{folder}/{name}" for folder in MOD.NPM for name in ("package.json", "package-lock.json")]
OTHERS = ["Cargo.toml", "packaging/upgrade.json", "ui/src/api/openapi.json", MOD.WORKLOAD, *NPM]
OLD = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
RELEASE = OLD.partition("-")[0]
NEW = "987.6.5"


def packages(text: str) -> list[tuple[str, str, str | None]]:
    return [(p["name"], p["version"], p.get("source")) for p in tomllib.loads(text)["package"]]


class SetReleaseVersionTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        listed = subprocess.run(["git", "-C", ROOT, "ls-files", "Cargo.lock", "*/Cargo.lock"],
                                check=True, capture_output=True, text=True).stdout
        self.locks = listed.split()
        for name in [*self.locks, *OTHERS]:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, self.root / name)
        for command in (["init", "-q"], ["add", "."]):
            subprocess.run(["git", "-C", self.root, *command], check=True)

    def run_it(self, *args: str) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            return MOD.main(list(args), self.root), err.getvalue()

    def files(self) -> dict[str, str]:
        return {name: (self.root / name).read_text(encoding="utf-8") for name in [*self.locks, *OTHERS]}

    def policy(self, floor: str, releases: list[str]) -> None:
        (self.root / "packaging/upgrade.json").write_text(
            json.dumps({"upgrade_floor": floor, "releases": releases}), encoding="utf-8")

    def test_every_place_gets_the_version_and_nothing_else_changes(self) -> None:
        before = self.files()
        # The root lockfile also has the reference modules of fixtures/provider-workspace.
        members = {name for name, _, source in packages(before["Cargo.lock"])
                   if source is None and name.startswith("picket-")} | {"picket-workload"}
        self.assertEqual(self.run_it(NEW), (0, ""))
        after = self.files()
        for lock in self.locks:
            want = [(n, NEW if n in members and s is None else v, s) for n, v, s in packages(before[lock])]
            self.assertEqual(packages(after[lock]), want, lock)
        policy, was = (json.loads(files["packaging/upgrade.json"]) for files in (after, before))
        self.assertEqual(policy, {"upgrade_floor": was["upgrade_floor"], "releases": [*was["releases"], NEW]})
        for name in set(before) - {"packaging/upgrade.json"}:
            changed = [(a, b) for a, b in zip(before[name].splitlines(), after[name].splitlines(), strict=True) if a != b]
            self.assertTrue(all(a.replace(OLD, NEW) == b for a, b in changed), name)
        for name in OTHERS:
            self.assertNotEqual(before[name], after[name], name)
        # The next one starts from there.
        self.assertEqual(self.run_it("987.6.6")[0], 0)

    def test_no_manifest_keeps_the_old_version(self) -> None:
        """A new place that names the workspace's version has to be added to the script."""
        self.assertEqual(self.run_it(NEW)[0], 0)
        changed = {name for name, text in self.files().items() if NEW in text}
        listed = subprocess.run(["git", "-C", ROOT, "ls-files", "*Cargo.toml", "*package.json"],
                                check=True, capture_output=True, text=True).stdout.split()
        ours = re.compile(rf'^(?:  "version": |version = |picket-[\w-]+ = .*version = )"{re.escape(OLD)}"', re.MULTILINE)
        kept = [name for name in listed if name not in changed and not name.startswith("fixtures/")
                and ours.search((ROOT / name).read_text(encoding="utf-8"))]
        self.assertEqual(kept, [])

    def test_the_programs_read_versions_the_same_way(self) -> None:
        table = json.loads((ROOT / "crates/picket-version/versions.json").read_text(encoding="utf-8"))
        for version in table["ascending"]:
            self.assertEqual(MOD.parts(version), tuple(map(int, version.partition("-")[0].split("."))))
        for version in table["malformed"]:
            with self.assertRaises(ValueError, msg=version):
                MOD.parts(version)

    def test_a_pre_release_leaves_the_list_of_releases(self) -> None:
        before = self.files()
        versions = [f"{RELEASE}-test.3", f"{RELEASE}-test.4", f"{RELEASE}-test.2", RELEASE]
        if OLD != RELEASE:
            versions.append(OLD)
        for old, new in zip([OLD, *versions], versions, strict=False):
            was = self.files()
            self.assertEqual(self.run_it(new), (0, ""))
            changed = {name for name, text in self.files().items() if text != was[name]}
            self.assertLessEqual(set(OTHERS) - {"packaging/upgrade.json"}, changed)
            self.assertNotIn("packaging/upgrade.json", changed)
            sdk = f'picket-provider-sdk = {{ path = "crates/picket-provider-sdk", version = "{new}" }}'
            self.assertIn(sdk, self.files()["Cargo.toml"], old)
        self.assertEqual(self.files(), before)
        self.assertEqual(self.run_it(f"{RELEASE}-test.3")[0], 0)
        self.assertEqual(self.run_it(NEW)[0], 0)
        policy = json.loads(self.files()["packaging/upgrade.json"])
        self.assertEqual(policy["releases"], [*json.loads(before["packaging/upgrade.json"])["releases"], NEW])

    def test_a_refusal_writes_nothing(self) -> None:
        before = self.files()
        self.assertEqual(self.run_it("--replace", f"{RELEASE}-rc.1")[0], 1)
        for bad in ("1.2", "1.2.3.4", "v1.2.3", "01.2.3", f"{NEW}-rc.1", f"{RELEASE}-01", f"{RELEASE}+build.3", "", "0.0.0", OLD):
            code, err = self.run_it(bad)
            self.assertEqual((code, self.files()), (1, before), bad)
            self.assertIn("set-release-version: ", err)

    def test_replace_takes_the_place_of_an_unreleased_version(self) -> None:
        self.policy("0.0.1", ["0.0.1", RELEASE])
        self.assertEqual(self.run_it("--replace", NEW)[0], 0)
        policy = json.loads(self.files()["packaging/upgrade.json"])
        self.assertEqual(policy, {"upgrade_floor": "0.0.1", "releases": ["0.0.1", NEW]})

    def test_the_floor_cannot_be_replaced(self) -> None:
        self.policy(RELEASE, [RELEASE])
        code, err = self.run_it("--replace", NEW)
        self.assertEqual(code, 1)
        self.assertIn("floor", err)


if __name__ == "__main__":
    unittest.main()
