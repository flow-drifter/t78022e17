"""Unit tests for scripts/ci-rust-scope.py, on this workspace."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("ci_rust_scope", ROOT / "scripts" / "ci-rust-scope.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class RustScopeTests(unittest.TestCase):
    def test_core_and_what_it_is_built_from_need_the_whole_suite(self) -> None:
        for path in (
            "apps/picket-core/src/lib.rs",
            "crates/picket-release/src/lib.rs",
            "providers/download/http/src/lib.rs",
            # Only core's tests use this crate's `testkit`, but core itself is built from it too.
            "crates/picket-unifi/src/lib.rs",
            # Core's copy of the API document, and data that a shared crate compiles in.
            "ui/src/api/openapi.json",
            "apps/picket-core/data/public_suffix_list.dat",
        ):
            with self.subTest(path):
                scope = MOD.scope([path])
                self.assertEqual((scope["core"], scope["packages"], scope["real_edge"]), ("true", "", ""))

    def test_an_edge_change_runs_only_the_core_tests_with_a_real_edge(self) -> None:
        # The edge is built from its updater. Only its own tests use the helper.
        for crate, real_edge in (("picket-edge", True), ("picket-edge-update", True), ("picket-edge-helper", False)):
            with self.subTest(crate):
                scope = MOD.scope([f"apps/{crate}/src/lib.rs"])
                self.assertEqual((scope["core"], scope["packages"], scope["checks"]), ("false", "", "[]"))
                self.assertEqual("edges::e2e" in scope["real_edge"], real_edge)

    def test_the_real_edge_filter_covers_every_module_that_names_the_edge(self) -> None:
        modules = re.search(r"\^\(([^)]*)\)", MOD.real_edge_tests(ROOT))[1].split("|")
        tests = ROOT / "apps/picket-core/tests"
        for file in tests.rglob("*.rs"):
            path = file.relative_to(tests)
            if path.parts[0] == "common" or "picket_edge" not in file.read_text(encoding="utf-8"):
                continue
            module = "::".join(path.with_suffix("").parts).removesuffix("::mod")
            self.assertTrue(any(f"{module}::".startswith(f"{m}::") for m in modules), module)
        # The helpers that start one are in a module of their own, by whose name their users are found.
        for file in (tests / "common").glob("*.rs"):
            if file.name != "real_edge.rs":
                self.assertNotIn("picket_edge", file.read_text(encoding="utf-8"), file.name)

    def test_a_crate_that_core_does_not_use_runs_alone(self) -> None:
        scope = MOD.scope(["apps/picket-unifi-guard/src/main.rs"])
        self.assertEqual((scope["core"], scope["packages"], scope["real_edge"]), ("false", "-p picket-unifi-guard", ""))

    def test_the_other_jobs_follow_their_crates(self) -> None:
        for path, checks in (
            ("crates/picket-schedule/src/lib.rs", ["schedule"]),
            ("crates/picket-provider-sdk/src/lib.rs", ["schedule", "provider"]),
            ("apps/picket-core/Cargo.toml", ["provider"]),
            ("apps/picket-core/src/lib.rs", []),
        ):
            with self.subTest(path):
                self.assertEqual(json.loads(MOD.scope([path])["checks"]), checks)

    def test_a_path_outside_every_crate_needs_everything(self) -> None:
        everything = MOD.scope(None)
        self.assertEqual(everything["core"], "true")
        self.assertEqual(json.loads(everything["checks"]), ["schedule", "provider"])
        for path in ("Cargo.lock", "fixtures/wire/x.txt", "packaging/firmware.json", ".github/workflows/ci.yml"):
            with self.subTest(path):
                self.assertEqual(MOD.scope(["apps/picket-edge/src/lib.rs", path]), everything)

    def test_doctests_run_where_the_documentation_has_an_example(self) -> None:
        for text, found in (
            ("/// ```\n/// let x = 1;\n/// ```\n", True),
            ("//! ```no_run\n//! ```\n", True),
            ("/// ~~~rust,should_panic\n/// ~~~\n", True),
            ("/// ```ignore\n/// ```\n", False),
            ("/// ```text\n/// ```\n", False),
            ("/// ```json\n/// {}\n/// ```\n/// ```\n/// 1;\n/// ```\n", True),
            ("// ```\n", False),
        ):
            with self.subTest(text), tempfile.TemporaryDirectory() as tmp:
                file = pathlib.Path(tmp) / "x.rs"
                file.write_text(text, encoding="utf-8")
                self.assertEqual(MOD.has_example(file), found)


if __name__ == "__main__":
    unittest.main()
