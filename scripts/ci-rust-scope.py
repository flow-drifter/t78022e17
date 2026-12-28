#!/usr/bin/env python3
"""Picks the Rust jobs that a change needs, by which crates depend on the changed ones.

    scripts/ci-rust-scope.py < <changed paths, a JSON list>   prints `name=value` lines

Without a list, as on main, everything is needed.

The manifests decide, so there is no list of crates to keep. A path outside every crate, such as Cargo.lock
or fixtures/, needs everything.

  core       true: the x86-64 suite (picket-core and what it is built from)
  packages   otherwise, the changed crates of the x86-64 side and their users, as cargo's `-p` arguments
  real_edge  otherwise, if the edge changed: a nextest filter for core's tests that run a real edge
  checks     JSON list of the other jobs: doctests, schedule, provider
  doctests   cargo's arguments for the affected crates that have runnable examples in their documentation

Core depends on the edge only for those tests, so a change to the edge doesn't run the rest of core's.
"""

import json
import re
import sys
import tomllib
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE, EDGE = "picket-core", "picket-edge"
# picket-rules compiles in the list, which is kept with core's data.
SHARED_DATA = {"apps/picket-core/data/public_suffix_list.dat": "picket-rules"}
# A unit test of core compares the UI's copy of the API document with the code's.
READ_BY_CORE = {"ui/src/api/openapi.json"}
REAL_EDGE = re.compile(r"\b(picket_edge|real_edge)\b")
MANIFEST = "Cargo.toml"
# rustdoc runs a fenced block that names no other language.
RUST_BLOCK = re.compile(r"(rust|should_panic|no_run|compile_fail|edition\d+|E\d+|test_harness|standalone_crate)?([,\s]|$)")


class Workspace:
    def __init__(self, root: Path) -> None:
        self.dirs: dict[str, str] = {}
        self.built_from: dict[str, set[str]] = {}
        self.tested_with: dict[str, set[str]] = {}
        manifests = {}
        for member in tomllib.loads((root / MANIFEST).read_text(encoding="utf-8"))["workspace"]["members"]:
            manifest = tomllib.loads((root / member / MANIFEST).read_text(encoding="utf-8"))
            manifests[manifest["package"]["name"]] = manifest
            self.dirs[manifest["package"]["name"]] = member
        for name, manifest in manifests.items():
            tables = [manifest, *manifest.get("target", {}).values()]

            def used(*kinds: str, tables: list = tables) -> set[str]:
                return {
                    spec.get("package", dep) if isinstance(spec, dict) else dep
                    for table in tables
                    for kind in kinds
                    for dep, spec in table.get(kind, {}).items()
                } & manifests.keys()

            self.built_from[name] = used("dependencies", "build-dependencies") - {name}
            self.tested_with[name] = used("dev-dependencies") - {name}
        self.documented = {n for n, d in self.dirs.items() if any(has_example(f) for f in (root / d / "src").rglob("*.rs"))}

    def owner(self, path: str) -> str | None:
        """The crate whose directory holds `path`."""
        inside = [n for n, d in self.dirs.items() if path.startswith(d + "/")]
        return max(inside, key=lambda n: len(self.dirs[n]), default=None)

    def built_with(self, crates: set[str]) -> set[str]:
        """`crates` and every crate built from one of them."""
        reached = set(crates)
        while more := {n for n, deps in self.built_from.items() if n not in reached and deps & reached}:
            reached |= more
        return reached


def has_example(file: Path) -> bool:
    inside = False
    for line in file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        text = line[3:].strip() if line.startswith(("///", "//!")) else ""
        if text.startswith(("```", "~~~")):
            if not inside and RUST_BLOCK.match(text.lstrip("`~").strip()):
                return True
            inside = not inside
    return False


def edge_side(root: Path) -> set[str]:
    """The packages that the arm64 jobs test."""
    script = (root / "scripts/ci-rust-tests.sh").read_text(encoding="utf-8")
    return set(re.search(r"^edge_packages='([^']+)'", script, re.MULTILINE)[1].split())


def real_edge_tests(root: Path) -> str:
    """A nextest filter for the modules of core's integration tests that name the edge's crate or the helpers
    that start one."""
    tests = root / "apps/picket-core/tests"
    modules = set()
    for file in tests.rglob("*.rs"):
        path = file.relative_to(tests).with_suffix("")
        if path.parts[0] in ("common", "main", "alloc") or not REAL_EDGE.search(file.read_text(encoding="utf-8")):
            continue
        modules.add("::".join(path.parts[:-1] if path.name == "mod" else path.parts))
    return f"binary_id(=picket-core::integration) & test(/^({'|'.join(sorted(modules))})::/)"


def changed_crates(workspace: Workspace, changed: Iterable[str]) -> set[str]:
    """The crates that hold the changed paths, or every crate if one of the paths is in none."""
    crates = set()
    for path in changed:
        owner = CORE if path in READ_BY_CORE else workspace.owner(path)
        if owner is None:
            return set(workspace.dirs)
        crates |= {owner, SHARED_DATA.get(path, owner)}
    return crates


def scope(changed: list[str] | None, root: Path = ROOT) -> dict[str, str]:
    workspace = Workspace(root)
    crates = set(workspace.dirs) if changed is None else changed_crates(workspace, changed)
    built = workspace.built_with(crates)
    affected = built | {n for n, deps in workspace.tested_with.items() if (deps - {EDGE} if n == CORE else deps) & built}
    core = CORE in affected
    examples = sorted(affected & workspace.documented)
    others = affected - edge_side(root) - {"picket-schedule"}
    checks = {
        "doctests": examples,
        "schedule": "picket-schedule" in affected,
        # The downstream workspace's own modules use only the SDK. Its checks of the crate graph read manifests.
        "provider": "picket-provider-sdk" in crates or any(path.endswith(MANIFEST) for path in changed or ()),
    }
    return {
        "core": "true" if core else "false",
        "packages": "" if core else packages(others),
        "real_edge": real_edge_tests(root) if EDGE in built and not core else "",
        "checks": json.dumps([name for name, needed in checks.items() if needed], separators=(",", ":")),
        "doctests": packages(examples),
    }


def packages(crates: Iterable[str]) -> str:
    return " ".join(f"-p {name}" for name in sorted(crates))


def main() -> None:
    changed = sys.stdin.read().strip()
    for name, value in scope(json.loads(changed) if changed else None).items():
        print(f"{name}={value}")


if __name__ == "__main__":
    main()
