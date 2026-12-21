#!/usr/bin/env python3
"""Unit tests for scripts/ci-rust-tests.sh and the workflow steps that call it.

A stub `cargo` records its arguments, so nothing is compiled.
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = "scripts/ci-rust-tests.sh"
WORKFLOWS = ROOT / ".github" / "workflows"
NEXTEST = ["nextest", "{command}", "--profile", "ci", "--cargo-profile", "ci", "--locked"]

STUB = """#!/bin/sh
for arg do printf '%s\\n' "$arg"; done > "$CARGO_ARGS"
"""


def workspace_packages() -> set[str]:
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    names = set()
    for member in manifest["workspace"]["members"]:
        package = tomllib.loads((ROOT / member / "Cargo.toml").read_text(encoding="utf-8"))
        names.add(package["package"]["name"])
    return names


def option_values(args: list[str], option: str) -> list[str]:
    """The values nextest itself sees for `option`: those before any `--`."""
    if "--" in args:
        args = args[: args.index("--")]
    return [args[i + 1] for i, arg in enumerate(args[:-1]) if arg == option]


class Recorder:
    """Runs shell commands from the repository root against the recording cargo."""

    def __init__(self, tmp: pathlib.Path) -> None:
        self.tmp = tmp
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        cargo = bin_dir / "cargo"
        cargo.write_text(STUB, encoding="utf-8")
        cargo.chmod(0o755)
        self.env = {
            key: value for key, value in os.environ.items() if key != "EDGE_PACKAGES"
        }
        self.env["PATH"] = f"{bin_dir}{os.pathsep}{self.env.get('PATH', '')}"
        self.env["CARGO_ARGS"] = str(tmp / "args")
        self.env["RUNNER_TEMP"] = str(tmp / "runner")

    def run(self, command: str, shell: str = "sh", **env: str) -> list[str]:
        recorded = self.tmp / "args"
        recorded.unlink(missing_ok=True)
        result = subprocess.run(
            [shell, "-c", command],
            cwd=ROOT,
            env={**self.env, **env},
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(f"{command!r} failed: {result.stderr}")
        if not recorded.exists():
            raise AssertionError(f"{command!r} never ran cargo")
        return recorded.read_text(encoding="utf-8").splitlines()


def callers(workflow: str) -> list[str]:
    """The shell lines of a workflow that run the selection script."""
    lines = []
    for line in (WORKFLOWS / workflow).read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if SCRIPT in text and not text.startswith(("#", "- ")):
            lines.append(text.removeprefix("run:").strip())
    return lines


def path_filter(name: str) -> list[str]:
    """The paths listed under one of ci.yml's dorny/paths-filter filters."""
    text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    match = re.search(rf"^ {{12}}{name}:\n((?: {{14}}.*\n)+)", text, re.MULTILINE)
    if match is None:
        raise AssertionError(f"no {name} filter in ci.yml")
    return [line.strip().removeprefix("- ").strip("'") for line in match[1].splitlines()]


class CiRustTestsTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cargo = Recorder(pathlib.Path(tmp.name))

    def selections(self) -> tuple[list[str], list[str]]:
        rest = self.cargo.run(f"{SCRIPT} archive --archive-file rest.tar.zst")
        edge = self.cargo.run(f"{SCRIPT} edge archive --archive-file edge.tar.zst")
        return rest, edge

    def test_runs_locally_without_edge_packages_in_the_environment(self) -> None:
        args = self.cargo.run(f"{SCRIPT} -E 'test(x)' -- --nocapture")
        expected = [part.format(command="run") for part in NEXTEST]
        self.assertEqual(args[: len(expected)], expected)
        self.assertEqual(args[len(expected)], "--workspace")
        # The caller's arguments come last, so test binary arguments after `--` still work.
        self.assertEqual(args[-4:], ["-E", "test(x)", "--", "--nocapture"])
        self.assertIn("picket-edge", option_values(args, "--exclude"))

        edge = self.cargo.run(f"{SCRIPT} edge -- --nocapture")
        self.assertEqual(edge[: len(expected)], expected)
        self.assertNotIn("--workspace", edge)
        self.assertEqual(edge[-2:], ["--", "--nocapture"])
        self.assertIn("picket-edge", option_values(edge, "--package"))

    def test_the_two_sides_split_the_workspace(self) -> None:
        rest, edge = self.selections()
        archive = [part.format(command="archive") for part in NEXTEST]
        self.assertEqual(rest[: len(archive)], archive)
        self.assertEqual(edge[: len(archive)], archive)
        excluded = option_values(rest, "--exclude")
        packaged = option_values(edge, "--package")
        self.assertEqual(excluded, packaged)
        self.assertEqual(len(set(packaged)), len(packaged))
        workspace = workspace_packages()
        self.assertLessEqual(set(packaged), workspace)
        self.assertTrue(workspace - set(packaged), "the x86_64 side must keep packages")
        # The edge ships these: the helper protocol and the lookup modules it links.
        for package in ("picket-helper-api", "picket-lookup-dns", "picket-lookup-http-json"):
            self.assertIn(package, packaged)

    def test_workflows_select_through_the_script(self) -> None:
        rest, edge = self.selections()
        edge_packages = sorted(option_values(edge, "--package"))
        self.assertNotIn("picket-schedule", option_values(rest, "--exclude"))
        # ci.yml runs the schedule tests in a job of their own; coverage.yml counts them.
        x86_64_excluded = {
            "ci.yml": sorted([*edge_packages, "picket-schedule"]),
            "coverage.yml": edge_packages,
        }
        for workflow in ("ci.yml", "coverage.yml"):
            text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
            self.assertNotIn("EDGE_PACKAGES", text, f"{workflow} keeps its own package list")
            lines = callers(workflow)
            self.assertEqual(len(lines), 2, f"{workflow}: {lines}")
            seen = set()
            for line in lines:
                args = self.cargo.run(line, shell="bash", archive="tests.tar.zst")
                self.assertEqual(args[1], "archive", line)
                (archive_file,) = option_values(args, "--archive-file")
                self.assertTrue(archive_file.endswith(".tar.zst"), line)
                if "--workspace" in args:
                    seen.add("x86_64")
                    excluded = sorted(option_values(args, "--exclude"))
                    self.assertEqual(excluded, x86_64_excluded[workflow], line)
                else:
                    seen.add("arm64")
                    self.assertEqual(sorted(option_values(args, "--package")), edge_packages, line)
            self.assertEqual(seen, {"x86_64", "arm64"}, workflow)

    def test_a_change_to_the_list_selects_both_test_jobs(self) -> None:
        self.assertIn(SCRIPT, path_filter("rust"))
        self.assertIn(SCRIPT, path_filter("edge"))


if __name__ == "__main__":
    unittest.main()
