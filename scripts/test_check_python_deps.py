"""Tests for check-python-deps.py: CI rejects a Python dependency OSV-Scanner can't see."""

import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check", HERE / "check-python-deps.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class Commands(unittest.TestCase):
    def test_rejects_installs_without_a_lockfile(self):
        for command in [
            "pip install foo",
            "pip3 install --upgrade foo==1.0",
            "RUN python3 -m pip install foo",
            "/opt/venv/bin/pip install foo",
            "pip --no-cache-dir install foo",
            'RUN ["pip", "install", "foo"]',
            'subprocess.run([sys.executable, "-m", "pip", "install", "foo"])',
            "apt-get update && pip install foo",
            "pip install -r requirements.txt",
            "pip install -r https://example.com/requirements.txt",
            "pip install -r requirements.txt --editable=git+https://example.com/foo.git",
            "uv pip install foo",
            "uv pip sync deps.txt",
            "uv tool install foo",
            "uv tool run foo",
            "uv run --with foo script.py",
            "uv run --with=foo script.py",
            "uv run --with-requirements requirements.txt script.py",
            "uv run -w foo script.py",
            "uv run \\\n    --with foo script.py",
            "pip \\\n    install foo",
            '[\n    "-m",\n    "pip",\n    "install",\n]',
            "uvx foo",
            "pipx run foo",
            "pipx install foo",
        ]:
            with self.subTest(command):
                self.assertEqual(len(check.check_text(command)), 1)

    def test_names_the_line_the_command_starts_on(self):
        self.assertEqual([n for n, _ in check.check_text("a,\nb \\\nc\npip install foo\n")], [4])

    def test_rejects_a_script_with_its_own_dependencies(self):
        self.assertEqual(len(check.check_text("#!/usr/bin/env python3\n# /// script\n# ///\n")), 1)

    def test_accepts_locked_installs_and_other_text(self):
        for line in [
            "uv sync --locked",
            "uv run --locked script.py",
            "uv run script.py && other --with foo",
            "# pip install foo",
            "pip --version",
            "cargo install foo",
            "recipe: pipeline install",
        ]:
            with self.subTest(line):
                self.assertEqual(check.check_text(line), [])


class Files(unittest.TestCase):
    def problems(self, *paths: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            for p in paths:
                file = Path(tmp, p)
                file.parent.mkdir(parents=True, exist_ok=True)
                file.touch()
            subprocess.run(["git", "-C", tmp, "init", "-q"], check=True)
            subprocess.run(["git", "-C", tmp, "add", "-A"], check=True)
            return [p.split(":")[0] for p in check.check(Path(tmp))]

    def test_a_manifest_needs_a_lockfile_beside_it(self):
        self.assertEqual(self.problems("a/pyproject.toml", "uv.lock"), ["a/pyproject.toml"])
        self.assertEqual(self.problems("a/Pipfile", "a/uv.lock"), ["a/Pipfile"])
        self.assertEqual(self.problems("Pipfile", "Pipfile.lock"), [])
        for lock in ["uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "pylock.dev.toml"]:
            self.assertEqual(self.problems("a/pyproject.toml", f"a/{lock}"), [], lock)

    def test_rejects_files_the_scan_does_not_read(self):
        for path in ["setup.py", "a/setup.cfg", "requirements/dev.txt"]:
            self.assertEqual(self.problems(path), [path])
        self.assertEqual(self.problems("requirements.txt", "a/dev-requirements.txt"), [])


if __name__ == "__main__":
    unittest.main()
