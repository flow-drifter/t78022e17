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
            "uv --directory tools pip install foo",
            "uv tool install foo",
            "uv tool run foo",
            "uv --directory tools tool run foo",
            "uv sync",
            "uv sync --all-extras",
            "uv --directory tools sync",
            "uv --native-tls sync",
            "/usr/bin/uv sync",
            "uv run script.py",
            "uv run --with foo script.py",
            "uv run --with=foo script.py",
            "uv run --with-requirements requirements.txt script.py",
            "uv run -w foo script.py",
            "uv run --locked -wrequests script.py",
            "uv run --locked --compile-bytecode --with requests script.py",
            "uv run --locked --with foo script.py",
            "uv --directory tools run --with foo script.py",
            "uv --directory tools run --locked --with foo script.py",
            "uv run \\\n    --with foo script.py",
            "pip \\\n    install foo",
            '[\n    "-m",\n    "pip",\n    "install",\n]',
            "      - name: folded\n        run: >-\n          pip\n          install foo\n",
            "      - name: folded-uv\n        run: >\n          uv\n          sync\n",
            "uvx foo",
            "pipx run foo",
            "pipx install foo",
        ]:
            with self.subTest(command):
                self.assertEqual(len(check.check_text(command)), 1, check.check_text(command))

    def test_names_the_line_the_command_starts_on(self):
        self.assertEqual([n for n, _ in check.check_text("a,\nb \\\nc\npip install foo\n")], [4])

    def test_rejects_a_script_with_its_own_dependencies(self):
        self.assertEqual(len(check.check_text("#!/usr/bin/env python3\n# /// script\n# ///\n")), 1)

    def test_accepts_locked_installs_and_other_text(self):
        for line in [
            "uv sync --locked",
            "uv sync --frozen",
            "uv --directory tools sync --locked",
            "uv run --locked script.py",
            "uv run --locked script.py -w",
            "uv run --locked -m unittest -w",
            "uv run --locked -- python3 script.py --with foo",
            "uv run --locked script.py && other --with foo",
            "uv run --no-project script.py",
            "# pip install foo",
            "pip --version",
            "cargo install foo",
            "recipe: pipeline install",
        ]:
            with self.subTest(line):
                self.assertEqual(check.check_text(line), [])


class Files(unittest.TestCase):
    def problems(self, *paths: str, contents: dict[str, str] | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            for p in paths:
                file = Path(tmp, p)
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text((contents or {}).get(p, ""), encoding="utf-8")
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

    def test_checks_third_party_python_imports_against_pyproject_and_uv_lock(self):
        self.assertEqual(
            self.problems("scripts/foo.py", contents={"scripts/foo.py": "import requests\n"}),
            ["scripts/foo.py"],
        )
        pyproject = '[project]\nname = "t"\nversion = "0.1.0"\ndependencies = ["pillow>=13.0.0"]\n'
        uv_lock = 'version = 1\n[[package]]\nname = "pillow"\nversion = "13.0.0"\nsource = { registry = "https://pypi.org/simple" }\n'
        self.assertEqual(
            self.problems(
                "pyproject.toml",
                "uv.lock",
                "scripts/icons.py",
                contents={
                    "pyproject.toml": pyproject,
                    "uv.lock": uv_lock,
                    "scripts/icons.py": "import json\nfrom PIL import Image\n",
                },
            ),
            [],
        )
        # Declared in pyproject.toml but missing from uv.lock.
        self.assertEqual(
            self.problems(
                "pyproject.toml",
                "uv.lock",
                "scripts/icons.py",
                contents={
                    "pyproject.toml": pyproject,
                    "uv.lock": "version = 1\n",
                    "scripts/icons.py": "from PIL import Image\n",
                },
            ),
            ["scripts/icons.py"],
        )
        # Non-Python directories (like `packaging/`) must not mask undeclared third-party imports,
        # and manifests in unrelated sibling projects must not satisfy imports elsewhere.
        self.assertEqual(
            self.problems(
                "packaging/docker/helper.py",
                "other/pyproject.toml",
                "other/uv.lock",
                "scripts/tool.py",
                contents={
                    "packaging/docker/helper.py": "import os\n",
                    "other/pyproject.toml": '[project]\nname = "o"\nversion = "0.1.0"\ndependencies = ["requests>=2.0"]\n',
                    "other/uv.lock": 'version = 1\n[[package]]\nname = "requests"\nversion = "2.32.0"\nsource = { registry = "https://pypi.org/simple" }\n',
                    "scripts/tool.py": "import packaging\nimport requests\n",
                },
            ),
            ["scripts/tool.py", "scripts/tool.py"],
        )


if __name__ == "__main__":
    unittest.main()
