#!/usr/bin/env python3
"""Fails on a Python dependency that OSV-Scanner (scripts/check-osv.sh) can't see.

The scan reads Python lockfiles and requirements files. A package named only somewhere else is
never checked for advisories or malware reports, on a PR or daily. Reported in tracked files:
- a `pyproject.toml` or `Pipfile` with no lockfile beside it;
- a `setup.py`, a `setup.cfg`, or a text file in a `requirements/` directory;
- an install command that names packages (`pip install foo`, `pipx run foo`, `uvx foo`, ...).
  `pip install -r requirements.txt` passes: the scan reads that file;
- a script with its own dependency block (`# /// script`).

Skipped: Markdown, and comments other than `# /// script`.

Usage: check-python-deps.py. Exits 1 on a finding.
"""

from __future__ import annotations

import re
import subprocess
import sys
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

# What a manifest needs beside it: the lockfiles OSV-Scanner reads (the same names are in
# check-osv.sh and in ci.yml's `deps` filter).
LOCKS = {
    "pyproject.toml": ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "pylock.*.toml"),
    "Pipfile": ("Pipfile.lock",),
}
# These hold the commands as patterns and test cases.
SKIPPED = {"scripts/check-python-deps.py", "scripts/test_check_python_deps.py"}

HINT = "declare the package in a pyproject.toml, commit its uv.lock and install with `uv sync --locked`"

# Quotes, commas and brackets become spaces, so `["pip", "install", "foo"]` reads as a command.
PLAIN = str.maketrans("\"'`,[]()", " " * 8)
PIP = re.compile(r"(?<![\w-])pip[\d.]*[ \t]+(?:-\S+[ \t]+)*install\b(?P<args>[^\n;&|#]*)")
RUNNER = re.compile(
    r"(?<![\w-])(?:pipx[ \t]+(?:install|inject|run)\b|uvx[ \t]+\S|uv[ \t]+tool[ \t]+(?:install|run)\b)"
)
UV_RUN = re.compile(r"(?<![\w-])uv[ \t]+run\b(?P<args>[^\n;&|#]*)")
INLINE = re.compile(r"^#[ \t]*///[ \t]*script\b", re.M)


def check_path(path: str, tracked: set[str]) -> str | None:
    p = PurePosixPath(path)
    if p.name in LOCKS:
        beside = [PurePosixPath(t).name for t in tracked if PurePosixPath(t).parent == p.parent]
        if not any(fnmatchcase(name, lock) for name in beside for lock in LOCKS[p.name]):
            return f"{p.name} has no lockfile beside it"
    if p.name in ("setup.py", "setup.cfg"):
        return f"OSV-Scanner doesn't read {p.name}"
    if p.parent.name == "requirements" and p.suffix == ".txt" and "requirements" not in p.name:
        return "OSV-Scanner reads requirements files by name (*requirements*.txt), not by directory"
    return None


def scanned(file: str) -> bool:
    return fnmatchcase(PurePosixPath(file).name, "*requirements*.txt")


def pip_reads_only_files(args: str) -> bool:
    """Whether `pip install` names requirements files the scan reads, and no package."""
    words, files = iter(args.replace("--requirement", "-r").split()), 0
    for word in words:
        if word.startswith("-r"):  # `-r FILE`, `-rFILE` or `-r=FILE`
            if not scanned(word[2:].lstrip("=") or next(words, "")):
                return False
            files += 1
        elif not word.startswith("-"):
            return False
    return files > 0


def uv_run_adds_a_package(args: str) -> bool:
    """Whether `uv run` has a `--with...` option other than a requirements file the scan reads."""
    words = iter(args.replace("--with-requirements=", "--with-requirements ").split())
    return any(
        word.startswith("--with") and not (word == "--with-requirements" and scanned(next(words, "")))
        for word in words
    )


def check_text(text: str) -> list[tuple[int, str]]:
    plain = text.translate(PLAIN)
    installs = list(RUNNER.finditer(plain))
    installs += [m for m in PIP.finditer(plain) if not pip_reads_only_files(m["args"])]
    installs += [m for m in UV_RUN.finditer(plain) if uv_run_adds_a_package(m["args"])]
    found = [(m, "installs a package no lockfile lists") for m in installs if not in_comment(plain, m.start())]
    found += [(m, "declares dependencies inside a script") for m in INLINE.finditer(text)]
    return sorted((text.count("\n", 0, m.start()) + 1, what) for m, what in found)


def in_comment(text: str, pos: int) -> bool:
    line = text[text.rfind("\n", 0, pos) + 1 : pos].lstrip()
    return line.startswith(("#", "//"))


def check(root: Path) -> list[str]:
    ls = subprocess.run(["git", "-C", root, "ls-files", "-z"], check=True, capture_output=True, text=True)
    tracked = set(ls.stdout.split("\0")) - {""}
    problems = []
    for path in sorted(tracked):
        if what := check_path(path, tracked):
            problems.append(f"{path}: {what}")
        file = root / path
        if path in SKIPPED or file.suffix == ".md" or file.is_symlink() or not file.is_file():
            continue
        text = file.read_text(encoding="utf-8", errors="replace")
        problems += [f"{path}:{line}: {what}" for line, what in check_text(text)]
    return problems


def main() -> int:
    problems = check(Path(__file__).resolve().parent.parent)
    for p in problems:
        print(f"{p}; {HINT}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
