#!/usr/bin/env python3
"""Fails on a Python dependency that OSV-Scanner (scripts/check-osv.sh) can't see.

The scan reads Python lockfiles and requirements files. A package named only somewhere else is
never checked for advisories or malware reports, on a PR or daily. Reported in tracked files:
- a `pyproject.toml` or `Pipfile` with no lockfile beside it;
- a `setup.py`, a `setup.cfg`, or a text file in a `requirements/` directory;
- an install command other than `uv sync`: `pip install`, `uv pip sync`, `pipx run`, `uvx`,
  `uv run --with`, ... Even one that only reads a requirements file: its options can also name
  packages, URLs and files that aren't in the repository;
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
INSTALLS = [
    re.compile(r"(?<![\w-])pip[\d.]*[ \t]+(?:-\S+[ \t]+)*(?:install|sync)\b"),
    re.compile(r"(?<![\w-])(?:uvx[ \t]+\S|(?:pipx|uv[ \t]+tool)[ \t]+(?:install|inject|run)\b)"),
    re.compile(r"(?<![\w-])uv[ \t]+run\b[^\n;&|#]*[ \t](?:--with|-w)"),
]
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


def check_text(text: str) -> list[tuple[int, str]]:
    # Join a command or argument list that continues on the next line. Every replacement keeps the
    # length, so a match's position is the same in `text`.
    plain = text.replace("\\\n", "  ").replace(",\n", "  ").translate(PLAIN)
    installs = [m for pattern in INSTALLS for m in pattern.finditer(plain)]
    found = [(m, "installs packages without a lockfile") for m in installs if not in_comment(text, m.start())]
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
