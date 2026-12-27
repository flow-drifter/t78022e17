"""Fails on a finding of our own Semgrep rules (`scripts/semgrep/*.yaml`).

Each rule stands for a mistake that has been made and fixed here more than once. It has a `.rs` file
beside it with code that it must and must not find.

Where a finding is right as it is, say why on its line or the line above: `// semgrep-ok: <reason>`.
Semgrep's own `nosemgrep` comments don't count: they need no reason. A file that Semgrep gave up on
fails the check too, since nothing in it was looked at.

Usage: check-semgrep.py [--local]. Runs the image pinned in `semgrep-image.env`; `--local`
runs the `semgrep` on PATH instead.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = "scripts/semgrep"
SOURCES = ["apps", "crates", "providers"]
ALLOWED = re.compile(r"//\s*semgrep-ok:\s*\S")
OPTIONS = ["--metrics", "off", "--disable-version-check"]
# Semgrep's Rust grammar lags behind the language: it skips what it can't read and checks the rest of
# the file. Any other error, "Syntax error" too, leaves out the whole file.
SKIPS_A_STATEMENT = "PartialParsing"


def semgrep(local: bool) -> list[str]:
    if local:
        return ["semgrep", "scan", *OPTIONS]
    env = (ROOT / "scripts/semgrep-image.env").read_text(encoding="utf-8")
    image = re.search(r"^SEMGREP_IMAGE=(\S+)$", env, re.MULTILINE)[1]
    user = f"{os.getuid()}:{os.getgid()}"
    return ["docker", "run", "--rm", "--network", "none", "--user", user, "-e", "HOME=/tmp",
            "-v", f"{ROOT}:/src:ro", "-w", "/src", f"docker.io/{image}", "semgrep", "scan", *OPTIONS]


def error_type(error: dict) -> str:
    """Semgrep gives the type as a name, or as a list of the name and its details."""
    kind = error.get("type", "")
    return kind[0] if isinstance(kind, list) else kind


def problems(report: dict, root: Path) -> list[tuple[str, int, str]]:
    """The findings without a reason, and the files that weren't looked at."""
    found = []
    for r in report["results"]:
        lines = (root / r["path"]).read_text(encoding="utf-8").splitlines()
        line = r["start"]["line"]
        above = lines[line - 2].strip() if line > 1 else ""
        if not (ALLOWED.search(lines[line - 1]) or ALLOWED.match(above)):
            rule = r["check_id"].rsplit(".", 1)[-1]
            message = f"{rule}: {r['extra']['message']} If it is right here, say why: // semgrep-ok: <reason>"
            found.append((r["path"], line, message))
    for e in report["errors"]:
        if error_type(e) != SKIPS_A_STATEMENT:
            found.append((e.get("path") or RULES, 1, f"not checked: {e.get('message', e)}"))
    return found


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--local", action="store_true", help="run the semgrep on PATH")
    args = parser.parse_args(argv)
    run = semgrep(args.local)
    subprocess.run([*run, "--test", RULES], cwd=ROOT, check=True)
    scan = [*run, "--config", RULES, "--json", "--quiet", "--disable-nosem", "--no-git-ignore",
            "--timeout", "30", "--timeout-threshold", "1",
            # By default it leaves out files over 1 MB without a word.
            "--max-target-bytes", "0", *SOURCES]
    out = subprocess.run(scan, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout
    report = json.loads(out)
    if not report["paths"]["scanned"]:
        print("no file was checked")
        return 1
    found = problems(report, ROOT)
    for path, line, what in found:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::error file={path},line={line}::{what}")
        print(f"{path}:{line}: {what}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
