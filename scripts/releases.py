#!/usr/bin/env python3
"""What the release workflows ask of packaging/upgrade.json and the release tags.

  scripts/releases.py earlier          the releases an upgrade can start from, as a JSON list: from the floor
                                       up to the one before main's version
  scripts/releases.py check            the version that a release of this commit has, if it can be released:
                                       main has it, no tag has it, and the earlier ones listed are those with
                                       a tag
  scripts/releases.py next [X.Y.Z]     the version after it: the one given, or the next patch
  scripts/releases.py floor X.Y.Z      raises the floor to a released version, and removes the recorded data
                                       of the releases below. Prints the code that nothing needs any more

`check` and `floor` ask the origin for its tags.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", re.ASCII)


def parts(version: str) -> tuple[int, ...]:
    if not VERSION.fullmatch(version):
        raise ValueError(f"not a version of three numbers: {version!r}")
    return tuple(map(int, version.split(".")))


def git(root: Path, *args: str, ok: tuple[int, ...] = (0,)) -> str:
    done = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, check=False)
    if done.returncode not in ok:
        raise ValueError(f"git {args[0]}: {done.stderr.strip()}")
    return done.stdout


def released(root: Path) -> set[str]:
    refs = re.findall(r"refs/tags/v(\S+)$", git(root, "ls-remote", "--tags", "origin", "refs/tags/v*"), re.MULTILINE)
    return {v for v in refs if VERSION.fullmatch(v)}


def policy(root: Path) -> tuple[str, list[str]]:
    doc = json.loads((root / "packaging/upgrade.json").read_text(encoding="utf-8"))
    return doc["upgrade_floor"], doc["releases"]


def earlier(root: Path) -> list[str]:
    floor, releases = policy(root)
    return releases[releases.index(floor):-1]


def check(root: Path) -> str:
    _, releases = policy(root)
    version, tags = releases[-1], released(root)
    main = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if main != version:
        raise ValueError(f"the version is {main}, not the last one listed, {version} (scripts/set-release-version.py)")
    if version in tags:
        raise ValueError(f"v{version} is released already. Merge the pull request that sets the next version first")
    if missing := [v for v in releases[:-1] if v not in tags]:
        raise ValueError(f"listed but never released: {', '.join(missing)} (scripts/set-release-version.py --replace)")
    if unlisted := sorted(tags.difference(releases), key=parts):
        raise ValueError(f"released but not listed, so nothing tests updates from it: {', '.join(unlisted)}")
    return version


def following(root: Path, wanted: str) -> str:
    version = policy(root)[1][-1]
    if not wanted:
        major, minor, patch = parts(version)
        return f"{major}.{minor}.{patch + 1}"
    if parts(wanted) <= parts(version):
        raise ValueError(f"the next version {wanted} isn't above {version}")
    return wanted


def raise_floor(root: Path, floor: str) -> str:
    old, releases = policy(root)
    if floor not in releases or floor not in released(root):
        raise ValueError(f"{floor} isn't a release")
    if parts(floor) <= parts(old):
        raise ValueError(f"the floor is {old}: it only goes up")
    listed = ", ".join(json.dumps(v) for v in releases)
    (root / "packaging/upgrade.json").write_text(
        f'{{\n  "upgrade_floor": {json.dumps(floor)},\n  "releases": [{listed}]\n}}\n', encoding="utf-8")
    for v in releases[:releases.index(floor)]:
        shutil.rmtree(root / "fixtures/releases" / v, ignore_errors=True)
    marks = git(root, "grep", "-nE", r"until-floor: [0-9]+\.[0-9]+\.[0-9]+", "--", ":!*.md", ":!scripts/", ok=(0, 1))
    needless = [line for line in marks.splitlines()
                if parts(re.search(r"until-floor: ([\d.]+\d)", line)[1]) <= parts(floor)]
    return "\n".join(needless)


def main(argv: list[str], root: Path = ROOT) -> int:
    try:
        match argv:
            case ["earlier"]:
                print(json.dumps(earlier(root)))
            case ["check"]:
                print(check(root))
            case ["next", *wanted] if len(wanted) < 2:
                print(following(root, "".join(wanted)))
            case ["floor", floor]:
                parts(floor)
                print(raise_floor(root, floor))
            case _:
                print(__doc__, file=sys.stderr)
                return 2
    except ValueError as e:
        print(f"releases: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
