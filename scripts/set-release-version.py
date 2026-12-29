#!/usr/bin/env python3
"""Gives the workspace a new version: the one the next release will have.

  scripts/set-release-version.py [--replace] X.Y.Z

It changes the version of Picket's own crates and npm packages in their manifests and lockfiles, and
in ui/src/api/openapi.json, and appends it to `releases` in packaging/upgrade.json. `upgrade_floor`
stays as it is. --replace puts it in the place of the last entry, for a version that was never
released.

It refuses anything but a three-part version above the listed ones, and writes nothing then.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", re.ASCII)


def parts(version: str) -> tuple[int, ...]:
    if not VERSION.fullmatch(version):
        raise ValueError(f"not a version of three numbers: {version!r}")
    return tuple(map(int, version.split(".")))


ROOT = Path(__file__).resolve().parent.parent
# Outside the workspace, or not Rust, but with the same version.
WORKLOAD = "tools/workload/Cargo.toml"
NPM = ("ui", "browser-extension")


def once(pattern: str, new: str, text: str, where: str) -> str:
    text, n = re.subn(pattern, lambda m: m[1] + new + m[2], text, count=2, flags=re.MULTILINE | re.DOTALL)
    if n != 1:
        raise ValueError(f"expected one version in {where}, found {n or 'none'}")
    return text


def lockfile(text: str, crates: set[str], old: str, new: str) -> str:
    """`crates` are ours. Others built from a folder (fuzz targets, fixtures) have versions of their own."""

    def package(m: re.Match[str]) -> str:
        ours = m["name"] in crates and m["version"] == old and "\nsource = " not in m[0]
        return m[0].replace(f'\nversion = "{old}"\n', f'\nversion = "{new}"\n', 1) if ours else m[0]

    block = r'^\[\[package\]\]\nname = "(?P<name>[^"]+)"\nversion = "(?P<version>[^"]+)"\n(?:(?!\[\[).*\n)*'
    return re.sub(block, package, text, flags=re.MULTILINE)


def changes(root: Path, new: str, replace: bool) -> dict[Path, str]:
    """The new content of every file that changes."""
    policy_file = root / "packaging/upgrade.json"
    policy = json.loads(policy_file.read_text(encoding="utf-8"))
    releases = list(policy["releases"])
    manifest = root / "Cargo.toml"
    old = tomllib.loads(manifest.read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if releases[-1:] != [old]:
        raise ValueError(f"{policy_file.name} doesn't end with the workspace's version {old}")
    if replace:
        releases.pop()
        if policy["upgrade_floor"] == old:
            raise ValueError(f"the floor is {old}: raise or lower it before replacing that version")
    if parts(new) <= max((parts(r) for r in releases), default=(-1,)):
        raise ValueError(f"{new} isn't above the last release {releases[-1]}")
    policy["releases"] = [*releases, new]

    out = {
        policy_file: '{{\n  "upgrade_floor": {},\n  "releases": {}\n}}\n'.format(
            json.dumps(policy["upgrade_floor"]), json.dumps(policy["releases"])),
        manifest: once(r'(^\[workspace\.package\]\n(?:(?!\[).*?\n)??version = ")[^"]*(")', new,
                       manifest.read_text(encoding="utf-8"), "Cargo.toml"),
    }
    # A member that others name with a version as well.
    out[manifest] = re.sub(r'^(picket-[\w-]+ = \{ path = "[^"]+", version = ")' + re.escape(old) + '"',
                           lambda m: f'{m[1]}{new}"', out[manifest], flags=re.MULTILINE)
    workload = root / WORKLOAD
    out[workload] = once(r'(^\[package\]\n(?:(?!\[).*?\n)??version = ")[^"]*(")', new,
                         workload.read_text(encoding="utf-8"), WORKLOAD)
    for folder in NPM:
        package, lock = root / folder / "package.json", root / folder / "package-lock.json"
        top = r'(\A\{\n  "name": "[^"]*",\n(?:  "private": true,\n)?  "version": ")[^"]*(")'
        out[package] = once(top, new, package.read_text(encoding="utf-8"), f"{folder}/{package.name}")
        text = once(top, new, lock.read_text(encoding="utf-8"), f"{folder}/{lock.name}")
        out[lock] = once(r'(^    "": \{\n      "name": "[^"]*",\n      "version": ")[^"]*(")', new, text,
                         f"{folder}/{lock.name}")
    api = root / "ui/src/api/openapi.json"
    out[api] = once(r'(^  "info": \{(?:(?!^  \}).)*?^    "version": ")[^"]*(")', new,
                    api.read_text(encoding="utf-8"), api.name)
    crates = {p["name"] for p in tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))["package"]
              if "source" not in p and p["name"].startswith("picket-")} | {"picket-workload"}
    listed = subprocess.run(["git", "-C", root, "ls-files", "-z", "Cargo.lock", "*/Cargo.lock"],
                            check=True, capture_output=True, text=True).stdout
    for name in filter(None, listed.split("\0")):
        text = (root / name).read_text(encoding="utf-8")
        changed = lockfile(text, crates, old, new)
        if changed != text:
            out[root / name] = changed
    return out


def main(argv: list[str], root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("--replace", action="store_true", help="the last listed version was never released")
    parser.add_argument("version")
    args = parser.parse_args(argv)
    try:
        files = changes(root, args.version, args.replace)
    except ValueError as e:
        print(f"set-release-version: {e}", file=sys.stderr)
        return 1
    for path, text in files.items():
        path.write_text(text, encoding="utf-8")
        print(path.relative_to(root))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
