#!/usr/bin/env python3
"""Prints which of ci.yml's job groups a change to ci.yml itself reaches.

    scripts/ci-changed-jobs.py <base commit>

A group is an output of the `changes` job that a job's `if` asks for, such as `rust` or `edge`. A changed
job selects its groups, so that the jobs it needs run with it. Comments, triggers and run grouping reach
none. A change to settings that every job shares, or to the selection itself, prints `all`.

It needs yq (mikefarah's, on GitHub's images), which resolves the YAML anchors.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ".github/workflows/ci.yml"
# They decide whether and when a run starts, not what its jobs do.
NOT_THE_JOBS = {"name", "on", "concurrency"}
ASKED = re.compile(r"needs\.changes\.outputs\.(\w+) [!=]= '")


def groups(base: dict, head: dict) -> list[str]:
    shared = (base.keys() | head.keys()) - NOT_THE_JOBS - {"jobs"}
    if any(base.get(key) != head.get(key) for key in shared):
        return ["all"]
    old, new = base["jobs"], head["jobs"]
    changed = {name for name, job in new.items() if job != old.get(name)}
    if "changes" in changed:
        return ["all"]
    reached = set()
    for name in changed:
        reached.update(ASKED.findall(str(new[name].get("if", ""))))
    # `rust_core` and the like only split up the group `rust`; `full` is no group.
    return sorted({re.sub("^rust_.*", "rust", group) for group in reached} - {"full"})


def parse(text: str) -> dict:
    done = subprocess.run(["yq", "-o=json", "explode(.)"], input=text, capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


def main() -> None:
    (base,) = sys.argv[1:]
    old = subprocess.run(
        ["git", "show", f"{base}:{WORKFLOW}"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    print(" ".join(groups(parse(old), parse((ROOT / WORKFLOW).read_text(encoding="utf-8")))))


if __name__ == "__main__":
    main()
