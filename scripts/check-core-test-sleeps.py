#!/usr/bin/env python3
"""Fails on a direct wall-clock sleep in core's integration tests (#309).

A fixed sleep in a test stands in for "the work is done" or "nothing more happens", so the test
passes or fails with the machine's load (docs/decisions/0004). The tests wait on core's completion
signals, poll with a bound, or drive a `ManualTime` instead. The bounded polling helpers in
`apps/picket-core/tests/common/wait.rs` are the only place allowed to sleep.

Reported, outside comments and string literals:
- a path to a sleep, however it is rooted: `tokio::time::sleep`, `time::sleep_until`,
  `std::thread::sleep`, `thread::sleep`, `tokio::time::interval`, ...;
- a path through a `use` alias: `use tokio::time as t;` then `t::sleep`;
- a `use` that brings a sleep into scope: `use tokio::time::sleep;`, `use tokio::time::{self,
  sleep as nap};`, `use std::thread::*;`. Calls through such an import are reported at the import.

Usage: check-core-test-sleeps.py [ROOT] (default: the repository root). Exits 1 on a finding.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

TESTS = Path("apps/picket-core/tests")
# The shared bounded polling helpers: the only place a test may sleep.
ALLOWED = {TESTS / "common" / "wait.rs"}

# The modules whose sleeps are banned, and the banned functions in each.
BANNED = {
    ("tokio", "time"): {"sleep", "sleep_until", "interval", "interval_at"},
    ("std", "thread"): {"sleep", "sleep_ms", "park_timeout"},
}
# By last segment, whatever the root (`common::time::sleep` through a re-exported module).
BANNED_TAIL = {(mod[-1], f) for mod, fns in BANNED.items() for f in fns}

HINT = (
    "wait on a completion signal (common::wait: Signals::until, next_build, idle, settled), "
    "poll with a bound (wait::poll, poll_within, poll_blocking, Retry), or drive time with "
    "ManualTime; see docs/decisions/0004-controlled-time-and-completion-signals.md"
)

# Where `strip` blanks: comments, raw strings, strings and char literals (not lifetimes). A block
# comment is matched by its opening only: it nests, so `block_end` finds its end.
LITERAL = re.compile(
    r"//[^\n]*"
    r"|/\*"
    r'|(?<!\w)[bc]?r(?P<h>#*)".*?"(?P=h)'
    r'|(?<!\w)[bc]?"(?:[^"\\]|\\.)*"'
    r"|'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^\\'\n])'",
    re.S,
)
# The `use` keyword, not the raw identifier `r#use`.
USE = re.compile(r"(?<![#\w])use\b([^;]*);")
# A path's tokens; whitespace, newlines included, may stand between them (`paths`).
TOKEN = re.compile(r"\w+|::")


def strip(src: str) -> str:
    """`src` with comments, string literals and char literals blanked, newlines kept."""
    out, pos = [], 0
    while (m := LITERAL.search(src, pos)) is not None:
        end = block_end(src, m.end()) if m.group(0) == "/*" else m.end()
        out += [src[pos : m.start()], re.sub(r"[^\n]", " ", src[m.start() : end])]
        pos = end
    return "".join(out) + src[pos:]


def block_end(src: str, start: int) -> int:
    """Where the block comment opened just before `start` ends (they nest)."""
    depth = 1
    for m in re.finditer(r"/\*|\*/", src[start:]):
        depth += 1 if m.group(0) == "/*" else -1
        if depth == 0:
            return start + m.end()
    return len(src)


def paths(code: str):
    """Each path of two or more segments in `code`: (where it starts, its segments)."""
    run: list[re.Match] = []
    for t in TOKEN.finditer(code):
        if run and not code[run[-1].end() : t.start()].strip() and (t[0] == "::") != (run[-1][0] == "::"):
            run.append(t)
            continue
        yield from path_of(run)
        run = [t]
    yield from path_of(run)


def path_segments(words: str) -> tuple[str, ...] | None:
    """The segments of `words` when it is a path of two or more (`::tokio::time` included)."""
    segs = words.removeprefix("::").split("::")
    ok = len(segs) >= 2 and all(s and not s[0].isdigit() for s in segs)
    return tuple(segs) if ok else None


def path_of(run: list[re.Match]):
    segs = path_segments("".join(t[0] for t in run))
    if segs:
        yield run[0].start(), segs


def use_bindings(tree: str) -> list[tuple[tuple[str, ...], str]]:
    """The (full path, local name) pairs a `use` tree binds; a glob binds the name `*`."""
    tree = re.sub(r"\s+", " ", tree).strip()
    tree = re.sub(r" ?(::|[{},]) ?", r"\1", tree).lstrip(":")
    # Groups expand from the innermost out: `a::{b, c::{d}}` is `a::b,a::c::d`. The first `}`
    # closes the last `{` before it; that group's prefix is the path right before the `{`.
    while (close := tree.find("}")) >= 0:
        opening = tree.rfind("{", 0, close)
        if opening < 0:
            break
        start = opening
        while start > 0 and (tree[start - 1].isalnum() or tree[start - 1] in "_:"):
            start -= 1
        prefix, items = tree[start:opening], tree[opening + 1 : close].split(",")
        tree = tree[:start] + ",".join(prefix + i for i in items if i) + tree[close + 1 :]
    return [binding(item) for item in tree.split(",") if item]


def binding(item: str) -> tuple[tuple[str, ...], str]:
    """One expanded use item: `a::b`, `a::b as c`, `a::self` or `a::*`."""
    path, _, alias = item.partition(" as ")
    segs = tuple(s for s in path.split("::") if s)
    if segs and segs[-1] == "self":
        segs = segs[:-1]
    if segs and segs[-1] == "*":
        return segs[:-1], "*"
    return segs, alias or (segs[-1] if segs else "")


def banned(path: tuple[str, ...]) -> bool:
    return len(path) >= 2 and (path[-2], path[-1]) in BANNED_TAIL


def imports_sleep(path: tuple[str, ...], name: str) -> bool:
    """Whether `use path` (bound as `name`) brings a banned function into scope."""
    return path in BANNED if name == "*" else banned(path)


def scan_uses(code: str):
    """The imports of a sleep (position, what), the other names `use` binds, and the `use`s'
    spans. A `use` path may start with a name another `use` bound (`use t::sleep` after `use
    tokio::time as t`), so the names are collected first."""
    spans, bound = [], []
    for m in USE.finditer(code):
        spans.append(range(m.start(), m.end()))
        bound += [(m.start(), path, name) for path, name in use_bindings(m.group(1))]
    aliases = {name: path for _, path, name in bound if name not in ("*", "_", "")}
    found = []
    for pos, path, name in bound:
        full = resolve(path, aliases)
        if imports_sleep(full, name):
            found.append((pos, f"imports `{'::'.join(full)}{'::*' if name == '*' else ''}`"))
    return found, {name: resolve(path, aliases) for name, path in aliases.items()}, spans


def resolve(path: tuple[str, ...], aliases: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    """`path` with its first segment replaced by what a `use` bound it to, a few levels deep."""
    for _ in range(8):
        target = aliases.get(path[0]) if path else None
        if not target or target[0] == path[0]:
            return path
        path = target + path[1:]
    return path


def names_sleep(segs: tuple[str, ...], aliases: dict[str, tuple[str, ...]]) -> str | None:
    """The banned function a path names, through the file's `use` aliases."""
    full = aliases.get(segs[0], segs[:1]) + segs[1:]
    hit = next((full[:k] for k in range(2, len(full) + 1) if banned(full[:k])), None)
    return f"calls `{'::'.join(hit)}`" if hit else None


def check_source(rel: str, src: str) -> list[str]:
    code = strip(src)
    found, aliases, spans = scan_uses(code)
    for pos, segs in paths(code):
        what = None if any(pos in s for s in spans) else names_sleep(segs, aliases)
        if what:
            found.append((pos, what))
    lines = sorted({(code.count("\n", 0, pos) + 1, what) for pos, what in found})
    return [f"{rel}:{line}: {what}" for line, what in lines]


def report(problems: list[str]) -> None:
    annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    for p in problems:
        if annotate:
            file, line, what = p.split(":", 2)
            print(f"::error file={file},line={line}::direct wall-clock sleep: {what.strip()}. {HINT}")
        print(f"{p}: direct wall-clock sleep in a core integration test. {HINT}")
    if problems:
        allowed = ", ".join(map(str, ALLOWED))
        print(f"{len(problems)} direct sleep(s) in {TESTS}/ (only {allowed} may sleep)")


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent
    problems: list[str] = []
    for path in sorted((root / TESTS).rglob("*.rs")):
        rel = path.relative_to(root)
        if rel not in ALLOWED:
            problems += check_source(str(rel), path.read_text(encoding="utf-8"))
    report(problems)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
