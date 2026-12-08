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


def strip(src: str) -> str:
    """`src` with comments, string literals and char literals blanked, newlines kept."""
    out = []
    i, n = 0, len(src)

    def blank(text: str) -> str:
        return "".join(c if c == "\n" else " " for c in text)

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(blank(src[i:j]))
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append(blank(src[i:j]))
            i = j
        elif m := re.compile(r'b?r(#*)"').match(src, i):
            if i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_"):
                out.append(c)
                i += 1
                continue
            end = '"' + m.group(1)
            j = src.find(end, m.end())
            j = n if j < 0 else j + len(end)
            out.append(blank(src[i:j]))
            i = j
        elif c == '"' or (c == "b" and src.startswith('b"', i) and not _ident_before(src, i)):
            j = i + (2 if c == "b" else 1)
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(blank(src[i:j]))
            i = j
        elif c == "'" and (m := re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^\\'\n])'").match(src, i)):
            out.append(blank(m.group(0)))
            i = m.end()
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _ident_before(src: str, i: int) -> bool:
    return i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")


USE = re.compile(r"\b(?:pub(?:\s*\([^)]*\))?\s+)?use\s+([^;]*);")
PATH = re.compile(r"(?<![\w:])(?:::\s*)?[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)+")


TOKEN = re.compile(r"\s*(::|[{},*]|[A-Za-z_]\w*)")


def use_bindings(tree: str) -> list[tuple[tuple[str, ...], str]]:
    """The (full path, local name) pairs a `use` tree binds; a glob binds the name `*`."""
    toks, pos = [], 0
    while (m := TOKEN.match(tree, pos)) and m.end() > pos:
        toks.append(m.group(1))
        pos = m.end()
    out: list[tuple[tuple[str, ...], str]] = []
    i = 0

    def tree_at(prefix: tuple[str, ...]) -> None:
        nonlocal i
        path = prefix
        while i < len(toks):
            t = toks[i]
            if t == "::":
                i += 1
            elif t == "{":
                i += 1
                while i < len(toks) and toks[i] != "}":
                    if toks[i] == ",":
                        i += 1
                    else:
                        tree_at(path)
                i += 1
                return
            elif t == "*":
                i += 1
                out.append((path, "*"))
                return
            elif t in (",", "}"):
                break
            else:
                i += 1
                if t == "as" and i < len(toks):
                    i += 1
                    bind(path, toks[i - 1])
                    return
                path = path + (t,)
        bind(path, None)

    def bind(path: tuple[str, ...], alias: str | None) -> None:
        if path and path[-1] == "self":
            path = path[:-1]
        if path:
            out.append((path, alias or path[-1]))

    tree_at(())
    return out


def banned(path: tuple[str, ...]) -> bool:
    return len(path) >= 2 and (path[-2], path[-1]) in BANNED_TAIL


def imports_sleep(path: tuple[str, ...], name: str) -> bool:
    """Whether `use path` (bound as `name`) brings a banned function into scope."""
    if name == "*":
        return path in BANNED
    return banned(path)


def check_source(rel: str, src: str) -> list[str]:
    code = strip(src)
    line_of = lambda pos: code.count("\n", 0, pos) + 1  # noqa: E731
    found: list[tuple[int, str]] = []

    aliases: dict[str, tuple[str, ...]] = {}
    use_spans = []
    for m in USE.finditer(code):
        use_spans.append((m.start(), m.end()))
        for path, name in use_bindings(m.group(1)):
            if imports_sleep(path, name):
                what = "::".join(path) + ("::*" if name == "*" else "")
                found.append((line_of(m.start()), f"imports `{what}`"))
            elif name not in ("*", "_"):
                aliases[name] = path

    for m in PATH.finditer(code):
        if any(a <= m.start() < b for a, b in use_spans):
            continue
        segs = tuple(s for s in re.sub(r"\s+", "", m.group(0)).split("::") if s)
        full = aliases.get(segs[0], segs[:1]) + segs[1:]
        for k in range(2, len(full) + 1):
            if banned(full[:k]):
                found.append((line_of(m.start()), f"calls `{'::'.join(full[:k])}`"))
                break

    return [f"{rel}:{line}: {what}" for line, what in sorted(set(found))]


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent
    problems: list[str] = []
    for path in sorted((root / TESTS).rglob("*.rs")):
        rel = path.relative_to(root)
        if rel in ALLOWED:
            continue
        problems += check_source(str(rel), path.read_text(encoding="utf-8"))
    for p in problems:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            file, line, what = p.split(":", 2)
            print(f"::error file={file},line={line}::direct wall-clock sleep: {what.strip()}. {HINT}")
        print(f"{p}: direct wall-clock sleep in a core integration test. {HINT}")
    if problems:
        print(f"{len(problems)} direct sleep(s) in {TESTS}/ (only {', '.join(map(str, ALLOWED))} may sleep)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
