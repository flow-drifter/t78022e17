"""Fails on a new use of a pattern that has made tests flaky.

- `released-port`: a listener bound, asked for its port and dropped in one statement, or in
  two. Anything on the machine can take the port before the test uses it.
- `rust-sleep`: a wall-clock sleep in a Rust test, `#[cfg(test)] mod` blocks in source files
  included. Core's integration tests are not counted here:
  `check-core-test-sleeps.py` allows them none.
- `rust-clock`: a read of the real clock in a Core integration test, which can cross an hour or a
  day between two steps.
- `rust-blocking-handler`: a blocking wait in a `TestServer` handler. It runs on a worker of the
  test's runtime; with that worker blocked, there may be nobody left to poll the runtime's I/O.
- `ui-sleep`: a fixed wait in a UI or browser extension test.
- `ui-clock`: a read of the clock in a UI or browser extension unit test.
- `ui-running-clock`: Playwright's fake clock moved forward while it also runs by itself: the time
  the steps themselves take then counts too, and shifts an exact limit.
- `ui-shared-output`: a browser check that writes into the build output under `target/`, which other
  checks read at the same time and later runs find changed.

The uses that were there already are counted per file in `flaky-patterns.json`. A file may not go
over its count; move the entry with a renamed file. Where a new use is right, say why on its line or the line above:
`// flaky-ok: <reason>`.

Usage: check-flaky-patterns.py [--update] [ROOT]. Exits 1 on a finding. `--update` lowers the
recorded counts to what the files hold now; it never raises one.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("core_sleeps", HERE / "check-core-test-sleeps.py")
core_sleeps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(core_sleeps)

BASELINE = Path("scripts/flaky-patterns.json")
ALLOWED = re.compile(r"//\s*flaky-ok:\s*\S")


class Pattern(NamedTuple):
    globs: tuple[str, ...]
    regex: re.Pattern
    hint: str
    exclude: str = ""  # a path prefix
    inline: tuple[str, ...] = ()  # files searched only inside their `#[cfg(test)] mod` blocks


RUST = ("apps/**/*.rs", "crates/**/*.rs", "providers/**/*.rs")
RUST_PACKAGES = ("apps/*", "crates/*", "providers/*/*")
UI_UNIT = tuple(
    f"{d}/**/*.test.{ext}" for d in ("ui", "browser-extension/test") for ext in ("ts", "tsx")
)
UI_BROWSER = ("browser-extension/test/**/*.spec.ts", "ui/**/*.test.mjs", "ui/console/verify*.mjs")

PATTERNS = {
    "released-port": Pattern(
        RUST,
        re.compile(r"\bbind\s*\([^;{}]*\blocal_addr\s*\(\)[^;{}]*\bport\s*\(\)"
                   r"|\bport\s*\(\)\s*;\s*drop\s*\("),
        "the port is free again at the end of the statement. Bind port 0 in the server under test "
        "and read its address, or hold the listener (Edge: dnsh::reserve_dns_port)",
    ),
    "rust-sleep": Pattern(
        tuple(
            f"{d}/{files}"
            for d in RUST_PACKAGES
            for files in ("tests/**/*.rs", "src/**/tests.rs", "src/**/*_tests.rs", "src/**/tests/**/*.rs")
        ),
        re.compile(r"\b(?:sleep|sleep_until)\s*\("),
        "wait for the condition itself, with a deadline",
        exclude="apps/picket-core/tests/",
        inline=tuple(f"{d}/src/**/*.rs" for d in RUST_PACKAGES),
    ),
    "rust-clock": Pattern(
        ("apps/picket-core/tests/**/*.rs",),
        re.compile(r"\b(?:Timestamp|SystemTime)::now\s*\("),
        "start core on a ManualTime (start_core_at) and use its time, or a fixed time",
    ),
    "rust-blocking-handler": Pattern(
        RUST,
        # A handler is a plain closure, so the call's own `.await` is the first one after it.
        re.compile(r"\bTestServer::start\s*\((?:(?!\.await\b).)*?"
                   r"(?:\brecv\s*\(\s*\)|\brecv_timeout\s*\(|\bsleep\s*\(|\.wait\s*\()", re.DOTALL),
        "hold the reply with Reply::held, or with a ReplyBody that waits",
    ),
    "ui-sleep": Pattern(
        (*UI_UNIT, *UI_BROWSER),
        re.compile(
            r"\bwaitForTimeout\s*\("
            r"|\bnew Promise(?:<[^>]*>)?\s*\(\s*\(?\s*(\w+)[^)=]*\)?\s*=>\s*\{?\s*setTimeout\s*\(\s*\1\b"
        ),
        "wait for the element, request or state itself (findBy*, waitFor, expect.poll)",
    ),
    "ui-running-clock": Pattern(
        UI_BROWSER,
        re.compile(
            r"(\b[\w.]+\.clock)\.(?:install|resume)\s*\((?:(?!\1\.pauseAt\s*\().)*?"
            r"(?P<at>(?<![\w.])\1\.(?:fastForward|runFor)\s*\()",
            re.DOTALL,
        ),
        "stop the clock with clock.pauseAt before moving it",
    ),
    "ui-shared-output": Pattern(
        UI_BROWSER,
        re.compile(
            r"\b(?:const|let)\s+(\w+)\s*=\s*[^;]*?\btarget/[^;]*;.*?"
            r"(?P<at>\bwriteFile(?:Sync)?\s*\(\s*\1\b)"
            r"|\bwriteFile(?:Sync)?\s*\([^,;]*?\btarget/",
            re.DOTALL,
        ),
        "write into a directory of its own (mkdtemp) and remove it at the end",
    ),
    "ui-clock": Pattern(
        UI_UNIT,
        re.compile(r"\bDate\.now\s*\(|\bnew Date\s*\(\s*\)"),
        "use a fixed time, and set it with vi.setSystemTime where the code under test reads the clock",
    ),
}


# `#[cfg(test)]` or `#[cfg(all(test, ...))]` on a module with a body, up to its opening brace.
TEST_MOD = re.compile(
    r"#\[cfg\(\s*(?:test|all\(\s*test\b[^\]]*\))\s*\)\]"
    r"(?:\s*#\[[^\]]*\])*\s*(?:pub\s*(?:\([^)]*\)\s*)?)?mod\s+\w+\s*\{"
)


def test_mods(code: str) -> str:
    """Stripped Rust `code` with everything outside its test modules blanked, newlines kept."""
    out, pos = [], 0
    while (m := TEST_MOD.search(code, pos)) is not None:
        depth, end = 1, len(code)
        for brace in re.compile(r"[{}]").finditer(code, m.end()):
            depth += 1 if brace[0] == "{" else -1
            if depth == 0:
                end = brace.end()
                break
        out += [re.sub(r"[^\n]", " ", code[pos : m.start()]), code[m.start() : end]]
        pos = end
    return "".join(out) + re.sub(r"[^\n]", " ", code[pos:])


def hits(pattern: Pattern, src: str, rust: bool, inline: bool = False) -> list[int]:
    """The lines of `src` that use the pattern without a `flaky-ok` reason; with `inline`, only
    those in its test modules."""
    code = core_sleeps.strip(src) if rust else src
    if inline:
        code = test_mods(code)
    lines = src.splitlines()
    found = []
    for m in pattern.regex.finditer(code):
        # `at` marks the use itself where the match begins at an earlier line that it depends on.
        start = m.start("at") if m.groupdict().get("at") else m.start()
        line = code.count("\n", 0, start) + 1
        text, above = lines[line - 1], lines[line - 2].strip() if line > 1 else ""
        comment = text.lstrip().startswith(("//", "*", "/*"))
        if not (comment or ALLOWED.search(text) or ALLOWED.match(above)):
            found.append(line)
    return found


def scan(root: Path) -> dict[str, dict[str, list[int]]]:
    found: dict[str, dict[str, list[int]]] = {}
    for name, pattern in PATTERNS.items():
        files = {p for g in pattern.globs for p in root.glob(g) if "node_modules" not in p.parts}
        inline = {p for g in pattern.inline for p in root.glob(g)} - files
        found[name] = {}
        for path in sorted(files | inline):
            rel = path.relative_to(root).as_posix()
            if pattern.exclude and rel.startswith(pattern.exclude):
                continue
            src = path.read_text(encoding="utf-8")
            lines = hits(pattern, src, path.suffix == ".rs", path in inline)
            if lines:
                found[name][rel] = lines
    return found


def over(found: dict[str, dict[str, list[int]]], baseline: dict[str, dict[str, int]]) -> list[str]:
    """One message per file over its recorded count."""
    problems = []
    for name, files in found.items():
        for rel, lines in files.items():
            allowed = baseline.get(name, {}).get(rel, 0)
            if len(lines) > allowed:
                where = ", ".join(map(str, lines))
                problems.append(
                    f"{rel}:{lines[-1]}: {name}: {len(lines)} uses, {allowed} recorded "
                    f"(lines {where}). {PATTERNS[name].hint}. If a new use is right, say why: "
                    "// flaky-ok: <reason>"
                )
    return problems


def lowered(found: dict[str, dict[str, list[int]]], baseline: dict[str, dict[str, int]]) -> dict:
    return {
        name: {
            rel: min(count, len(found[name][rel]))
            for rel, count in sorted(baseline.get(name, {}).items())
            if rel in found[name]
        }
        for name in PATTERNS
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true", help="lower the recorded counts")
    parser.add_argument("root", nargs="?", type=Path, default=HERE.parent)
    args = parser.parse_args(argv)
    path = args.root / BASELINE
    baseline = json.loads(path.read_text(encoding="utf-8"))
    found = scan(args.root)
    if args.update:
        path.write_text(json.dumps(lowered(found, baseline), indent=2) + "\n", encoding="utf-8")
    problems = over(found, baseline)
    for p in problems:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            file, line, what = p.split(":", 2)
            print(f"::error file={file},line={line}::{what.strip()}")
        print(p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
