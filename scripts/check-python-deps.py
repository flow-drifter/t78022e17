#!/usr/bin/env python3
"""Fails on a Python dependency that OSV-Scanner (scripts/check-osv.sh) can't see.

The scan reads Python lockfiles and requirements files. A package named only somewhere else is
never checked for advisories or malware reports, on a PR or daily. Reported in tracked files:
- a `pyproject.toml` or `Pipfile` with no lockfile beside it;
- a `setup.py`, a `setup.cfg`, or a text file in a `requirements/` directory;
- an install command that bypasses or mutates a lockfile: `pip install`, `uv pip sync`,
  `pipx run`, `uvx`, `uv tool run/install`, `uv sync` without `--locked`/`--frozen`,
  `uv run` without `--locked`/`--frozen`/`--no-project`, or `uv run --with` / `-w` before the
  command (including when `uv` has global options before the subcommand or when split across a
  YAML folded scalar `run: >-`);
- a script with its own dependency block (`# /// script`);
- a tracked `.py` file importing a non-stdlib, non-local module that is not declared in its
  enclosing `pyproject.toml` and locked in its adjacent `uv.lock`.

Skipped for command scanning: Markdown, and comments other than `# /// script`.

Usage: check-python-deps.py. Exits 1 on a finding.
"""

from __future__ import annotations

import ast
import re
import subprocess
import sys
import tomllib
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

PYPROJECT = "pyproject.toml"
UV_LOCK = "uv.lock"
MSG_NO_LOCK = "installs packages without a lockfile"

# What a manifest needs beside it: the lockfiles OSV-Scanner reads (the same names are in
# check-osv.sh and in ci.yml's `deps` filter).
LOCKS = {
    PYPROJECT: (UV_LOCK, "poetry.lock", "pdm.lock", "pylock.toml", "pylock.*.toml"),
    "Pipfile": ("Pipfile.lock",),
}
# These hold the commands as patterns and test cases.
SKIPPED = {"scripts/check-python-deps.py", "scripts/test_check_python_deps.py"}

# Known top-level Python import names whose distribution name on PyPI differs.
IMPORT_TO_DIST = {
    "pil": "pillow",
}

HINT = "declare the package in a pyproject.toml, commit its uv.lock and install with `uv sync --locked`"

# Quotes, commas and brackets become spaces, so `["pip", "install", "foo"]` reads as a command.
PLAIN = str.maketrans("\"'`,[]()", " " * 8)
INSTALLS = [
    re.compile(r"(?<![\w-])pip[\d.]*[ \t]+(?:-\S+[ \t]+)*(?:install|sync)\b"),
    re.compile(r"(?<![\w-])uvx[ \t]+\S"),
    re.compile(r"(?<![\w-])pipx[ \t]+(?:install|inject|run)\b"),
]
INLINE = re.compile(r"^#[ \t]*///[ \t]*script\b", re.M)
FOLDED_HEADER = re.compile(r"^([ \t]*)(?:-[ \t]+)?[\w.-]+:[ \t]*>[+-]?\d*[+-]?[ \t]*(?:#.*)?$")
UV_CMD = re.compile(r"(?<![\w-])uv(?=[ \t])")
# Only value-taking options from `uv --help` and `uv run --help` (boolean flags such as
# `--native-tls`, `--system-certs`, `-m`/`--module`, `--compile-bytecode` must NOT be here).
UV_GLOBAL_VALUE_OPTS = frozenset({
    "--cache-dir",
    "--config-file",
    "--directory",
    "--project",
    "--python-preference",
    "--python-fetch",
    "--allow-insecure-host",
    "--color",
})
UV_RUN_VALUE_OPTS = UV_GLOBAL_VALUE_OPTS | frozenset({
    "-p",
    "--python",
    "-i",
    "--index-url",
    "-f",
    "--find-links",
    "-P",
    "--upgrade-package",
    "-C",
    "--config-setting",
    "--config-settings-package",
    "--package",
    "--extra",
    "--no-extra",
    "--group",
    "--only-group",
    "--no-group",
    "--no-editable-package",
    "--env-file",
    "--python-platform",
    "--from",
    "--index",
    "--default-index",
    "--extra-index-url",
    "--resolution",
    "--prerelease",
    "--prerelease-package",
    "--fork-strategy",
    "--exclude-newer",
    "--exclude-newer-package",
    "--no-sources-package",
    "--index-strategy",
    "--keyring-provider",
    "--link-mode",
    "--refresh-package",
    "--reinstall-package",
    "--upgrade-group",
    "--no-build-isolation-package",
    "--no-build-package",
    "--no-binary-package",
    "-w",
    "--with",
    "--with-requirements",
    "--with-editable",
})
UV_RUN_SHORT_VALUE_CHARS = frozenset({"w", "p", "i", "f", "P", "C"})
UV_RUN_AD_HOC_OPTS = frozenset({"-w", "--with", "--with-requirements", "--with-editable"})
TOKEN_RE = re.compile(r"[^\s;&|#]+|[;&|#\n]")


def _norm_dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _should_fold_next(lines: list[str], idx: int, block_indent: int) -> bool:
    if idx + 1 >= len(lines):
        return False
    nxt = lines[idx + 1]
    nxt_stripped = nxt.lstrip(" \t")
    if nxt_stripped in ("", "\n", "\r\n") or nxt_stripped.startswith("#"):
        return False
    return (len(nxt) - len(nxt_stripped)) >= block_indent


def _replace_eol_with_spaces(line: str) -> str:
    if line.endswith("\r\n"):
        return line[:-2] + "  "
    if line.endswith("\n"):
        return line[:-1] + " "
    return line


def _fold_block(lines: list[str], out: list[str], start: int, header_indent: int) -> int:
    block_indent: int | None = None
    j = start
    while j < len(lines):
        raw = lines[j]
        stripped = raw.lstrip(" \t")
        if stripped in ("", "\n", "\r\n"):
            j += 1
            continue
        indent = len(raw) - len(stripped)
        if indent <= header_indent:
            break
        if block_indent is None:
            block_indent = indent
        if indent == block_indent and not stripped.startswith("#") and _should_fold_next(lines, j, block_indent):
            out[j] = _replace_eol_with_spaces(out[j])
        j += 1
    return j


def _fold_yaml_scalars(text: str) -> str:
    """Replace newlines inside YAML folded scalar blocks (`key: >`, `run: >-`) with spaces.

    Preserves total character length so match offsets map 1-to-1 back to original line numbers.
    """
    lines = text.splitlines(keepends=True)
    out = list(lines)
    i = 0
    while i < len(lines):
        m = FOLDED_HEADER.match(lines[i].rstrip("\r\n"))
        if not m:
            i += 1
            continue
        i = _fold_block(lines, out, i + 1, len(m.group(1)))
    return "".join(out)


def _in_url_path(plain: str, start: int) -> bool:
    line_start = plain.rfind("\n", 0, start) + 1
    token_start = start
    while token_start > line_start and plain[token_start - 1] not in " \t;&|":
        token_start -= 1
    return "://" in plain[token_start:start]


def _tokenize_shell_cmd(plain: str, pos: int) -> list[str]:
    tokens: list[str] = []
    for tm in TOKEN_RE.finditer(plain, pos):
        tok = tm.group(0)
        if tok in (";", "&", "|", "#", "\n"):
            break
        tokens.append(tok)
    return tokens


def _skip_uv_global_opts(tokens: list[str]) -> int:
    idx = 0
    while idx < len(tokens) and tokens[idx].startswith("-"):
        opt = tokens[idx]
        idx += 1
        if "=" not in opt and opt in UV_GLOBAL_VALUE_OPTS and idx < len(tokens):
            idx += 1
    return idx


def _parse_uv_run_short_opt(tok: str, rest: list[str], r_idx: int) -> tuple[int, bool]:
    """Advance past a short option/cluster (e.g. `-w pkg`, `-wpkg`, `-qw pkg`) and flag `-w`."""
    ad_hoc = False
    r_idx += 1
    shorts = tok[1:]
    for pos, ch in enumerate(shorts):
        if ch in UV_RUN_SHORT_VALUE_CHARS:
            ad_hoc = ch == "w"
            if pos == len(shorts) - 1 and r_idx < len(rest):
                r_idx += 1
            break
    return r_idx, ad_hoc


def _parse_uv_run_long_opt(tok: str, rest: list[str], r_idx: int) -> tuple[int, bool, bool]:
    """Advance past a long `--opt` token, returning `(next_idx, is_ad_hoc, is_locked_or_no_project)`."""
    opt_name = tok.split("=", 1)[0]
    ad_hoc = opt_name in UV_RUN_AD_HOC_OPTS
    locked_ok = opt_name in ("--locked", "--frozen", "--no-project")
    r_idx += 1
    if "=" not in tok and opt_name in UV_RUN_VALUE_OPTS and r_idx < len(rest):
        r_idx += 1
    return r_idx, ad_hoc, locked_ok


def _check_uv_run(rest: list[str], line: int) -> tuple[int, str] | None:
    """Parse options belonging to `uv run` itself; stop at `--` or the first positional command."""
    r_idx = 0
    locked_ok = False
    has_ad_hoc = False
    while r_idx < len(rest):
        tok = rest[r_idx]
        if tok == "--" or not tok.startswith("-"):
            break
        if tok.startswith("--"):
            r_idx, ad_hoc, opt_locked = _parse_uv_run_long_opt(tok, rest, r_idx)
            locked_ok |= opt_locked
        else:
            r_idx, ad_hoc = _parse_uv_run_short_opt(tok, rest, r_idx)
        has_ad_hoc |= ad_hoc
    if has_ad_hoc:
        return (line, MSG_NO_LOCK)
    if not locked_ok:
        return (line, "runs `uv run` without `--locked`")
    return None


def _check_uv_subcommand(subcmd: str, rest: list[str], line: int) -> tuple[int, str] | None:
    if subcmd == "pip" and any(t in ("install", "sync") for t in rest):
        return (line, MSG_NO_LOCK)
    if subcmd == "tool" and any(t in ("install", "run", "inject") for t in rest):
        return (line, MSG_NO_LOCK)
    if subcmd == "sync" and not any(t in ("--locked", "--frozen") for t in rest):
        return (line, "runs `uv sync` without `--locked`")
    if subcmd == "run":
        return _check_uv_run(rest, line)
    return None


def _check_uv_commands(plain: str, orig: str) -> list[tuple[int, str]]:
    """Inspect every `uv ...` command in `plain`, distinguishing `uv` options from script args."""
    findings: list[tuple[int, str]] = []
    for m in UV_CMD.finditer(plain):
        start = m.start()
        if in_comment(orig, start) or _in_url_path(plain, start):
            continue
        tokens = _tokenize_shell_cmd(plain, m.end())
        idx = _skip_uv_global_opts(tokens)
        if idx >= len(tokens):
            continue
        line = orig.count("\n", 0, start) + 1
        if finding := _check_uv_subcommand(tokens[idx], tokens[idx + 1 :], line):
            findings.append(finding)
    return findings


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
    # Fold YAML `>` scalars and join backslash/comma continuations. Every replacement keeps the
    # length, so a match's position is the same in `text`.
    folded = _fold_yaml_scalars(text)
    plain = folded.replace("\\\n", "  ").replace(",\n", "  ").translate(PLAIN)
    installs = [m for pattern in INSTALLS for m in pattern.finditer(plain)]
    found: list[tuple[int, str]] = [
        (text.count("\n", 0, m.start()) + 1, MSG_NO_LOCK)
        for m in installs
        if not in_comment(text, m.start()) and not _in_url_path(plain, m.start())
    ]
    found += _check_uv_commands(plain, text)
    found += [(text.count("\n", 0, m.start()) + 1, "declares dependencies inside a script") for m in INLINE.finditer(text)]
    return sorted(set(found))


def in_comment(text: str, pos: int) -> bool:
    line = text[text.rfind("\n", 0, pos) + 1 : pos].lstrip()
    return line.startswith(("#", "//"))


def _read_toml_file(file: Path) -> dict | None:
    if not file.is_file() or file.is_symlink():
        return None
    try:
        return tomllib.loads(file.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        # Unreadable or malformed manifests yield no declared/locked packages so imports fail closed.
        return None


def _extract_pyproject_declared(data: dict) -> set[str]:
    project = data.get("project", {})
    specs = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        specs.extend(group)
    for group in data.get("dependency-groups", {}).values():
        specs.extend(s for s in group if isinstance(s, str))
    declared: set[str] = set()
    for spec in specs:
        if m := re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec):
            declared.add(_norm_dist(m.group(1)))
    return declared


def _extract_uv_lock_packages(data: dict) -> set[str]:
    locked: set[str] = set()
    for pkg in data.get("package", []):
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and pkg.get("source", {}).get("virtual") is None:
            locked.add(_norm_dist(pkg["name"]))
    return locked


def _project_packages(root: Path, project_dir: PurePosixPath, tracked: set[str]) -> tuple[set[str], set[str]]:
    pyproj_rel = str(project_dir / PYPROJECT) if str(project_dir) != "." else PYPROJECT
    lock_rel = str(project_dir / UV_LOCK) if str(project_dir) != "." else UV_LOCK
    declared = set()
    if pyproj_rel in tracked and (data := _read_toml_file(root / pyproj_rel)):
        declared = _extract_pyproject_declared(data)
    locked = set()
    if lock_rel in tracked and (data := _read_toml_file(root / lock_rel)):
        locked = _extract_uv_lock_packages(data)
    return declared, locked


def _enclosing_project_dir(script_dir: PurePosixPath, project_dirs: set[PurePosixPath]) -> PurePosixPath | None:
    cur = script_dir
    while True:
        if cur in project_dirs:
            return cur
        if cur == PurePosixPath("."):
            return None
        cur = cur.parent


def _build_dir_modules(py_files: list[str]) -> dict[PurePosixPath, set[str]]:
    """Map each directory to sibling `.py` stems and direct subpackages containing `__init__.py`."""
    dir_modules: dict[PurePosixPath, set[str]] = {}
    for p in py_files:
        pp = PurePosixPath(p)
        dir_modules.setdefault(pp.parent, set()).add(pp.stem)
        if pp.name == "__init__.py" and pp.parent != PurePosixPath("."):
            dir_modules.setdefault(pp.parent.parent, set()).add(pp.parent.name)
    return dir_modules


def _imported_top_modules(tree: ast.AST) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((node.lineno, alias.name.split(".")[0]) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.append((node.lineno, node.module.split(".")[0]))
    return found


def _check_file_imports(
    path: str,
    file: Path,
    local_modules: set[str],
    declared: set[str],
    locked: set[str],
) -> list[str]:
    if file.is_symlink() or not file.is_file():
        return []
    try:
        tree = ast.parse(file.read_text(encoding="utf-8"), filename=path)
    except (OSError, SyntaxError):
        return []
    problems: list[str] = []
    for lineno, mod in _imported_top_modules(tree):
        if mod in sys.stdlib_module_names or mod in local_modules:
            continue
        dist = _norm_dist(IMPORT_TO_DIST.get(mod.lower(), mod))
        if dist not in declared:
            problems.append(f"{path}:{lineno}: imports undeclared Python package '{mod}'")
        elif dist not in locked:
            problems.append(f"{path}:{lineno}: imports unlocked Python package '{mod}'")
    return problems


def check_imports(root: Path, tracked: set[str]) -> list[str]:
    py_files = sorted(p for p in tracked if p.endswith(".py"))
    if not py_files:
        return []
    dir_modules = _build_dir_modules(py_files)
    project_dirs = {PurePosixPath(p).parent for p in tracked if PurePosixPath(p).name == PYPROJECT}
    project_cache: dict[PurePosixPath, tuple[set[str], set[str]]] = {}
    problems: list[str] = []
    for path in py_files:
        script_dir = PurePosixPath(path).parent
        proj_dir = _enclosing_project_dir(script_dir, project_dirs)
        local_modules = set(dir_modules.get(script_dir, ()))
        if proj_dir is not None:
            local_modules.update(dir_modules.get(proj_dir, ()))
            declared, locked = project_cache.setdefault(proj_dir, _project_packages(root, proj_dir, tracked))
        else:
            local_modules.update(dir_modules.get(PurePosixPath("."), ()))
            declared, locked = set(), set()
        problems.extend(_check_file_imports(path, root / path, local_modules, declared, locked))
    return problems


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
    problems += check_imports(root, tracked)
    return problems


def main() -> int:
    problems = check(Path(__file__).resolve().parent.parent)
    for p in problems:
        print(f"{p}; {HINT}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
