#!/usr/bin/env python3
"""Aggregates the JUnit XML reports of CI's Rust, UI and browser tests.

Normalizes nextest's `@stress-N` suite suffix and Node's file paths, classifies hard failures vs
retry-recovered/intermittent flakes vs missing reports, writes a concise
Markdown summary, and optionally opens or updates deduplicated GitHub issues
(grouping bursts of more than three failing tests into a single incident).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Iterable

STRESS_SUFFIX = re.compile(r"@stress-\d+$")
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# The checkout on a hosted runner, and in a container job.
CHECKOUT_PATH = re.compile(r"(?:/home/runner/work|/__w)/[^/\s]+/[^/\s]+/")
HOME_PATH = re.compile(r"(?:/home/[^/\s]+|/Users/[^/\s]+)")
REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
GITHUB_API_BASE = "https://api.github.com"
BOT_CREATOR = "github-actions[bot]"
MAX_EXCERPT_LINES = 20
MAX_EXCERPT_CHARS = 1500
BURST_THRESHOLD = 3
MAX_ISSUE_PAGES = 10


@dataclasses.dataclass
class TestAggregate:
    binary: str
    name: str
    arch: str
    stress: bool
    passed: int = 0
    failed: int = 0
    flaky_retries: int = 0
    excerpts: list[str] = dataclasses.field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.binary}::{self.name}"

    @property
    def classification(self) -> str:
        if self.failed > 0 and self.passed > 0:
            return "flaky"
        if self.failed > 0:
            return "failed"
        if self.flaky_retries > 0:
            return "flaky"
        return "passed"


@dataclasses.dataclass
class Report:
    files_parsed: int
    parse_errors: list[str]
    total_cases: int
    issues: list[TestAggregate]
    missing_reports: list[str]


def normalize_suite_name(raw: str) -> tuple[str, bool]:
    """Strips nextest's `@stress-N` suffix and reports whether it was present."""
    if STRESS_SUFFIX.search(raw):
        return STRESS_SUFFIX.sub("", raw), True
    return raw, False


def infer_source(path: pathlib.Path) -> tuple[str, bool]:
    """Infers architecture and stress mode from the artifact filename or parent directory."""
    joined = "/".join(path.parts[-3:]).lower()
    if "arm64" in joined:
        arch = "arm64"
    elif "x86_64" in joined or "x86" in joined:
        arch = "x86_64"
    elif "junit-ui" in joined or "junit-browser-extension" in joined:
        arch = "ui"
    else:
        arch = "unknown"
    return arch, "stress" in joined


def case_identity(case: ET.Element, suite_binary: str) -> tuple[str, str]:
    """The (binary, name) of a test case, before `@stress-N` is stripped.

    Node's test runner names the file in `file` (an absolute path) and the enclosing `describe` in
    `classname` (`test` at the top level). A script without tests is one case named by its path.
    """
    name = case.attrib.get("name", "<unnamed>")
    group = case.attrib.get("classname") or suite_binary
    file = case.attrib.get("file")
    if not file:
        return group, name
    binary = "/".join(pathlib.PurePath(file).parts[-2:])
    if name == file:
        return binary, "exits cleanly"
    return binary, name if group == "test" else f"{group} > {name}"


def sanitize_excerpt(raw: str) -> str:
    """Strips ANSI escapes and runner home paths and bounds output size."""
    text = ANSI_ESCAPE.sub("", raw or "").replace("\r\n", "\n").strip()
    text = HOME_PATH.sub("<home>", CHECKOUT_PATH.sub("", text))
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if len(lines) > MAX_EXCERPT_LINES:
        lines = lines[:MAX_EXCERPT_LINES] + ["... (truncated)"]
    out = "\n".join(lines)
    if len(out) > MAX_EXCERPT_CHARS:
        out = out[:MAX_EXCERPT_CHARS].rstrip() + "\n... (truncated)"
    return out


def extract_failure_text(case: ET.Element) -> str:
    parts: list[str] = []
    for tag in ("failure", "error", "flakyFailure", "flakyError"):
        for elem in case.findall(tag):
            msg = (elem.attrib.get("message") or "").strip()
            body = (elem.text or "").strip()
            if msg and msg not in body:
                parts.append(msg)
            if body:
                parts.append(body)
    return sanitize_excerpt("\n".join(parts))


def _append_excerpt(agg: TestAggregate, case: ET.Element) -> None:
    if len(agg.excerpts) >= 2:
        return
    excerpt = extract_failure_text(case)
    if excerpt and excerpt not in agg.excerpts:
        agg.excerpts.append(excerpt)


def _record_testcase(
    by_key: dict[tuple[str, str, str], TestAggregate],
    case: ET.Element,
    *,
    suite_binary: str,
    is_stress: bool,
    arch: str,
) -> None:
    if case.find("skipped") is not None:
        return
    raw_class, name = case_identity(case, suite_binary)
    binary, class_stress = normalize_suite_name(raw_class)
    is_stress_case = is_stress or class_stress
    key = (binary or suite_binary or "<unknown>", name, arch)
    agg = by_key.get(key)
    if agg is None:
        agg = TestAggregate(binary=key[0], name=key[1], arch=arch, stress=is_stress_case)
        by_key[key] = agg
    elif is_stress_case:
        agg.stress = True

    has_fail = case.find("failure") is not None or case.find("error") is not None
    if has_fail:
        agg.failed += 1
        _append_excerpt(agg, case)
        return

    agg.passed += 1
    has_flaky = case.find("flakyFailure") is not None or case.find("flakyError") is not None
    if has_flaky:
        agg.flaky_retries += 1
        _append_excerpt(agg, case)


def _parse_junit_file(
    path: pathlib.Path,
    by_key: dict[tuple[str, str, str], TestAggregate],
    parse_errors: list[str],
) -> tuple[bool, int]:
    arch, path_stress = infer_source(path)
    try:
        tree = ET.parse(path)
    except (ET.ParseError, OSError) as exc:
        parse_errors.append(f"{path.name}: {exc}")
        return False, 0

    root = tree.getroot()
    # Node puts top-level tests directly under `testsuites`.
    suites = [root, *root.findall(".//testsuite")]
    cases = 0
    for suite in suites:
        suite_binary, suite_stress = normalize_suite_name(suite.attrib.get("name", ""))
        is_stress = path_stress or suite_stress
        # Playwright names the browser project in `hostname`: a test that fails in one browser only
        # is not flaky.
        project = suite.attrib.get("hostname")
        case_arch = project if project and "junit-browser-extension-real" in path.as_posix() else arch
        for case in suite.findall("testcase"):
            cases += 1
            _record_testcase(
                by_key,
                case,
                suite_binary=suite_binary,
                is_stress=is_stress,
                arch=case_arch,
            )
    return True, cases


def collect_reports(
    junit_paths: Iterable[pathlib.Path],
    expected_prefixes: Iterable[str] = (),
) -> Report:
    """Parses JUnit XML files and aggregates failing or flaky test cases."""
    by_key: dict[tuple[str, str, str], TestAggregate] = {}
    parse_errors: list[str] = []
    files_parsed = 0
    total_cases = 0
    seen_names: list[str] = []

    for path in sorted(junit_paths):
        seen_names.append(path.as_posix())
        parsed, cases = _parse_junit_file(path, by_key, parse_errors)
        if parsed:
            files_parsed += 1
            total_cases += cases

    issues = [
        agg
        for agg in sorted(by_key.values(), key=lambda a: (a.classification, a.binary, a.name, a.arch))
        if agg.classification in ("failed", "flaky")
    ]
    missing = [
        prefix
        for prefix in expected_prefixes
        if not any(prefix in name for name in seen_names)
    ]
    return Report(
        files_parsed=files_parsed,
        parse_errors=parse_errors,
        total_cases=total_cases,
        issues=issues,
        missing_reports=missing,
    )


def render_summary(
    report: Report,
    *,
    run_url: str = "",
    commit: str = "",
    event: str = "",
) -> str:
    """Renders a concise Markdown report suitable for GITHUB_STEP_SUMMARY."""
    lines = ["## CI Test Report", ""]
    meta = [f"JUnit files parsed: **{report.files_parsed}**", f"test executions: **{report.total_cases}**"]
    if event:
        meta.append(f"event: `{event}`")
    if commit:
        meta.append(f"commit: `{commit[:12]}`")
    lines.append(" · ".join(meta))
    lines.append("")

    if report.parse_errors:
        lines.append("### Malformed JUnit reports")
        lines.extend(f"- `{err}`" for err in report.parse_errors)
        lines.append("")

    if report.missing_reports:
        lines.append("### Missing expected reports")
        lines.extend(f"- `{item}`" for item in report.missing_reports)
        lines.append("")

    if not report.issues:
        lines.append("No failing or flaky test cases recorded in JUnit reports.")
        return "\n".join(lines) + "\n"

    lines.append("| Kind | Arch | Mode | Test | Failed / Passed |")
    lines.append("|---|---|---|---|---|")
    for item in report.issues:
        mode = "stress" if item.stress else "ci"
        counts = f"{item.failed} / {item.passed}"
        if item.flaky_retries:
            counts += f" ({item.flaky_retries} retried)"
        lines.append(f"| `{item.classification}` | `{item.arch}` | `{mode}` | `{item.key}` | {counts} |")
    lines.append("")

    if run_url:
        lines.append(f"Run: {run_url}")
        lines.append("")
    return "\n".join(lines)


def marker_for(key: str) -> str:
    return f"<!-- ci-test-tracker:{key} -->"


def _build_burst_payload(
    issues: list[TestAggregate],
    distinct_count: int,
    *,
    short_sha: str,
    run_url: str,
    event: str,
) -> tuple[str, str, str]:
    key = "burst"
    title = f"CI failure burst on main ({distinct_count} tests failed)"
    rows = [
        f"- `{item.key}` ({item.arch}, {item.classification}, failed {item.failed}/{item.failed + item.passed})"
        for item in issues[:25]
    ]
    if len(issues) > 25:
        rows.append(f"- ... and {len(issues) - 25} more")
    body_lines = [
        marker_for(key),
        f"Multiple tests failed in one `{event or 'ci'}` run on `main` (`{short_sha}`), suggesting a shared regression or runner issue rather than isolated flakes.",
        "",
    ]
    if run_url:
        body_lines.extend([f"Run: {run_url}", ""])
    body_lines.extend(["### Failing tests", *rows])
    return key, title, "\n".join(body_lines).strip()


def _build_test_payload(
    key: str,
    items: list[TestAggregate],
    *,
    short_sha: str,
    run_url: str,
) -> tuple[str, str, str]:
    first = items[0]
    arches = ", ".join(sorted({i.arch for i in items}))
    any_stress = any(i.stress for i in items)
    failed = sum(i.failed for i in items)
    passed = sum(i.passed for i in items)
    flaky_retries = sum(i.flaky_retries for i in items)
    is_flaky = any(i.classification == "flaky" for i in items) or (failed > 0 and passed > 0)
    classification = "flaky" if is_flaky else "failed"
    mode = "stress" if any_stress else "main CI"
    title = f"CI failure on main: {first.name}" if (classification == "failed" and not any_stress) else f"Flaky test: {first.name}"
    retry_note = f", retried: {flaky_retries}" if flaky_retries else ""
    run_line = f"- Run: {run_url}\n" if run_url else ""
    excerpts = [e for i in items for e in i.excerpts]
    excerpt_block = f"\n\n### Excerpt\n\n```\n{excerpts[0]}\n```" if excerpts else ""
    body = (
        f"{marker_for(key)}\n"
        f"Observed in `{mode}` (`{arches}`) at commit `{short_sha}`.\n\n"
        f"- Binary: `{first.binary}`\n"
        f"- Test: `{first.name}`\n"
        f"- Classification: `{classification}` (failed: {failed}, passed: {passed}{retry_note})\n"
        f"{run_line}"
        f"{excerpt_block}"
    )
    return key, title, body


def build_issue_payloads(
    report: Report,
    *,
    run_url: str,
    commit: str,
    event: str,
) -> list[tuple[str, str, str]]:
    """Builds `(marker_key, title, body)` tuples, grouping bursts > BURST_THRESHOLD."""
    if not report.issues:
        return []
    grouped: dict[str, list[TestAggregate]] = {}
    for item in report.issues:
        grouped.setdefault(item.key, []).append(item)

    short_sha = commit[:12] if commit else "unknown"
    if len(grouped) > BURST_THRESHOLD:
        return [
            _build_burst_payload(
                report.issues,
                len(grouped),
                short_sha=short_sha,
                run_url=run_url,
                event=event,
            )
        ]

    return [
        _build_test_payload(key, items, short_sha=short_sha, run_url=run_url)
        for key, items in grouped.items()
    ]


def _github_request(
    method: str,
    path: str,
    *,
    token: str,
    payload: dict[str, object] | None = None,
) -> object:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "picket-ci-test-report",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"{GITHUB_API_BASE}{path}",
        data=data,
        headers=headers,
        method=method,
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
    return json.loads(raw) if raw else None


def _list_open_bot_issues(repo_path: str, token: str) -> list[dict[str, object]]:
    issues: list[dict[str, object]] = []
    for page in range(1, MAX_ISSUE_PAGES + 1):
        query = urllib.parse.urlencode(
            {"state": "open", "creator": BOT_CREATOR, "per_page": "100", "page": str(page)}
        )
        batch = _github_request("GET", f"{repo_path}/issues?{query}", token=token)
        if not isinstance(batch, list) or not batch:
            break
        issues.extend(i for i in batch if isinstance(i, dict) and "pull_request" not in i)
        if len(batch) < 100:
            break
    return issues


def sync_github_issues(
    repo: str,
    payloads: list[tuple[str, str, str]],
    *,
    run_url: str,
    commit: str,
    event: str,
    token: str = "",
) -> None:
    """Opens or comments on deduplicated issues via the GitHub REST API."""
    if not payloads:
        return
    if not REPO_PATTERN.fullmatch(repo):
        raise ValueError(f"invalid repository identifier: {repo!r}")
    auth = token or os.environ.get("GH_TOKEN", "")
    if not auth:
        raise ValueError("missing GH_TOKEN for GitHub API requests")

    owner, name = repo.split("/", 1)
    repo_path = f"/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(name, safe='')}"
    open_issues = _list_open_bot_issues(repo_path, auth)
    short_sha = commit[:12] if commit else "unknown"

    for key, title, body in payloads:
        marker = marker_for(key)
        existing = next((i for i in open_issues if marker in (i.get("body") or "")), None)
        if existing is not None:
            num = int(existing["number"])
            suffix = f": {run_url}" if run_url else "."
            comment = f"Seen again in `{event or 'ci'}` at `{short_sha}`{suffix}"
            _github_request(
                "POST",
                f"{repo_path}/issues/{num}/comments",
                token=auth,
                payload={"body": comment},
            )
        else:
            _github_request(
                "POST",
                f"{repo_path}/issues",
                token=auth,
                payload={"title": title, "body": body},
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junit-dir", required=True, type=pathlib.Path)
    parser.add_argument("--summary-file", type=pathlib.Path)
    parser.add_argument("--expected", action="append", default=[])
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--run-url", default="")
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", ""))
    parser.add_argument("--track-issues", action="store_true")
    args = parser.parse_args(argv)

    xml_files = list(args.junit_dir.rglob("*.xml")) if args.junit_dir.exists() else []
    report = collect_reports(xml_files, expected_prefixes=args.expected)
    summary = render_summary(report, run_url=args.run_url, commit=args.commit, event=args.event)
    sys.stdout.write(summary)

    if args.summary_file:
        args.summary_file.parent.mkdir(parents=True, exist_ok=True)
        with args.summary_file.open("a", encoding="utf-8") as handle:
            handle.write(summary)

    if args.track_issues and args.repo and report.issues:
        payloads = build_issue_payloads(
            report,
            run_url=args.run_url,
            commit=args.commit,
            event=args.event,
        )
        try:
            sync_github_issues(
                args.repo,
                payloads,
                run_url=args.run_url,
                commit=args.commit,
                event=args.event,
            )
        except (OSError, ValueError) as exc:
            print(f"::warning title=CI test report::Could not update GitHub issues: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
