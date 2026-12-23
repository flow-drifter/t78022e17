#!/usr/bin/env python3
"""Unit tests for scripts/ci-test-report.py."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "ci-test-report.py"
SPEC = importlib.util.spec_from_file_location("ci_test_report", SCRIPT)
assert SPEC is not None
assert SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
import sys
sys.modules["ci_test_report"] = MOD
SPEC.loader.exec_module(MOD)


class CiTestReportTests(unittest.TestCase):
    def test_normalizes_stress_suffix_and_classifies_intermittent_flake(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            xml = root / "junit-stress-rust-x86_64-1" / "junit.xml"
            xml.parent.mkdir(parents=True)
            xml.write_text(
                """<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="picket-core::integration@stress-1">
    <testcase name="feeds::ingest::demo" classname="picket-core::integration@stress-1"/>
  </testsuite>
  <testsuite name="picket-core::integration@stress-2">
    <testcase name="feeds::ingest::demo" classname="picket-core::integration@stress-2">
      <failure message="timed out">boom at /home/runner/work/repo/test.rs:10</failure>
    </testcase>
  </testsuite>
</testsuites>
""",
                encoding="utf-8",
            )
            report = MOD.collect_reports([xml])
            self.assertEqual(report.files_parsed, 1)
            self.assertEqual(report.total_cases, 2)
            self.assertEqual(len(report.issues), 1)
            item = report.issues[0]
            self.assertEqual(item.binary, "picket-core::integration")
            self.assertEqual(item.name, "feeds::ingest::demo")
            self.assertEqual(item.arch, "x86_64")
            self.assertTrue(item.stress)
            self.assertEqual(item.classification, "flaky")
            self.assertEqual((item.failed, item.passed), (1, 1))
            self.assertIn("<home>/work/repo/test.rs:10", item.excerpts[0])
            self.assertEqual(
                MOD.sanitize_excerpt("\x1b[31mboom at /Users/dev/repo/test.rs:10\x1b[0m"),
                "boom at <home>/repo/test.rs:10",
            )

    def test_detects_flaky_retry_element(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            xml = root / "junit-edge-arm64-shard-1-1" / "edge-arm64-shard-1.xml"
            xml.parent.mkdir(parents=True)
            xml.write_text(
                """<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="picket-edge::activation">
    <testcase name="retry_pass" classname="picket-edge::activation">
      <flakyFailure message="transient">first try failed</flakyFailure>
    </testcase>
  </testsuite>
</testsuites>
""",
                encoding="utf-8",
            )
            report = MOD.collect_reports([xml], expected_prefixes=["edge-arm64-shard-1", "edge-arm64-shard-2"])
            self.assertEqual(report.missing_reports, ["edge-arm64-shard-2"])
            self.assertEqual(len(report.issues), 1)
            item = report.issues[0]
            self.assertEqual(item.arch, "arm64")
            self.assertEqual(item.classification, "flaky")
            self.assertEqual(item.flaky_retries, 1)

    def test_reads_node_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml = pathlib.Path(tmp) / "junit-ui-layout-1" / "console-1.xml"
            xml.parent.mkdir(parents=True)
            xml.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testcase name="fits" classname="test" file="/w/ui/scripts/layout.test.mjs">
    <failure message="1 == 2"/>
  </testcase>
  <testcase name="scrolls" classname="test" file="/w/ui/scripts/layout.test.mjs"/>
  <testsuite name="group">
    <testcase name="inner" classname="group" file="/w/ui/scripts/layout.test.mjs">
      <failure message="no"/>
    </testcase>
  </testsuite>
  <testcase name="/w/ui/console/verify.mjs" classname="test" file="/w/ui/console/verify.mjs">
    <failure message="test failed"/>
  </testcase>
</testsuites>
""",
                encoding="utf-8",
            )
            report = MOD.collect_reports([xml])
            self.assertEqual(report.total_cases, 4)
            self.assertEqual(
                [i.key for i in report.issues],
                [
                    "console/verify.mjs::exits cleanly",
                    "scripts/layout.test.mjs::fits",
                    "scripts/layout.test.mjs::group > inner",
                ],
            )
            self.assertEqual({i.arch for i in report.issues}, {"ui"})

    def test_repeated_ui_runs_tell_flaky_from_failed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "junit-ui-test-1-1"
            root.mkdir()
            case = '<testcase classname="src/a.test.tsx" name="a &gt; {}">{}</testcase>'
            for run, first in ((1, '<failure message="x"/>'), (2, "")):
                body = case.format("sometimes", first) + case.format("always", '<failure message="y"/>')
                (root / f"unit-1-{run}.xml").write_text(
                    f'<testsuites><testsuite name="src/a.test.tsx">{body}</testsuite></testsuites>',
                    encoding="utf-8",
                )
            report = MOD.collect_reports(root.glob("*.xml"))
            self.assertEqual(
                {i.name: i.classification for i in report.issues},
                {"a > sometimes": "flaky", "a > always": "failed"},
            )

    def test_a_skipped_run_is_not_a_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml = pathlib.Path(tmp) / "a.xml"
            case = '<testcase classname="c" name="n">{}</testcase>'
            xml.write_text(
                f'<testsuite name="c">{case.format("<failure/>")}{case.format("<skipped/>")}</testsuite>',
                encoding="utf-8",
            )
            self.assertEqual(MOD.collect_reports([xml]).issues[0].classification, "failed")

    def test_excerpts_drop_the_checkout_path(self) -> None:
        for root in ("/home/runner/work/r/r", "/__w/r/r"):
            self.assertEqual(MOD.sanitize_excerpt(f"at f ({root}/ui/a.ts:1:2)"), "at f (ui/a.ts:1:2)")

    def test_a_failure_in_one_browser_is_not_flaky(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml = pathlib.Path(tmp) / "junit-browser-extension-1" / "junit-browser-extension-real-1.xml"
            xml.parent.mkdir(parents=True)
            case = '<testcase classname="blocks.spec.ts" name="blocks">{}</testcase>'
            xml.write_text(
                f'<testsuites><testsuite name="blocks.spec.ts" hostname="chromium">{case.format("")}</testsuite>'
                f'<testsuite name="blocks.spec.ts" hostname="firefox">{case.format("<failure/>")}</testsuite>'
                "</testsuites>",
                encoding="utf-8",
            )
            report = MOD.collect_reports([xml])
            self.assertEqual([(i.arch, i.classification) for i in report.issues], [("firefox", "failed")])

    def test_groups_bursts_over_threshold_into_single_incident(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            xml = root / "junit-rust-x86_64-shard-1-1" / "junit.xml"
            xml.parent.mkdir(parents=True)
            cases = "\n".join(
                f'<testcase name="t{i}" classname="picket-core::integration"><failure message="bad"/></testcase>'
                for i in range(4)
            )
            xml.write_text(
                f'<testsuites><testsuite name="picket-core::integration">{cases}</testsuite></testsuites>',
                encoding="utf-8",
            )
            report = MOD.collect_reports([xml])
            payloads = MOD.build_issue_payloads(
                report,
                run_url="https://example.invalid/run/1",
                commit="0123456789abcdef",
                event="push",
            )
            self.assertEqual(len(payloads), 1)
            key, title, body = payloads[0]
            self.assertEqual(key, "burst")
            self.assertIn("4 tests failed", title)
            self.assertIn("<!-- ci-test-tracker:burst -->", body)

    def test_individual_payloads_include_dedupe_marker_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            xml = root / "junit-rust-x86_64-shard-2-1" / "junit.xml"
            xml.parent.mkdir(parents=True)
            xml.write_text(
                '<testsuites><testsuite name="picket-core::integration">'
                '<testcase name="alpha::beta" classname="picket-core::integration">'
                '<failure message="panicked">details</failure></testcase>'
                "</testsuite></testsuites>",
                encoding="utf-8",
            )
            report = MOD.collect_reports([xml])
            payloads = MOD.build_issue_payloads(
                report,
                run_url="https://example.invalid/run/2",
                commit="fedcba9876543210",
                event="push",
            )
            self.assertEqual(len(payloads), 1)
            key, title, body = payloads[0]
            self.assertEqual(key, "picket-core::integration::alpha::beta")
            self.assertEqual(title, "CI failure on main: alpha::beta")
            self.assertIn(f"<!-- ci-test-tracker:{key} -->", body)
            summary = MOD.render_summary(report, run_url="https://example.invalid/run/2", commit="fedcba9876543210", event="push")
            self.assertIn("picket-core::integration::alpha::beta", summary)

    def test_merges_same_test_failing_across_architectures_into_one_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for subdir in ("junit-rust-x86_64-shard-1-1", "junit-edge-arm64-shard-1-1"):
                xml = root / subdir / "junit.xml"
                xml.parent.mkdir(parents=True)
                xml.write_text(
                    '<testsuites><testsuite name="picket-api::unit">'
                    '<testcase name="shared_case" classname="picket-api::unit">'
                    '<failure message="boom"/></testcase>'
                    "</testsuite></testsuites>",
                    encoding="utf-8",
                )
            report = MOD.collect_reports(root.rglob("*.xml"))
            self.assertEqual(len(report.issues), 2)
            payloads = MOD.build_issue_payloads(
                report,
                run_url="https://example.invalid/run/3",
                commit="abcdef0123456789",
                event="push",
            )
            self.assertEqual(len(payloads), 1)
            _, _, body = payloads[0]
            self.assertIn("arm64, x86_64", body)
            self.assertIn("failed: 2, passed: 0", body)

    def test_list_open_bot_issues_paginates_and_skips_pull_requests(self) -> None:
        pages: list[str] = []

        def fake_request(_method: str, path: str, **_kwargs: object) -> object:
            pages.append(path)
            if path.endswith("&page=1"):
                return [{"number": i, "body": ""} for i in range(99)] + [
                    {"number": 100, "body": "", "pull_request": {}}
                ]
            return [{"number": 101, "body": MOD.marker_for("target")}]

        orig = MOD._github_request
        MOD._github_request = fake_request
        try:
            got = MOD._list_open_bot_issues("/repos/o/r", "tok")
        finally:
            MOD._github_request = orig
        self.assertEqual(len(pages), 2)
        self.assertEqual(len(got), 100)
        self.assertEqual(got[-1]["number"], 101)


if __name__ == "__main__":
    unittest.main()
