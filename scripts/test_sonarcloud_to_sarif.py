#!/usr/bin/env python3
"""Unit tests for scripts/sonarcloud-to-sarif.py."""

from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import sys
from contextlib import redirect_stdout
from unittest import TestCase, main, mock

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "sonarcloud-to-sarif.py"
SPEC = importlib.util.spec_from_file_location("sonarcloud_to_sarif", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load module spec from {SCRIPT_PATH}")
mod = importlib.util.module_from_spec(SPEC)
sys.modules["sonarcloud_to_sarif"] = mod
SPEC.loader.exec_module(mod)


SAMPLE_SHA = "00968da03031748aa5fc9da16a1c4010de485359"
PROJECT_KEY = "example-project"


class ParseCheckRunUrlTests(TestCase):
    def test_parses_branch_url(self) -> None:
        target = mod.parse_check_run_url(
            f"https://sonarcloud.io/dashboard?id={PROJECT_KEY}&branch=main",
            SAMPLE_SHA,
            expected_project_key=PROJECT_KEY,
        )
        self.assertEqual(
            target,
            mod.SyncTarget(
                project_key=PROJECT_KEY,
                kind="branch",
                value="main",
                ref="refs/heads/main",
                sha=SAMPLE_SHA,
            ),
        )

    def test_parses_pull_request_url(self) -> None:
        target = mod.parse_check_run_url(
            f"https://sonarcloud.io/dashboard?id={PROJECT_KEY}&pullRequest=27",
            SAMPLE_SHA,
            expected_project_key=PROJECT_KEY,
        )
        self.assertEqual(
            target,
            mod.SyncTarget(
                project_key=PROJECT_KEY,
                kind="pull_request",
                value="27",
                ref="refs/pull/27/head",
                sha=SAMPLE_SHA,
            ),
        )

    def test_rejects_unexpected_host_or_project(self) -> None:
        self.assertIsNone(
            mod.parse_check_run_url(
                f"http://sonarcloud.io/dashboard?id={PROJECT_KEY}&branch=main",
                SAMPLE_SHA,
                expected_project_key=PROJECT_KEY,
            )
        )
        self.assertIsNone(
            mod.parse_check_run_url(
                f"https://evil.example/dashboard?id={PROJECT_KEY}&branch=main",
                SAMPLE_SHA,
                expected_project_key=PROJECT_KEY,
            )
        )
        self.assertIsNone(
            mod.parse_check_run_url(
                "https://sonarcloud.io/dashboard?id=other_project&branch=main",
                SAMPLE_SHA,
                expected_project_key=PROJECT_KEY,
            )
        )


class VerifyTargetShaTests(TestCase):
    def test_retries_until_sha_matches(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="branch",
            value="main",
            ref="refs/heads/main",
            sha=SAMPLE_SHA,
        )
        responses = [
            {"branches": [{"name": "main", "commit": {"sha": "1" * 40}}]},
            {"branches": [{"name": "main", "commit": {"sha": SAMPLE_SHA}}]},
        ]
        calls = {"count": 0}

        def fake_fetch(_path: str, _params: dict[str, str], token: str | None = None) -> dict:
            resp = responses[calls["count"]]
            calls["count"] += 1
            return resp

        matched, reason = mod.verify_target_sha(
            target,
            max_attempts=3,
            sleep_seconds=0,
            fetcher=fake_fetch,
            sleeper=lambda _: None,
        )
        self.assertTrue(matched)
        self.assertEqual(reason, "matched")
        self.assertEqual(calls["count"], 2)

    def test_skips_when_pr_missing(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="pull_request",
            value="99",
            ref="refs/pull/99/head",
            sha=SAMPLE_SHA,
        )
        matched, _ = mod.verify_target_sha(
            target,
            max_attempts=2,
            sleep_seconds=0,
            fetcher=lambda _p, _q, token=None: {"pullRequests": []},
            sleeper=lambda _: None,
        )
        self.assertFalse(matched)

    def test_does_not_treat_missing_sha_as_match(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="branch",
            value="main",
            ref="refs/heads/main",
            sha=SAMPLE_SHA,
        )
        matched, reason = mod.verify_target_sha(
            target,
            max_attempts=2,
            sleep_seconds=0,
            fetcher=lambda _p, _q, token=None: {"branches": [{"name": "main"}]},
            sleeper=lambda _: None,
        )
        self.assertFalse(matched)
        self.assertIn("no analyzed commit SHA", reason)


class FetchOpenIssuesTests(TestCase):
    def test_paginates_and_merges_rules(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="branch",
            value="main",
            ref="refs/heads/main",
            sha=SAMPLE_SHA,
        )
        pages = {
            "1": {
                "total": 2,
                "issues": [{"key": "k1", "rule": "r1"}],
                "rules": [{"key": "r1", "name": "Rule 1"}],
            },
            "2": {
                "total": 2,
                "issues": [{"key": "k2", "rule": "r2"}],
                "rules": [{"key": "r2", "name": "Rule 2"}],
            },
        }

        def fake_fetch(_path: str, params: dict[str, str], token: str | None = None) -> dict:
            return pages[params["p"]]

        issues, rules = mod.fetch_open_issues(target, fetcher=fake_fetch)
        self.assertEqual([i["key"] for i in issues], ["k1", "k2"])
        self.assertEqual(set(rules.keys()), {"r1", "r2"})

    def test_raises_on_incomplete_export(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="branch",
            value="main",
            ref="refs/heads/main",
            sha=SAMPLE_SHA,
        )

        def fake_fetch(_path: str, params: dict[str, str], token: str | None = None) -> dict:
            return {
                "total": 10001,
                "issues": [{"key": f"k-{params['p']}", "rule": "r1"}],
                "rules": [],
            }

        with self.assertRaises(mod.SonarApiError):
            mod.fetch_open_issues(target, fetcher=fake_fetch)

    def test_raises_when_total_changes_or_keys_repeat_across_pages(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="branch",
            value="main",
            ref="refs/heads/main",
            sha=SAMPLE_SHA,
        )
        changing_pages = {
            "1": {"total": 2, "issues": [{"key": "k1", "rule": "r1"}], "rules": []},
            "2": {"total": 1, "issues": [], "rules": []},
        }
        with self.assertRaises(mod.SonarApiError):
            mod.fetch_open_issues(
                target,
                fetcher=lambda _p, params, token=None: changing_pages[params["p"]],
            )

        duplicate_pages = {
            "1": {"total": 2, "issues": [{"key": "k1", "rule": "r1"}], "rules": []},
            "2": {"total": 2, "issues": [{"key": "k1", "rule": "r1"}], "rules": []},
        }
        with self.assertRaises(mod.SonarApiError):
            mod.fetch_open_issues(
                target,
                fetcher=lambda _p, params, token=None: duplicate_pages[params["p"]],
            )


class BuildSarifTests(TestCase):
    def test_maps_vulnerabilities_bugs_smells_flows_and_duplicate_hashes(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="branch",
            value="main",
            ref="refs/heads/main",
            sha=SAMPLE_SHA,
        )
        issues = [
            {
                "key": "issue-2",
                "rule": "githubactions:S8482",
                "severity": "BLOCKER",
                "type": "VULNERABILITY",
                "component": f"{PROJECT_KEY}:.github/workflows/ci.yml",
                "line": 112,
                "hash": "samehash",
                "textRange": {"startLine": 112, "endLine": 112, "startOffset": 12, "endOffset": 50},
                "message": "Avoid executing downloaded artifacts.",
                "tags": ["cwe"],
                "organization": "example",
                "impacts": [{"softwareQuality": "SECURITY", "severity": "HIGH"}],
            },
            {
                "key": "issue-1",
                "rule": "githubactions:S8482",
                "severity": "BLOCKER",
                "type": "VULNERABILITY",
                "component": f"{PROJECT_KEY}:.github/workflows/ci.yml",
                "line": 49,
                "hash": "samehash",
                "textRange": {"startLine": 49, "endLine": 49, "startOffset": 12, "endOffset": 50},
                "message": "Avoid executing downloaded artifacts.",
                "tags": ["cwe"],
                "organization": "example",
                "impacts": [{"softwareQuality": "SECURITY", "severity": "HIGH"}],
            },
            {
                "key": "issue-bug",
                "rule": "rust:S7493",
                "severity": "MAJOR",
                "type": "BUG",
                "component": f"{PROJECT_KEY}:apps/picket-core/src/main.rs",
                "line": 234,
                "hash": "bughash",
                "textRange": {"startLine": 234, "endLine": 234, "startOffset": 36, "endOffset": 59},
                "flows": [
                    {
                        "locations": [
                            {
                                "component": f"{PROJECT_KEY}:apps/picket-core/src/main.rs",
                                "textRange": {
                                    "startLine": 127,
                                    "endLine": 127,
                                    "startOffset": 17,
                                    "endOffset": 22,
                                },
                                "msg": "this is an asynchronous context",
                            }
                        ]
                    }
                ],
                "message": "Use an async file API.",
                "tags": ["async"],
                "organization": "example",
                "impacts": [{"softwareQuality": "RELIABILITY", "severity": "HIGH"}],
            },
            {
                "key": "issue-smell",
                "rule": "typescript:S7773",
                "severity": "MINOR",
                "type": "CODE_SMELL",
                "component": f"{PROJECT_KEY}:ui/src/app.tsx",
                "line": 10,
                "message": "Prefer Number.parseInt.",
                "tags": ["es2015", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9"],
                "organization": "example",
                "impacts": [{"softwareQuality": "MAINTAINABILITY", "severity": "LOW"}],
            },
            {
                "key": "project-level-no-file",
                "rule": "common:S9999",
                "severity": "MINOR",
                "type": "CODE_SMELL",
                "component": PROJECT_KEY,
                "message": "Project-level issue without file path",
                "organization": "example",
            },
        ]
        rules = {
            "githubactions:S8482": {
                "key": "githubactions:S8482",
                "name": "Avoid executing downloaded artifacts without verification",
                "lang": "githubactions",
                "langName": "GitHub Actions",
            },
            "rust:S7493": {
                "key": "rust:S7493",
                "name": "Blocking operations should not be used in async contexts",
                "lang": "rust",
                "langName": "Rust",
            },
            "typescript:S7773": {
                "key": "typescript:S7773",
                "name": "Use Number methods",
                "lang": "ts",
                "langName": "TypeScript",
            },
        }

        sarif = mod.build_sarif(target, issues, rules)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "SonarQube Cloud")

        sarif_rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(set(sarif_rules.keys()), {"githubactions:S8482", "rust:S7493", "typescript:S7773"})
        self.assertEqual(sarif_rules["githubactions:S8482"]["properties"]["security-severity"], "9.5")
        self.assertNotIn("security-severity", sarif_rules["rust:S7493"]["properties"])
        self.assertNotIn("security-severity", sarif_rules["typescript:S7773"]["properties"])
        self.assertLessEqual(len(sarif_rules["typescript:S7773"]["properties"]["tags"]), 10)

        results = run["results"]
        self.assertEqual(len(results), 4)

        # Sorted deterministically by line: line 49 comes before line 112 and gets unique, stable fingerprints.
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 49)
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["startColumn"], 13)
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["endColumn"], 51)
        self.assertEqual(
            results[0]["partialFingerprints"]["primaryLocationLineHash"], "samehash:issue-1"
        )
        self.assertEqual(results[1]["locations"][0]["physicalLocation"]["region"]["startLine"], 112)
        self.assertEqual(
            results[1]["partialFingerprints"]["primaryLocationLineHash"], "samehash:issue-2"
        )
        self.assertEqual(results[0]["level"], "error")

        # Resolving/removing issue-1 must not change issue-2's fingerprint.
        after_resolve = mod.build_sarif(
            target, [i for i in issues if i["key"] != "issue-1"], rules
        )
        remaining_s8482 = [
            r for r in after_resolve["runs"][0]["results"] if r["ruleId"] == "githubactions:S8482"
        ]
        self.assertEqual(len(remaining_s8482), 1)
        self.assertEqual(
            remaining_s8482[0]["partialFingerprints"]["primaryLocationLineHash"],
            "samehash:issue-2",
        )

        bug_result = results[2]
        self.assertEqual(bug_result["level"], "warning")
        self.assertEqual(len(bug_result["relatedLocations"]), 1)
        self.assertEqual(
            bug_result["relatedLocations"][0]["physicalLocation"]["region"]["startLine"], 127
        )
        self.assertIn(
            "Related locations: [this is an asynchronous context](1)",
            bug_result["message"]["text"],
        )

        smell_result = results[3]
        self.assertEqual(smell_result["level"], "note")
        self.assertEqual(
            smell_result["partialFingerprints"]["primaryLocationLineHash"],
            "sonar-key:issue-smell",
        )

        # Moving a hashless keyed issue to another line must preserve its fingerprint.
        moved_smell = dict(issues[3], line=42)
        moved_sarif = mod.build_sarif(target, [moved_smell], rules)
        self.assertEqual(
            moved_sarif["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"],
            "sonar-key:issue-smell",
        )

    def test_empty_issues_still_produces_valid_sarif(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="pull_request",
            value="14",
            ref="refs/pull/14/head",
            sha=SAMPLE_SHA,
        )
        sarif = mod.build_sarif(target, [], {})
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["rules"], [])

    def test_encodes_special_characters_in_sarif_uris(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="branch",
            value="main",
            ref="refs/heads/main",
            sha=SAMPLE_SHA,
        )
        issues = [
            {
                "key": "encoded-uri",
                "rule": "typescript:S1000",
                "severity": "MINOR",
                "type": "CODE_SMELL",
                "component": f"{PROJECT_KEY}:ui/src/a#b c.tsx",
                "line": 5,
                "hash": "enc1",
                "message": "Check filename encoding.",
                "organization": "example",
                "flows": [
                    {
                        "locations": [
                            {
                                "component": f"{PROJECT_KEY}:ui/src/rel?x=1.tsx",
                                "textRange": {"startLine": 2, "endLine": 2},
                                "msg": "related",
                            }
                        ]
                    }
                ],
            }
        ]
        sarif = mod.build_sarif(target, issues, {})
        res = sarif["runs"][0]["results"][0]
        self.assertEqual(
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "ui/src/a%23b%20c.tsx",
        )
        self.assertEqual(
            res["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "ui/src/rel%3Fx%3D1.tsx",
        )


    def test_links_related_locations_from_the_message_with_escaped_labels(self) -> None:
        target = mod.SyncTarget(
            project_key=PROJECT_KEY,
            kind="branch",
            value="main",
            ref="refs/heads/main",
            sha=SAMPLE_SHA,
        )
        flow_issue = {
            "key": "linked",
            "rule": "rust:S1000",
            "severity": "MAJOR",
            "type": "BUG",
            "component": f"{PROJECT_KEY}:src/lib.rs",
            "line": 9,
            "hash": "h1",
            "message": "Check this.",
            "organization": "example",
            "flows": [
                {
                    "locations": [
                        {
                            "component": f"{PROJECT_KEY}:src/lib.rs",
                            "textRange": {"startLine": 2, "endLine": 2},
                            "msg": "a[0]",
                        },
                        {
                            "component": f"{PROJECT_KEY}:src/lib.rs",
                            "textRange": {"startLine": 3, "endLine": 3},
                            "msg": "x\\y",
                        },
                    ]
                }
            ],
        }
        plain_issue = {**flow_issue, "key": "plain", "hash": "h2", "flows": []}
        sarif = mod.build_sarif(target, [flow_issue, plain_issue], {})
        by_key = {
            r["partialFingerprints"]["primaryLocationLineHash"].split(":")[1]: r
            for r in sarif["runs"][0]["results"]
        }
        text = by_key["linked"]["message"]["text"]
        self.assertTrue(text.startswith("Check this.\n\n"))
        self.assertIn("Related locations: [a\\[0\\]](1), [x\\\\y](2)", text)
        for loc in by_key["linked"]["relatedLocations"]:
            self.assertIn(f"]({loc['id']})", text)
        self.assertTrue(text.endswith(mod.build_issue_url(target, "linked")))
        self.assertNotIn("Related locations", by_key["plain"]["message"]["text"])

    def test_limits_related_locations_and_links_after_deduplication(self) -> None:
        target = mod.SyncTarget(PROJECT_KEY, "branch", "main", "refs/heads/main", SAMPLE_SHA)
        component = f"{PROJECT_KEY}:src/example.ts"
        locations = [
            {"component": component, "textRange": {"startLine": n}, "msg": f"line {n}"}
            for n in range(1, 107)
        ]
        for count in (100, 106):
            with self.subTest(count=count):
                issue = {
                    "key": "complex",
                    "rule": "typescript:S3776",
                    "component": component,
                    "flows": [
                        {"locations": locations[:50]},
                        {"locations": [{"component": PROJECT_KEY}, *locations[49:count]]},
                    ],
                }
                sarif = mod.build_sarif(target, [issue], {})
                result = sarif["runs"][0]["results"][0]
                related = result["relatedLocations"]
                self.assertEqual([loc["id"] for loc in related], list(range(1, 101)))
                text = result["message"]["text"]
                self.assertIn("[line 100](100)", text)
                self.assertNotIn("](101)", text)
                if count == 106:
                    self.assertIn("Showing 100 of 106 related locations", text)
                else:
                    self.assertNotIn("Showing", text)
                self.assertTrue(text.endswith(mod.build_issue_url(target, "complex")))


class MainFlowTests(TestCase):
    def test_skips_when_analyzed_sha_changes_during_fetch(self) -> None:
        branch_calls = {"count": 0}

        def fake_fetch(path: str, _params: dict[str, str], token: str | None = None) -> dict:
            if path == "/api/project_branches/list":
                branch_calls["count"] += 1
                sha = SAMPLE_SHA if branch_calls["count"] == 1 else "f" * 40
                return {"branches": [{"name": "main", "commit": {"sha": sha}}]}
            if path == "/api/issues/search":
                return {"total": 0, "issues": [], "rules": []}
            raise AssertionError(f"Unexpected path {path}")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mod.main(
                ["--project-key", PROJECT_KEY, "--branch", "main"],
                fetcher=fake_fetch,
            )
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["skip"])
        self.assertIn("Analysis changed during export", payload["reason"])


class TransportHardeningTests(TestCase):
    def test_gateway_errors_share_the_reset_retry_budget(self) -> None:
        import urllib.error

        with (
            mock.patch.object(mod, "_build_https_opener") as build,
            mock.patch.object(mod.time, "sleep") as sleep,
        ):
            gateway = urllib.error.HTTPError("https://sonarcloud.io", 502, "Bad Gateway", {}, io.BytesIO())
            build.return_value.open.side_effect = [
                gateway,
                ConnectionResetError(),
                io.BytesIO(b'{"pullRequests": []}'),
            ]
            result = mod.sonar_get_json("/api/project_pull_requests/list", {})
            self.assertEqual(result, {"pullRequests": []})
            self.assertTrue(gateway.closed)
            self.assertEqual(sleep.call_args_list, [mock.call(1), mock.call(2)])

    def test_persistent_gateway_errors_report_the_last_status_without_the_body(self) -> None:
        import urllib.error

        errors = [
            urllib.error.HTTPError("https://sonarcloud.io", code, "Unavailable", {}, io.BytesIO(b"upstream detail"))
            for code in (503, 502, 504)
        ]
        with (
            mock.patch.object(mod, "_build_https_opener") as build,
            mock.patch.object(mod.time, "sleep") as sleep,
        ):
            build.return_value.open.side_effect = errors
            with self.assertRaises(mod.SonarApiError) as caught:
                mod.sonar_get_json("/api/issues/search", {})
            self.assertEqual(caught.exception.status, 504)
            self.assertNotIn("upstream detail", str(caught.exception))
            self.assertTrue(all(error.closed for error in errors))
            self.assertEqual(sleep.call_args_list, [mock.call(1), mock.call(2)])

    def test_retries_resets_during_open_and_read(self) -> None:
        import urllib.error

        interrupted = mock.MagicMock()
        interrupted.__enter__.return_value.read.side_effect = ConnectionResetError()
        with (
            mock.patch.object(mod, "_build_https_opener") as build,
            mock.patch.object(mod.time, "sleep") as sleep,
        ):
            build.return_value.open.side_effect = [
                urllib.error.URLError(ConnectionResetError()),
                interrupted,
                io.BytesIO(b'{"pullRequests": []}'),
            ]
            result = mod.sonar_get_json("/api/project_pull_requests/list", {})
            self.assertEqual(result, {"pullRequests": []})
            self.assertEqual(sleep.call_args_list, [mock.call(1), mock.call(2)])

    def test_limits_reset_retries_and_fails_other_errors_immediately(self) -> None:
        import urllib.error

        for error, attempts in (
            (urllib.error.URLError(ConnectionResetError()), 3),
            (urllib.error.URLError("invalid request"), 1),
            (urllib.error.HTTPError("https://sonarcloud.io", 403, "Forbidden", {}, io.BytesIO()), 1),
        ):
            with (
                self.subTest(error=error),
                mock.patch.object(mod, "_build_https_opener") as build,
                mock.patch.object(mod.time, "sleep"),
            ):
                build.return_value.open.side_effect = error
                with self.assertRaises(mod.SonarApiError):
                    mod.sonar_get_json("/api/issues/search", {})
                self.assertEqual(build.return_value.open.call_count, attempts)

    def test_opener_forbids_file_http_and_redirects(self) -> None:
        import urllib.error
        import urllib.request

        opener = mod._build_https_opener()
        with self.assertRaises(urllib.error.URLError):
            opener.open("file:///etc/passwd", timeout=1)
        with self.assertRaises(urllib.error.URLError):
            opener.open("http://sonarcloud.io/api/system/status", timeout=1)

        handler = mod._NoRedirectHandler()
        req = urllib.request.Request("https://sonarcloud.io/api/issues/search")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(
                req,
                io.BytesIO(b""),
                302,
                "Found",
                {},
                "https://evil.example/steal",
            )
        self.assertEqual(ctx.exception.code, 302)
        self.assertIn("Unexpected redirect", str(ctx.exception))
        ctx.exception.close()

    def test_sonar_get_json_rejects_bad_base_urls(self) -> None:
        for bad in (
            "http://sonarcloud.io",
            "file:///etc/passwd",
            "https://evil.example",
            "https://user:pass@sonarcloud.io",
            "https://sonarcloud.io?x=1",
        ):
            with self.assertRaises(ValueError, msg=bad):
                mod.sonar_get_json("/api/issues/search", {}, base_url=bad)


if __name__ == "__main__":
    main()
