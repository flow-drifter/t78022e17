"""Unit tests for scripts/ci-changed-jobs.py, on ci.yml itself."""

from __future__ import annotations

import copy
import importlib.util
import pathlib
import shutil
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("ci_changed_jobs", ROOT / "scripts" / "ci-changed-jobs.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)
WORKFLOW = (ROOT / MOD.WORKFLOW).read_text(encoding="utf-8")


@unittest.skipUnless(shutil.which("yq"), "needs yq")
class ChangedJobsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.base = MOD.parse(WORKFLOW)

    def groups_after(self, change) -> list[str]:
        head = copy.deepcopy(self.base)
        change(head)
        return MOD.groups(self.base, head)

    def test_a_changed_job_selects_its_group(self) -> None:
        for job, groups in (
            ("rust-tests", ["rust"]),
            ("edge-arm64-tests", ["edge"]),
            ("ui-live-core", ["ui_live_core"]),
            ("browser-extension", ["browser_extension"]),
            ("fuzz", ["fuzz"]),
            # Every run has them, or none of a pull request.
            ("shell-lint", []),
            ("test-report", []),
        ):
            with self.subTest(job):
                self.assertEqual(self.groups_after(lambda w, job=job: w["jobs"][job].update(x=1)), groups)

    def test_every_job_of_a_pull_request_can_be_selected(self) -> None:
        always = {"changes", "shell-lint", "semgrep"}
        # `deps` stays in the path filters, for every workflow.
        for job in set(self.base["jobs"]["ci"]["needs"]) - always - {"dependency-review"}:
            with self.subTest(job):
                self.assertTrue(self.groups_after(lambda w, job=job: w["jobs"][job].update(x=1)))

    def test_run_grouping_and_comments_reach_no_job(self) -> None:
        self.assertEqual(self.groups_after(lambda w: w["concurrency"].update(group="x")), [])
        self.assertEqual(MOD.groups(self.base, MOD.parse("# A comment\n" + WORKFLOW)), [])

    def test_shared_settings_and_the_selection_reach_every_job(self) -> None:
        self.assertEqual(self.groups_after(lambda w: w["env"].update(X="1")), ["all"])
        self.assertEqual(self.groups_after(lambda w: w["jobs"]["changes"]["steps"].pop()), ["all"])

    def test_a_shared_step_reaches_each_job_that_uses_it(self) -> None:
        # The edge tests take this step from the Rust tests, by a YAML anchor.
        changed = WORKFLOW.replace("name: Download the compiled test suite", "name: Download it")
        self.assertNotEqual(changed, WORKFLOW)
        self.assertEqual(MOD.groups(self.base, MOD.parse(changed)), ["edge", "rust"])


if __name__ == "__main__":
    unittest.main()
