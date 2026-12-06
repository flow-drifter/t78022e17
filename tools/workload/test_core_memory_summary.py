import runpy
import tempfile
import unittest
from pathlib import Path


class CommitSummaryTests(unittest.TestCase):
    def test_each_arm_requires_a_summary_object(self):
        validate = runpy.run_path(str(Path(__file__).with_name("summarize-core-memory-158.py")))[
            "validate_commit_summary_files"
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for profile in ("standard", "fanout"):
                for short in ("abcdef0", "1234567"):
                    with self.subTest(profile=profile, short=short):
                        arm = root / profile / short
                        arm.mkdir(parents=True)
                        (arm / "summary.json").write_text("null")
                        (arm / "summary.md").write_text(f"# Workload baseline: {short}\n")
                        errors = []
                        validate(root, profile, short, short, "a" * 40, 2,
                                 profile == "standard", {}, {}, errors, [])
                        self.assertEqual(errors, [f"{profile}/{short}/summary.json: root must be a JSON object"])
