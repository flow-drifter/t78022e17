"""Fails on a download in a workflow that has no time limit: a slow mirror can hold up a job for hours."""
import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def findings(text: str) -> list[str]:
    found = []
    lines = [re.sub(r"(^|\s)#.*", "", line) for line in text.splitlines()]
    # A command over several lines is one command.
    for command in re.sub(r"\\\n", " ", "\n".join(lines)).splitlines():
        if re.search(r"\bapt-get\s", command):
            found.append("use scripts/apt-install.sh, which limits the downloads")
        if re.search(r"\bcurl\s+[\"']?(-|\$|https?:)", command) and "--max-time" not in command:
            found.append("give curl --max-time")
        if re.search(r"\bgh run download\b", command) and not re.search(r"\btimeout\s[^;&|]*\bgh run download\b", command):
            found.append("run gh run download under timeout")
        if re.search(r"\bnpm\s+(-[^;&|]*\s)?(ci|install)\b", command):
            found.append("use scripts/npm-ci.sh, which limits the downloads")
    # A step runs from its "- " to the next line that is indented no deeper.
    for i, line in enumerate(lines):
        if "uses: actions/download-artifact@" not in line:
            continue
        start = next(n for n in range(i, -1, -1) if re.match(r"\s*- ", lines[n]))
        indent = lines[start].index("-")
        step = [lines[start]]
        for later in lines[start + 1:]:
            if later.strip() and len(later) - len(later.lstrip()) <= indent:
                break
            step.append(later)
        if not any(re.match(r"\s*(- )?timeout-minutes:", part) for part in step):
            found.append("give the download-artifact step timeout-minutes")
    return found


class CiDownloadTests(unittest.TestCase):
    def test_the_workflows_limit_their_downloads(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            with self.subTest(path.name):
                self.assertEqual(findings(path.read_text(encoding="utf-8")), [])

    def test_downloads_without_a_limit(self):
        for text in (
            "run: sudo apt-get update",
            "run: sudo apt-get -qq install -y minisign",
            "run: curl -fsS https://example.com",
            "run: curl https://example.com",
            "run: |\n  curl -fsS \\\n    https://example.com",
            "run: gh run download 1 --dir x || mkdir x",
            "run: timeout 1m gh auth status && gh run download 1",
            "run: npm ci --prefix ui --ignore-scripts",
            "run: npm --prefix ui ci",
            "run: |\n  cd ui\n  npm install",
            "- uses: actions/download-artifact@v8\n- timeout-minutes: 5\n  run: x",
            "- name: x\n  uses: actions/download-artifact@v8\n  with:\n    name: y",
        ):
            with self.subTest(text):
                self.assertEqual(len(findings(text)), 1)

    def test_limited_downloads_and_other_text(self):
        for text in (
            "run: scripts/apt-install.sh minisign",
            "run: curl -fsS \\\n  --max-time 30 https://example.com",
            "run: if timeout --kill-after=10s 5m gh run download 1 \\\n  --dir x; then",
            "run: ../scripts/npm-ci.sh",
            "# apt-get update, then curl -fsS",
            "name: curl",
            "- timeout-minutes: 5\n  uses: actions/download-artifact@v8",
            "- uses: actions/download-artifact@v8\n  with:\n    name: y\n  timeout-minutes: 5",
        ):
            with self.subTest(text):
                self.assertEqual(findings(text), [])


if __name__ == "__main__":
    unittest.main()
