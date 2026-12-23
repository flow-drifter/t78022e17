"""Exercise artifact retries with a failing, partially extracting gh command."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("download-packages.sh")


class DownloadPackagesTests(unittest.TestCase):
    def run_download(self, failures):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            commands = root / "bin"
            commands.mkdir()
            gh = commands / "gh"
            gh.write_text('''#!/bin/bash
set -eu
[[ "$*" == "run download 123 --name packages --dir "* ]]
count=0
[ ! -f count ] || count=$(cat count)
count=$((count + 1))
echo "$count" > count
dest=${@: -1}
[ ! -e "$dest/partial" ]
if [ "$count" -le "$FAILURES" ]; then
    touch "$dest/partial"
    exit 1
fi
echo complete > "$dest/manifest"
''')
            gh.chmod(0o755)
            sleep = commands / "sleep"
            sleep.write_text('#!/bin/sh\necho "$1" >> delays\n')
            sleep.chmod(0o755)
            result = subprocess.run(
                ["bash", str(SCRIPT)], cwd=root, check=False, capture_output=True, text=True,
                env={**os.environ, "PATH": f"{commands}:{os.environ['PATH']}",
                     "RUN_ID": "123", "FAILURES": str(failures)},
            )
            self.assertEqual(int((root / "count").read_text()), min(failures + 1, 3))
            self.assertEqual(list((root / "target").glob("packages-download.*")), [])
            if failures < 3:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual([p.name for p in (root / "target/packages").iterdir()], ["manifest"])
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root / "target/packages").exists())
            delays = root / "delays"
            self.assertEqual(delays.read_text().splitlines() if delays.exists() else [],
                             ["10", "20"][:min(failures, 2)])

    def test_first_attempt(self):
        self.run_download(0)

    def test_recovers_after_partial_downloads(self):
        self.run_download(2)

    def test_exhausted_retries_fail(self):
        self.run_download(3)
