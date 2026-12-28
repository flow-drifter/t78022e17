"""Exercise artifact retries with a failing or hanging, partially extracting gh command."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("download-packages.sh")


class DownloadPackagesTests(unittest.TestCase):
    def run_download(self, failures, how="exit 1", artifact="packages", destination="target/packages", args=()):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            commands = root / "bin"
            commands.mkdir()
            gh = commands / "gh"
            gh.write_text('''#!/bin/bash
set -eu
[[ "$*" == "run download 123 --name $ARTIFACT --dir "* ]]
count=0
[ ! -f count ] || count=$(cat count)
count=$((count + 1))
echo "$count" > count
dest=${@: -1}
[ ! -e "$dest/partial" ]
if [ "$count" -le "$FAILURES" ]; then
    touch "$dest/partial"
    eval "$HOW"
fi
echo complete > "$dest/manifest"
''')
            gh.chmod(0o755)
            sleep = commands / "sleep"
            sleep.write_text('#!/bin/sh\necho "$1" >> delays\n')
            sleep.chmod(0o755)
            # The script's limit, cut to seconds.
            timeout = commands / "timeout"
            timeout.write_text('''#!/bin/bash
[[ "$1 $2" == "--kill-after=10s 3m" ]] || exit 99
exec /usr/bin/timeout --kill-after=1s 5s "${@:3}"
''')
            timeout.chmod(0o755)
            result = subprocess.run(
                ["bash", str(SCRIPT), *args], cwd=root, check=False, capture_output=True, text=True,
                env={**os.environ, "PATH": f"{commands}:{os.environ['PATH']}",
                     "RUN_ID": "123", "FAILURES": str(failures), "HOW": how, "ARTIFACT": artifact},
            )
            self.assertEqual(int((root / "count").read_text()), min(failures + 1, 3))
            self.assertEqual(list((root / "target").glob("packages-download.*")), [])
            if failures < 3:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual([p.name for p in (root / destination).iterdir()], ["manifest"])
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root / destination).exists())
            delays = root / "delays"
            self.assertEqual(delays.read_text().splitlines() if delays.exists() else [],
                             ["10", "20"][:min(failures, 2)])

    def test_first_attempt(self):
        self.run_download(0)

    def test_another_artifact_into_a_directory_of_its_own(self):
        self.run_download(1, artifact="packages-edge-x86_64", destination="target/edges/x86_64",
                          args=("packages-edge-x86_64", "target/edges/x86_64"))

    def test_recovers_after_partial_downloads(self):
        self.run_download(2)

    def test_recovers_after_a_hung_download(self):
        self.run_download(1, how="exec /usr/bin/sleep 60")

    def test_exhausted_retries_fail(self):
        self.run_download(3)
