import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SUPERVISOR = Path(__file__).with_name("summarize-core-memory-158.py")
CORE = """
import os, signal, sys, time
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
with open(os.environ["DUMP_HEAPTRACK_OUTPUT"], "wb") as stream:
    stream.write(b"sample")
if sys.argv[1] == "wait":
    time.sleep(30)
"""


class HeaptrackSupervisorTests(unittest.TestCase):
    def capture(self, compressor, core_mode, expect_success):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            command = root / "compressor"
            command.write_text(f"#!{sys.executable}\n" + compressor)
            command.chmod(0o700)
            result = subprocess.run([
                sys.executable, str(SUPERVISOR), "supervise-heaptrack",
                "--prof-dir", tmp, "--raw-comp-bin", str(command),
                "--preload-lib", "", "--real-core", sys.executable,
                "--comp-flush-timeout-s", "0.5", "--", "-c", CORE, core_mode,
            ], timeout=10, check=False)
            self.assertEqual((root / "raw-core.rc").read_text().strip(), "0")
            self.assertEqual((root / "raw-compressor.rc").read_text().strip(), "0")
            self.assertEqual(result.returncode == 0, expect_success)
            self.assertEqual((root / "raw-eof.ok").read_text().strip(), str(int(expect_success)))
            if expect_success:
                self.assertEqual(gzip.decompress((root / "picket-core-run-2.raw.gz").read_bytes()), b"sample")
            else:
                output = root / "result"
                status = subprocess.run([
                    sys.executable, str(SUPERVISOR), "finalize-heaptrack", "--ht-work", tmp,
                    "--ht-dir", str(output), "--target-sha", "a" * 40,
                    "--settle-s", "30", "--workload-ok", "1",
                ], check=False)
                self.assertNotEqual(status.returncode, 0)
                self.assertIn("EOF", json.loads((output / "status.json").read_text())["reason"])

    def test_early_zero_exit_after_valid_prefix(self):
        self.capture(
            "import sys, gzip\nsys.stdout.buffer.write(gzip.compress(sys.stdin.buffer.read(1)))",
            "wait", False,
        )

    def test_zero_exit_on_forced_flush_timeout(self):
        self.capture(
            "import signal, sys\nsignal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
            "sys.stdin.buffer.read()\nsignal.pause()", "exit", False,
        )

    def test_zero_exit_after_eof(self):
        self.capture(
            "import gzip, sys\nsys.stdout.buffer.write(gzip.compress(sys.stdin.buffer.read()))",
            "exit", True,
        )


if __name__ == "__main__":
    unittest.main()
