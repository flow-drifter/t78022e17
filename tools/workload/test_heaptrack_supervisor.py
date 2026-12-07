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

    def test_prefix_consumer_waiting_for_core_exit_0_rejected_by_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            command = root / "compressor"
            # Read only 1 byte, compress it, then wait until core exits before returning 0.
            command.write_text(
                f"#!{sys.executable}\n"
                "import gzip, sys, time\n"
                "first = sys.stdin.buffer.read(1)\n"
                "sys.stdout.buffer.write(gzip.compress(first))\n"
                "sys.stdout.buffer.flush()\n"
                "time.sleep(0.35)\n"
            )
            command.chmod(0o700)
            result = subprocess.run([
                sys.executable, str(SUPERVISOR), "supervise-heaptrack",
                "--prof-dir", tmp, "--raw-comp-bin", str(command),
                "--preload-lib", "", "--real-core", sys.executable,
                "--comp-flush-timeout-s", "2.0", "--", "-c", CORE, "exit",
            ], timeout=10, check=False)
            self.assertEqual((root / "raw-core.rc").read_text().strip(), "0")
            self.assertEqual((root / "raw-compressor.rc").read_text().strip(), "0")
            stream_meta = json.loads((root / "raw-stream.json").read_text())
            self.assertEqual(stream_meta["raw_bytes"], 6)
            self.assertTrue(stream_meta["producer_eof"])
            # Archive only compressed 1 byte; even if supervisor saw exit 0, digest check MUST reject!
            self.assertEqual(gzip.decompress((root / "picket-core-run-2.raw.gz").read_bytes()), b"s")
            if result.returncode == 0:
                (root / "run-count").write_text("2\n")
                (root / "restarted-wrapper-pid").write_text("5001\n")
                (root / "workload").mkdir()
                (root / "workload" / "run-1.json").write_text(json.dumps({
                    "repeat": 1,
                    "meta": {
                        "commit": "a" * 40, "harness": "picket-workload", "harness_rev": "b" * 40,
                        "generator": "workload-v1", "seed": 1, "edge": {"sha256": "c" * 64},
                        "inputs": [{"feed": "d", "format": "abp", "rules": 1, "bytes": 1, "sha256": "d" * 64}],
                        "mix": {"popular": 1.0},
                        "profile": {"name": "standard", "restart": True},
                        "machine": {"arch": "x86_64", "kernel": "6.8.0", "cpu_model": "Test CPU", "cpus": 4, "mem_total_mib": 8192},
                    },
                    "errors": [],
                    "settled_core": {
                        "restarted": True, "core_exe_name": "picket-core",
                        "initial_core_pid": 4000, "expected_pid": 5002, "pid": 5002, "launcher_pid": 5001,
                        "pid_matches_expected": True, "pids_seen": 1, "core_start_clock_verified": True,
                        "target_duration_s": 1.0, "duration_s": 1.0, "samples": 5, "sample_interval_ms": 200,
                        "window_start_since_core_start_s": 0.1, "window_end_since_core_start_s": 1.1,
                        "drain_deadline_hit": False, "drain_quiet_met": True, "drain_heartbeat_seen": True,
                        "drain_quiet_samples": 3, "drain_scrape_failures": 0, "drain_log_resets": 0,
                        "shutdown_graceful": True, "shutdown_forced": False, "shutdown_exit_code": 0,
                    },
                }))
                output = root / "result"
                fin = subprocess.run([
                    sys.executable, str(SUPERVISOR), "finalize-heaptrack", "--ht-work", tmp,
                    "--ht-dir", str(output), "--target-sha", "a" * 40, "--harness-sha", "b" * 40,
                    "--edge-sha256", "c" * 64, "--settle-s", "1.0", "--workload-ok", "1",
                ], check=False)
                self.assertNotEqual(fin.returncode, 0)
                self.assertIn("bytes/digest", json.loads((output / "status.json").read_text())["reason"])

    def test_large_prefix_consumer_closing_stdin_early_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            command = root / "compressor"
            command.write_text(
                f"#!{sys.executable}\n"
                "import gzip, sys, time\n"
                "first = sys.stdin.buffer.read(1)\n"
                "sys.stdin.close()\n"
                "sys.stdout.buffer.write(gzip.compress(first))\n"
                "sys.stdout.buffer.flush()\n"
                "time.sleep(0.3)\n"
            )
            command.chmod(0o700)
            big_core = (
                "import os, signal, sys\n"
                "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
                "with open(os.environ['DUMP_HEAPTRACK_OUTPUT'], 'wb') as s:\n"
                "    s.write(b'X' * 200000)\n"
            )
            result = subprocess.run([
                sys.executable, str(SUPERVISOR), "supervise-heaptrack",
                "--prof-dir", tmp, "--raw-comp-bin", str(command),
                "--preload-lib", "", "--real-core", sys.executable,
                "--comp-flush-timeout-s", "1.0", "--", "-c", big_core,
            ], timeout=10, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "raw-eof.ok").read_text().strip(), "0")
            stream_meta = json.loads((root / "raw-stream.json").read_text())
            self.assertTrue(stream_meta["pipe_broken"])


if __name__ == "__main__":
    unittest.main()
