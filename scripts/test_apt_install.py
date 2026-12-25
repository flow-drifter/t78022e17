"""Runs apt-install.sh with stand-ins for sudo, apt-get and timeout."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("apt-install.sh")
STUBS = {
    # `id -u` says root, so the script needs no sudo.
    "id": "echo 0",
    # The script's limit, cut to seconds.
    "timeout": '''[ "$1 $2" = "--kill-after=10s 2m" ] || exit 99
shift 2
echo limited >> calls
exec /usr/bin/timeout --kill-after=1s 5s "$@"''',
    "sed": 'echo "drop mirror" >> calls',
    "apt-get": '''args="$*"
case "$args" in
*" update "*) echo update >> calls ;;
*--download-only*)
    echo "download ${args##*--download-only }" >> calls
    n=$(grep -c ^download calls)
    if [ "$n" -le "$FAILURES" ]; then eval "$HOW"; fi ;;
*--no-download*) echo "install ${args##*--no-download }" >> calls; exit "$INSTALL" ;;
esac''',
}
TRY = ["limited", "update", "download a b"]


class AptInstallTests(unittest.TestCase):
    def run_script(self, failures: int, how: str = "exit 100", install: int = 0) -> tuple[int, list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in STUBS.items():
                stub = Path(tmp, name)
                stub.write_text(f"#!/bin/bash\n{body}\n")
                stub.chmod(0o755)
            result = subprocess.run(
                [str(SCRIPT), "a", "b"], cwd=tmp, check=False, capture_output=True,
                env={**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}",
                     "FAILURES": str(failures), "HOW": how, "INSTALL": str(install)},
            )
            return result.returncode, Path(tmp, "calls").read_text().splitlines()

    def test_the_install_runs_after_the_downloads_and_without_the_limit(self):
        self.assertEqual(self.run_script(0), (0, [*TRY, "install a b"]))

    def test_a_failed_or_slow_download_is_tried_again_without_the_first_mirror(self):
        for how in ("exit 100", "exec sleep 60"):
            with self.subTest(how):
                self.assertEqual(self.run_script(1, how), (0, [*TRY, "drop mirror", *TRY, "install a b"]))

    def test_nothing_is_installed_after_three_failed_downloads(self):
        self.assertEqual(self.run_script(3), (1, [*TRY, "drop mirror"] * 3))

    def test_a_failed_install_fails_and_is_not_repeated(self):
        self.assertEqual(self.run_script(0, install=100), (100, [*TRY, "install a b"]))


if __name__ == "__main__":
    unittest.main()
