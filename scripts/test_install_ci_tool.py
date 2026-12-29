"""Unit tests for the tools of scripts/install-ci-tool.sh whose versions are in scripts/ci-versions.env."""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSIONS = dict(re.findall(r"^(\w+)=(.*)$", (ROOT / "scripts/ci-versions.env").read_text(encoding="utf-8"), re.MULTILINE))


class InstallCiToolTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.bin = self.tmp / "bin"
        self.tools = self.tmp / "tools"
        self.log = self.tmp / "urls"
        self.bin.mkdir()

    def fake(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)

    def install(self, tool: str) -> subprocess.CompletedProcess[str]:
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.tmp), "TMPDIR": str(self.tmp),
               "CI_TOOLS_ROOT": str(self.tools), "GITHUB_PATH": str(self.tmp / "path")}
        return subprocess.run([ROOT / "scripts/install-ci-tool.sh", tool], env=env, capture_output=True, text=True, check=False)

    def test_node_is_the_version_the_workflows_use(self) -> None:
        self.assertEqual(VERSIONS["NODE_VERSION"], (ROOT / ".node-version").read_text(encoding="utf-8").strip())

    def test_a_file_with_another_checksum_is_refused_from_every_source(self) -> None:
        self.fake("curl", f'for url; do :; done; echo "$url" >> "{self.log}"\n'
                          'while [ "$1" != -o ]; do shift; done; echo damaged > "$2"')
        for tool, sources in (("zig", 4), ("node", 1)):
            self.log.unlink(missing_ok=True)
            done = self.install(tool)
            self.assertNotEqual(done.returncode, 0, tool)
            self.assertIn(f"no source gave {tool} ", done.stderr)
            self.assertEqual(len(self.log.read_text(encoding="utf-8").splitlines()), sources)
            self.assertFalse(self.tools.exists(), "nothing is installed")
            self.assertFalse((self.tmp / "path").exists())

    def test_an_installed_version_is_kept_and_put_on_the_path(self) -> None:
        self.fake("curl", "exit 99")
        self.fake("cargo", "exit 99")
        for tool, version, folder in (("zig", "ZIG_VERSION", ""), ("node", "NODE_VERSION", "bin"),
                                      ("cargo-deb", "CARGO_DEB_VERSION", "bin")):
            root = self.tools / f"{tool}-{VERSIONS[version]}" / folder
            root.mkdir(parents=True)
            (root / tool).write_text("#!/bin/sh\necho here\n", encoding="utf-8")
            (root / tool).chmod(0o755)
            done = self.install(tool)
            self.assertEqual((done.returncode, done.stdout), (0, "here\n"), done.stderr)
            self.assertEqual((self.tmp / "path").read_text(encoding="utf-8").splitlines()[-1], str(root))


if __name__ == "__main__":
    unittest.main()
