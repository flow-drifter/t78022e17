"""Add release metadata to copies of the executables for the synthetic E2 package.

A program ignores a version that it can't have, which the caller sees in its --version."""

import subprocess
import sys
from pathlib import Path

version, source, destination, *programs = sys.argv[1:]
source, destination = Path(source), Path(destination)
stamp = destination.parent / "version"
stamp.write_bytes(version.encode("ascii"))
for name in programs:
    subprocess.run([
        "objcopy",
        "--add-section", f".picket_version={stamp}",
        "--set-section-flags", ".picket_version=readonly,contents",
        source / name, destination / name,
    ], check=True)
