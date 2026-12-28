"""Add release metadata to copies of the executables for the synthetic E2 package."""

import os
import re
import subprocess
import sys
from pathlib import Path

version, source, destination, *programs = sys.argv[1:]
if re.fullmatch(r"\d+\.\d+\.\d+", version, re.ASCII) is None or len(version) > 32:
    raise ValueError(f"unsupported package version: {version!r}")
source, destination = Path(source), Path(destination)
stamp = destination.parent / "version"
stamp.write_bytes(version.encode("ascii"))
for name in programs:
    subprocess.run([
        os.environ.get("OBJCOPY", "objcopy"),
        "--add-section", f".picket_version={stamp}",
        "--set-section-flags", ".picket_version=readonly,contents",
        source / name, destination / name,
    ], check=True)
