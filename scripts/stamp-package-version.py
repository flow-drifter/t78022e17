#!/usr/bin/env python3
"""Add release metadata to copies of the executables for the synthetic E2 package."""

import re
import subprocess
import sys
from pathlib import Path

version, source, destination = sys.argv[1:]
if re.fullmatch(r"\d+\.\d+\.\d+", version, re.ASCII) is None or len(version) > 32:
    raise ValueError(f"unsupported package version: {version!r}")
source, destination = Path(source), Path(destination)
stamp = destination.parent / "version"
stamp.write_bytes(version.encode("ascii"))
for name in ("picket-core", "picket-edge", "picket-edge-helper", "picket-edge-update"):
    subprocess.run([
        "objcopy",
        "--add-section", f".picket_version={stamp}",
        "--set-section-flags", ".picket_version=readonly,contents",
        source / name, destination / name,
    ], check=True)
