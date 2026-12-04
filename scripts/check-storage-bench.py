"""Type-check the standalone storage benchmark when CI changes one of its build inputs."""

import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
manifest = "tools/storage-bench/Cargo.toml"
os.chdir(root)
os.environ.setdefault("CARGO_TARGET_DIR", str(root / "target"))

changed = os.environ.get("PICKET_STORAGE_BENCH_CHANGED_FILES")
if changed:
    # Resolve with the benchmark's lockfile before deciding whether compilation can be skipped.
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--manifest-path", manifest, "--locked", "--format-version", "1"]
    ))
    local_dirs = [Path(p["manifest_path"]).parent.relative_to(root)
                  for p in metadata["packages"] if p["source"] is None]
    shared_files = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml",
                    "scripts/check-storage-bench.py", ".github/workflows/ci.yml"}
    shared_dirs = (".cargo/", "build-support/", "packaging/")
    if not any(path in shared_files or path.startswith(shared_dirs)
               or any(Path(path).is_relative_to(directory) for directory in local_dirs)
               for path in json.loads(changed)):
        print("The changed files do not affect storage-bench.")
        raise SystemExit(0)

# Weekly and manual Rust runs have no path list and always check and test the benchmark.
subprocess.run(["cargo", "check", "--manifest-path", manifest, "--profile", "ci",
                "--locked", "--all-targets"], check=True)
subprocess.run(["cargo", "test", "--manifest-path", manifest, "--profile", "ci",
                "--locked"], check=True)
