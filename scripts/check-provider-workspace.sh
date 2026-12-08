#!/bin/sh
# Exercise the same manifest an independent application author builds.
set -eu
cd "$(dirname "$0")/../fixtures/provider-workspace"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/../../target}"
metadata=$(mktemp)
trap 'rm -f "$metadata"' EXIT
cargo metadata --locked --format-version 1 > "$metadata"
if python3 - "$metadata" <<'PY'
import json
import os
from pathlib import Path
import sys
import tomllib

with open(sys.argv[1]) as stream:
    project = json.load(stream)
changed = os.environ.get("PICKET_PROVIDER_CHANGED_FILES")
if changed:
    root = Path.cwd().parents[1]
    local_dirs = [Path(package["manifest_path"]).parent for package in project["packages"]
                  if package["source"] is None]
    global_files = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "rustfmt.toml", "clippy.toml",
                    "scripts/check-provider-workspace.sh", ".github/workflows/ci.yml"}
    global_dirs = (".cargo/", "build-support/", "packaging/", "fixtures/provider-workspace/")
    if not any(path in global_files or path.startswith(global_dirs)
               or any((root / path).is_relative_to(directory) for directory in local_dirs)
               for path in json.loads(changed)):
        sys.exit(3)

with open("Cargo.toml", "rb") as manifest:
    release = tomllib.load(manifest)["profile"]["release"]
assert release["overflow-checks"] and release["panic"] == "unwind", release

names = {p["id"]: p["name"] for p in project["packages"]}
for interface in ("picket-provider-sdk", "picket-download", "picket-lookup", "picket-api"):
    assert list(names.values()).count(interface) == 1, interface
# The module crates reach no Picket crate but the SDK (#323), dev-dependencies included.
picket = {p["id"] for p in project["packages"]
          if p["source"] is None and p["name"].startswith("picket-")}
deps = {n["id"]: n["dependencies"] for n in project["resolve"]["nodes"]}
seen = set()
pending = [p for p in names if names[p] in ("reference-lookup", "reference-download")]
while pending:
    node = pending.pop()
    if node in seen:
        continue
    seen.add(node)
    assert node not in picket or names[node] == "picket-provider-sdk", names[node]
    pending.extend(deps[node])
PY
then
    cargo fmt --all --check
else
    status=$?
    [ "$status" -eq 3 ] || exit "$status"
    echo "The change does not reach the downstream provider workspace."
    exit 0
fi
cargo test --locked -p reference-download -p reference-lookup
cargo check --workspace --all-targets --locked
