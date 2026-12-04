#!/bin/sh
# CI check (build-and-test.md §4, "Updater dependencies"; security.md §3): every crate that
# picket-edge-update depends on, through normal and build dependencies on any target, must be
# listed in the `[bans] allow` list of apps/picket-edge-update/deny.toml, so no DNS, network, TLS
# or async code reaches the root installer. cargo-deny resolves the graph and names the
# dependency chain behind a violation.
#
# Usage: scripts/check-updater-deps.sh [extra cargo deny global flags, e.g. --target <triple>]
# Needs cargo-deny (CI pins the version it installs: CARGO_DENY_VERSION in
# .github/workflows/ci.yml). The workspace-wide policy is scripts/check-deny.sh.
set -eu

cd "$(dirname "$0")/.."
# CHECK_UPDATER_DEPS_POLICY: another policy file, for the guard's own tests
# (scripts/test_check_updater_deps.py).
policy=${CHECK_UPDATER_DEPS_POLICY:-apps/picket-edge-update/deny.toml}

if ! cargo deny --version >/dev/null 2>&1; then
    echo "check-updater-deps: cargo-deny is missing; install it with" >&2
    echo "  cargo install cargo-deny --version 0.22.1 --locked" >&2
    exit 1
fi
if [ ! -f "$policy" ]; then
    echo "check-updater-deps: $policy is missing" >&2
    exit 1
fi
# cargo-deny treats a missing or empty `allow` list as "allow every crate", so refuse that here.
# The policy is read as TOML (Python 3.11+'s tomllib), as cargo-deny reads it: a list whose
# entries are all commented out is empty. Counts the entries that name a crate (`"name"` or
# `{ crate = "name", ... }`).
if ! command -v python3 >/dev/null 2>&1; then
    echo "check-updater-deps: python3 (3.11 or later, for tomllib) is missing" >&2
    exit 1
fi
entries=$(python3 - "$policy" <<'PY'
import sys

try:
    import tomllib
except ModuleNotFoundError:
    sys.exit("check-updater-deps: python3 is older than 3.11 (no tomllib)")

path = sys.argv[1]
try:
    with open(path, "rb") as f:
        policy = tomllib.load(f)
except (OSError, tomllib.TOMLDecodeError) as e:
    sys.exit(f"check-updater-deps: {path} isn't valid TOML: {e}")
bans = policy.get("bans", {})
allow = bans.get("allow", []) if isinstance(bans, dict) else None
if not isinstance(allow, list):
    sys.exit(f"check-updater-deps: {path}: [bans] allow isn't a list")


def names_a_crate(entry):
    if isinstance(entry, str):
        return entry != ""
    return isinstance(entry, dict) and isinstance(entry.get("crate"), str) and entry["crate"] != ""


print(sum(1 for entry in allow if names_a_crate(entry)))
PY
)
if [ "$entries" -eq 0 ]; then
    echo "check-updater-deps: $policy has no [bans] allow entries (cargo-deny would allow every crate)" >&2
    exit 1
fi

exec cargo deny --manifest-path apps/picket-edge-update/Cargo.toml --config "$policy" --locked \
    "$@" check bans
