#!/bin/sh
# CI check (docs/decisions/0001-updater-dependency-allowlist.md):
# 1. Every crate picket-edge-update depends on (normal + build, all targets) must be listed in
#    `[bans] allow` of apps/picket-edge-update/deny.toml (default features), and `--features
#    package-ci` may add only `object`. Also verify the updater's `rustix` dependency enables
#    only `fs`.
# 2. Enforce capability deny policies on the other privileged binaries:
#    - apps/picket-edge-helper/deny.toml (CAP_NET_ADMIN / CAP_NET_RAW)
#    - apps/picket-unifi-guard/deny.toml (runs as root)
#
# Usage: scripts/check-updater-deps.sh [extra cargo deny global flags, e.g. --target <triple>]
# Needs cargo-deny (install the pinned version with scripts/install-ci-tool.sh cargo-deny).
# The workspace-wide policy is scripts/check-deny.sh.
set -eu

cd "$(dirname "$0")/.."
# CHECK_UPDATER_DEPS_POLICY: another policy file, for the guard's own tests
# (scripts/test_check_updater_deps.py).
policy=${CHECK_UPDATER_DEPS_POLICY:-apps/picket-edge-update/deny.toml}

if ! cargo deny --version >/dev/null 2>&1; then
    echo "check-updater-deps: cargo-deny is missing; install the pinned version with scripts/install-ci-tool.sh cargo-deny" >&2
    exit 1
fi
if [ ! -f "$policy" ]; then
    echo "check-updater-deps: $policy is missing" >&2
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "check-updater-deps: python3 (3.11 or later, for tomllib) is missing" >&2
    exit 1
fi

# Validate the allowlist is non-empty (cargo-deny treats an empty/missing `allow` list as allow-all),
# and generate a derived policy for `--features package-ci` permitting only `object` in addition to
# the base allowlist. Resolved `rustix` features are verified via `cargo tree` below.
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT HUP INT TERM
ci_policy="$tmp_dir/package-ci-deny.toml"

entries=$(python3 - "$policy" "$ci_policy" <<'PY'
import pathlib
import sys

try:
    import tomllib
except ModuleNotFoundError:
    sys.exit("check-updater-deps: python3 is older than 3.11 (no tomllib)")

policy_path = pathlib.Path(sys.argv[1])
ci_policy_path = pathlib.Path(sys.argv[2])

try:
    raw = policy_path.read_text(encoding="utf-8")
    policy = tomllib.loads(raw)
except (OSError, tomllib.TOMLDecodeError) as e:
    sys.exit(f"check-updater-deps: {policy_path} isn't valid TOML: {e}")

bans = policy.get("bans", {})
allow = bans.get("allow", []) if isinstance(bans, dict) else None
if not isinstance(allow, list):
    sys.exit(f"check-updater-deps: {policy_path}: [bans] allow isn't a list")


def names_a_crate(entry):
    if isinstance(entry, str):
        return entry != ""
    return isinstance(entry, dict) and isinstance(entry.get("crate"), str) and entry["crate"] != ""


count = sum(1 for entry in allow if names_a_crate(entry))
if count == 0:
    print(0)
    sys.exit(0)

# Build derived package-ci policy by adding only `object` to [bans] allow while preserving all
# other fields, version/wrapper constraints, and deny/skip sections verbatim from the base policy.
import re

m = re.search(r'(?ms)^(\s*allow\s*=\s*\[.*?)(^\s*\])', raw)
if not m:
    sys.exit(f"check-updater-deps: could not locate [bans] allow array in {policy_path}")
body = m.group(1)
if body.rstrip() and not body.rstrip().endswith((",", "[")):
    body = body.rstrip() + ",\n"
addition = '    { crate = "object", reason = "package-ci ELF version stamping only" },\n'
derived = raw[: m.start(1)] + body + addition + raw[m.start(2) :]
try:
    tomllib.loads(derived)
except tomllib.TOMLDecodeError as e:
    sys.exit(f"check-updater-deps: derived package-ci policy isn't valid TOML: {e}")
ci_policy_path.write_text(derived, encoding="utf-8")

print(count)
PY
)
if [ "$entries" -eq 0 ]; then
    echo "check-updater-deps: $policy has no [bans] allow entries (cargo-deny would allow every crate)" >&2
    exit 1
fi

check_rustix_features() {
    mode="$1"
    shift
    tree=$(cargo tree --manifest-path apps/picket-edge-update/Cargo.toml --locked \
        "$@" -e normal,build,features -i rustix --prefix none)
    python3 - "$mode" "$tree" <<'PY'
import re
import sys

mode, tree = sys.argv[1], sys.argv[2]
allowed = {"alloc", "default", "fs", "std"}
found = set()
for line in tree.splitlines():
    m = re.match(r'^rustix feature "([^"]+)"', line.strip())
    if m:
        found.add(m.group(1))
if not found:
    sys.exit(f"check-updater-deps: could not resolve rustix features for picket-edge-update ({mode})")
bad = sorted(found - allowed)
if bad:
    sys.exit(f"check-updater-deps: picket-edge-update ({mode}) enabled disallowed rustix feature(s): {', '.join(bad)}")
PY
}

check_rustix_features default
check_rustix_features package-ci --features package-ci

cargo deny --manifest-path apps/picket-edge-update/Cargo.toml --config "$policy" --locked \
    "$@" check bans

cargo deny --manifest-path apps/picket-edge-update/Cargo.toml --features package-ci --config "$ci_policy" --locked \
    "$@" check bans

cargo deny --manifest-path apps/picket-edge-helper/Cargo.toml --config apps/picket-edge-helper/deny.toml --locked \
    "$@" check bans

cargo deny --manifest-path apps/picket-unifi-guard/Cargo.toml --config apps/picket-unifi-guard/deny.toml --locked \
    "$@" check bans
