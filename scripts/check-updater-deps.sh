#!/bin/sh
# CI check (docs/decisions/0001-updater-dependency-allowlist.md):
# 1. Every crate picket-edge-update depends on (normal + build, all targets) must be listed in
#    `[bans] allow` of apps/picket-edge-update/deny.toml (default features), and `--features
#    package-ci` may add only `object`. Also verify the updater's `rustix` dependency enables
#    only `fs`.
# 2. Every crate picket-edge-helper depends on (normal + build, all targets) must be listed in
#    `[bans] allow` of apps/picket-edge-helper/deny.toml (default features), and `--features
#    package-ci` may add only `object`.
# 3. Enforce capability deny policy on apps/picket-unifi-guard/deny.toml (runs as root), with and
#    without `--features package-ci`.
#
# Usage: scripts/check-updater-deps.sh [extra cargo deny global flags, e.g. --target <triple>]
# Needs cargo-deny (install the pinned version with scripts/install-ci-tool.sh cargo-deny).
# The workspace-wide policy is scripts/check-deny.sh.
set -eu

cd "$(dirname "$0")/.."
# CHECK_UPDATER_DEPS_POLICY / CHECK_HELPER_DEPS_POLICY: alternate policy files for the guard's
# own tests (scripts/test_check_updater_deps.py).
updater_policy=${CHECK_UPDATER_DEPS_POLICY:-apps/picket-edge-update/deny.toml}
helper_policy=${CHECK_HELPER_DEPS_POLICY:-apps/picket-edge-helper/deny.toml}

if ! cargo deny --version >/dev/null 2>&1; then
    echo "check-updater-deps: cargo-deny is missing; install the pinned version with scripts/install-ci-tool.sh cargo-deny" >&2
    exit 1
fi
for p in "$updater_policy" "$helper_policy"; do
    if [ ! -f "$p" ]; then
        echo "check-updater-deps: $p is missing" >&2
        exit 1
    fi
done
if ! command -v python3 >/dev/null 2>&1; then
    echo "check-updater-deps: python3 (3.11 or later, for tomllib) is missing" >&2
    exit 1
fi

tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT HUP INT TERM
updater_ci_policy="$tmp_dir/updater-package-ci-deny.toml"
helper_ci_policy="$tmp_dir/helper-package-ci-deny.toml"

# Validate an allowlist policy is non-empty (cargo-deny treats an empty/missing `allow` list as
# allow-all), and derive a `--features package-ci` policy permitting only `object` in addition.
prepare_allowlist() {
    policy_path="$1"
    ci_policy_path="$2"
    entries=$(python3 - "$policy_path" "$ci_policy_path" <<'PY'
import pathlib
import re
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
        echo "check-updater-deps: $policy_path has no [bans] allow entries (cargo-deny would allow every crate)" >&2
        exit 1
    fi
}

prepare_allowlist "$updater_policy" "$updater_ci_policy"
prepare_allowlist "$helper_policy" "$helper_ci_policy"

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

cargo deny --manifest-path apps/picket-edge-update/Cargo.toml --config "$updater_policy" --locked \
    "$@" check bans

cargo deny --manifest-path apps/picket-edge-update/Cargo.toml --features package-ci --config "$updater_ci_policy" --locked \
    "$@" check bans

cargo deny --manifest-path apps/picket-edge-helper/Cargo.toml --config "$helper_policy" --locked \
    "$@" check bans

cargo deny --manifest-path apps/picket-edge-helper/Cargo.toml --features package-ci --config "$helper_ci_policy" --locked \
    "$@" check bans

cargo deny --manifest-path apps/picket-unifi-guard/Cargo.toml --config apps/picket-unifi-guard/deny.toml --locked \
    "$@" check bans

cargo deny --manifest-path apps/picket-unifi-guard/Cargo.toml --features package-ci \
    --config apps/picket-unifi-guard/deny.toml --locked "$@" check bans
