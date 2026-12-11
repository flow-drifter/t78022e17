#!/bin/sh
# CI check: look up a local container image's packages in the OSV database, which holds Debian's
# security advisories, and fail on those with a fix available. Debian's base image always has
# vulnerabilities Debian hasn't fixed, which no rebuild removes, so they don't fail the check.
# Exceptions are in osv-scanner.toml.
#
# Usage: scripts/check-image.sh IMAGE
# Needs docker, jq and osv-scanner (scripts/install-ci-tool.sh osv-scanner).
set -eu

cd "$(dirname "$0")/.."
image=${1:?usage: check-image.sh IMAGE}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

docker save --output "$work/image.tar" "$image"
# Exit status 1 means it found vulnerabilities; anything higher, that the scan failed.
status=0
osv-scanner scan image --archive --config osv-scanner.toml --format json \
    --output-file "$work/report.json" "$work/image.tar" || status=$?
[ "$status" -le 1 ] || { echo "check-image: osv-scanner failed on $image ($status)" >&2; exit 1; }

# One line per vulnerability: package, installed version, id and fixed version.
jq -r '
    .results[].packages[] | .package as $package | .vulnerabilities[]
    | [.affected[]
        | select(.package.ecosystem == $package.ecosystem and .package.name == $package.name)
        | .ranges[]?.events[].fixed // empty] as $fixed
    | select($fixed != [])
    | [$package.name, $package.version, .id, ($fixed | unique | join(","))]
    | @tsv' "$work/report.json" > "$work/fixable"
if [ -s "$work/fixable" ]; then
    echo "check-image: $image has vulnerabilities with a fix available:" >&2
    sort -u "$work/fixable" >&2
    exit 1
fi
echo "check-image: $image: no vulnerability with a fix available"
