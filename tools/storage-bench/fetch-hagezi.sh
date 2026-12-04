#!/usr/bin/env bash
# Downloads the four pinned HaGeZi inputs of issue #149 (adblock/tif.txt and adblock/ultimate.txt
# at the "old" and "new" upstream commits) into the cache directory and checks their SHA-256s.
# The cache lives outside the repository: the files are about 48 MiB of third-party data.
#
#   tools/storage-bench/fetch-hagezi.sh [cache-dir]     (default: $PICKET_BENCH_CACHE or
#                                                         ~/.cache/picket-storage-bench)
set -euo pipefail

cache="${1:-${PICKET_BENCH_CACHE:-$HOME/.cache/picket-storage-bench}}/hagezi"
base="https://raw.githubusercontent.com/hagezi/dns-blocklists"
here="$(cd "$(dirname "$0")" && pwd)"
sums="$here/hagezi.sha256"

old=ab2e0f4933f66031db77ca88ff9b4b622ff518b0
new=fa79f66d98f842d2d688d8b24ed1914299915068

for rev in "$old" "$new"; do
    mkdir -p "$cache/$rev"
    for f in tif.txt ultimate.txt; do
        out="$cache/$rev/$f"
        if [[ ! -s "$out" ]]; then
            curl -sS -L --fail --retry 3 -o "$out.part" "$base/$rev/adblock/$f"
            mv "$out.part" "$out"
        fi
    done
done

if [[ -f "$sums" ]]; then
    (cd "$cache" && sha256sum --check --quiet "$sums")
    echo "hagezi inputs verified in $cache"
else
    (cd "$cache" && sha256sum "$old"/*.txt "$new"/*.txt) > "$sums"
    echo "recorded $sums"
fi
