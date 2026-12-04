#!/usr/bin/env bash
# #153 plan measurements: cold page layouts, exact overlays and delta encodings on pinned real keys.
# Inputs: the two HaGeZi Ultimate revisions of tools/followup153/feeds.sh (ab2e0f4 "old",
# fa79f66 "new") and HaGeZi TIF at f1a87f60 (sha256 4ddb59e9…), normalised to reversed-label keys
# (`||name^` lines only, lowercase, labels [a-z0-9_-]{1,63}, at most 253 bytes, sorted, unique).
# Outputs: pages.md, overlay.md, deltas.md beside this script. Counts are deterministic; times are
# medians of 15 runs with their range, on a shared 4-CPU machine.
set -euo pipefail
work=${1:?work directory}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$work"
fetch() { [[ -f $work/$2 ]] || curl -fsSL --retry 3 "https://raw.githubusercontent.com/hagezi/dns-blocklists/$1/adblock/$3" -o "$work/$2"; echo "$4  $work/$2" | sha256sum -c -; }
fetch ab2e0f4933f66031db77ca88ff9b4b622ff518b0 old.txt ultimate.txt 7a0d19ce14d508f6ab7e643b01a82697ed6b1ec917e85d0875be05c149f524c3
fetch fa79f66d98f842d2d688d8b24ed1914299915068 new.txt ultimate.txt 91b4fddd29e2d63489e2f0c63c8c957d10c0c000750d10062697f1ca5a06408f
fetch f1a87f6020c9505cca0b92d29af00f1b7f396b6e tif.txt tif.txt 4ddb59e9c60223dbc2f3448ac3679459da9ddb3c5a5f24e800d1c43fecf11146
keys() { python3 -I - "$@" <<'PY'
import re, sys
lab = re.compile(rb'^[a-z0-9_-]{1,63}$')
out = set()
for p in sys.argv[2].split(','):
    for line in open(p, 'rb'):
        line = line.strip()
        if line.startswith(b'||') and line.endswith(b'^'):
            parts = line[2:-1].lower().rstrip(b'.').split(b'.')
            if len(b'.'.join(parts)) <= 253 and all(lab.match(x) for x in parts):
                out.add(b'.'.join(reversed(parts)))
open(sys.argv[1], 'wb').write(b''.join(k + b'\n' for k in sorted(out)))
PY
}
keys "$work/keys_old.txt" "$work/old.txt"
keys "$work/keys_new.txt" "$work/new.txt"
keys "$work/keys_scale1.txt" "$work/tif.txt,$work/old.txt"
cargo build --release --locked -p picket-bundle --features delta-bench --example plan153_formats
b=${CARGO_TARGET_DIR:-target}/release/examples/plan153_formats
{ "$b" pages "$work/keys_old.txt" 1024 300000; "$b" pages "$work/keys_scale1.txt" 65536 1100000; } > "$here/pages.md"
"$b" overlay "$work/keys_old.txt" "$work/keys_new.txt" > "$here/overlay.md"
"$b" deltas "$work/keys_old.txt" "$work/keys_new.txt" "$work/keys_scale1.txt" > "$here/deltas.md"

"$b" gate "$work/keys_old.txt" "$work/keys_new.txt" "$work/keys_scale1.txt" > "$work/delta-gate.md"
