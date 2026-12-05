#!/usr/bin/env bash
# Fetch and SHA256-verify all pinned public feeds for #29 / plan 153 §7 measurements.
set -euo pipefail
work=${1:?work directory}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$work/ip" "$work/hagezi_nov"

# A feed lands under its name only once its digest checks out, so an interrupted download is
# fetched again on the next run rather than kept and failing its check every time.
fetch() {
    local url=$1 rel=$2 digest=$3
    local dst="$work/$rel"
    if [[ ! -f $dst ]]; then
        local tmp="$dst.part"
        rm -f "$tmp"
        if ! curl -fsSL --retry 3 "$url" -o "$tmp"; then
            rm -f "$tmp"
            echo "ERROR: couldn't fetch $rel" >&2
            return 1
        fi
        if ! echo "$digest  $tmp" | sha256sum -c - >/dev/null; then
            rm -f "$tmp"
            echo "ERROR: $rel doesn't match its pinned digest" >&2
            return 1
        fi
        if ! mv "$tmp" "$dst"; then
            rm -f "$tmp"
            return 1
        fi
    fi
    echo "$digest  $dst" | sha256sum -c - >/dev/null
}

fetch "https://raw.githubusercontent.com/hagezi/dns-blocklists/ab2e0f4933f66031db77ca88ff9b4b622ff518b0/adblock/ultimate.txt" \
    "old.txt" "7a0d19ce14d508f6ab7e643b01a82697ed6b1ec917e85d0875be05c149f524c3"
fetch "https://raw.githubusercontent.com/hagezi/dns-blocklists/fa79f66d98f842d2d688d8b24ed1914299915068/adblock/ultimate.txt" \
    "new.txt" "91b4fddd29e2d63489e2f0c63c8c957d10c0c000750d10062697f1ca5a06408f"
fetch "https://raw.githubusercontent.com/hagezi/dns-blocklists/f1a87f6020c9505cca0b92d29af00f1b7f396b6e/adblock/tif.txt" \
    "tif.txt" "4ddb59e9c60223dbc2f3448ac3679459da9ddb3c5a5f24e800d1c43fecf11146"
fetch "https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/429b37d8be9fe46915f9935f783baea3aedec4db/Filters/filter.txt" \
    "adguard_filter.txt" "3200fd0a761edba058eff9a2348a7e6eb14a693fb64542cdde3e7b4c0fd189c5"

fetch "https://raw.githubusercontent.com/hagezi/dns-blocklists/6c27db7feefd02946f48e789d298e242539c2166/ips/tif.txt" \
    "ip/tif_ips_old.txt" "009326fccbcb5d551fc338dffb49b0bf9f9425bf07d226a27d339925a9b022fd"
fetch "https://raw.githubusercontent.com/hagezi/dns-blocklists/ab2e0f4933f66031db77ca88ff9b4b622ff518b0/ips/tif.txt" \
    "ip/tif_ips_new.txt" "1ecc35a19809805a456aa6c34a0ab6765df0a29f637278c8124de90a405caee0"
fetch "https://raw.githubusercontent.com/ipverse/rir-ip/c2d16dd2e32bd31a9796d79e73ccbe8cfb745c16/country/us/ipv4-aggregated.txt" \
    "ip/rir_us_v4_old.txt" "8adcce79b1c6f88d35b8e9969ea38f4fc37f0ce2bb9093e7accaf1897ecf5cd1"
fetch "https://raw.githubusercontent.com/ipverse/rir-ip/7b5924b7a57637fa7745e691ee44936e874e336f/country/us/ipv4-aggregated.txt" \
    "ip/rir_us_v4_new.txt" "2fc4f7b4519f1b524e0d537e5dca188c474fdd96dd1e690ac75b61d16a8f1547"
fetch "https://raw.githubusercontent.com/ipverse/rir-ip/c2d16dd2e32bd31a9796d79e73ccbe8cfb745c16/country/us/ipv6-aggregated.txt" \
    "ip/rir_us_v6_old.txt" "fc2882762185992c391cdb2052a0adc54fd23c919c3ab94fb17c898dd1696288"
fetch "https://raw.githubusercontent.com/ipverse/rir-ip/7b5924b7a57637fa7745e691ee44936e874e336f/country/us/ipv6-aggregated.txt" \
    "ip/rir_us_v6_new.txt" "6fe8f2184a2d61a2aafbb5ae2fcd7085ad0b421afd431d1c696104fe0342e10f"

if [[ ${FETCH_HISTORY:-1} == 1 ]]; then
    python3 -I - "$here/hagezi_nov_history.json" "$work/hagezi_nov" <<'PY'
import concurrent.futures, hashlib, json, os, sys, urllib.request
manifest = json.load(open(sys.argv[1]))
outdir = sys.argv[2]
def get(row):
    dst = os.path.join(outdir, row["file"])
    if os.path.exists(dst):
        data = open(dst, "rb").read()
    else:
        url = f"https://raw.githubusercontent.com/{manifest['repo']}/{row['sha']}/{manifest['path']}"
        data = urllib.request.urlopen(url, timeout=30).read()
    got = hashlib.sha256(data).hexdigest()
    assert got == row["sha256"], f"{row['file']}: expected {row['sha256']} got {got}"
    if not os.path.exists(dst):
        # Written whole and verified, then renamed into place.
        tmp = dst + ".part"
        try:
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, dst)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    list(ex.map(get, manifest["commits"]))
print(f"Verified {len(manifest['commits'])} HaGeZi November revisions")
PY
fi

# The sorted keys of the `||name^` rules in each input, derived again on every run from the feeds
# just verified (a key file left from another run, or edited, is never reused), written whole and
# renamed into place.
keys() {
    local dst=$1
    shift
    python3 -I - "$dst" "$@" <<'PY'
import os, re, sys
lab = re.compile(rb'^[a-z0-9_-]{1,63}$')
out = set()
for p in sys.argv[2:]:
    for line in open(p, 'rb'):
        line = line.strip()
        if line.startswith(b'||') and line.endswith(b'^'):
            parts = line[2:-1].lower().rstrip(b'.').split(b'.')
            if len(b'.'.join(parts)) <= 253 and all(lab.match(x) for x in parts):
                out.add(b'.'.join(reversed(parts)))
tmp = sys.argv[1] + '.part'
try:
    with open(tmp, 'wb') as f:
        f.write(b''.join(k + b'\n' for k in sorted(out)))
    os.replace(tmp, sys.argv[1])
except BaseException:
    if os.path.exists(tmp):
        os.remove(tmp)
    raise
PY
}
keys "$work/keys_old.txt" "$work/old.txt"
keys "$work/keys_new.txt" "$work/new.txt"
keys "$work/keys_scale1.txt" "$work/tif.txt" "$work/old.txt"
echo "All pinned feeds verified in $work"
