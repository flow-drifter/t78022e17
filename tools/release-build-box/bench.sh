#!/usr/bin/env bash
# The bench, about 3 minutes. It uses the tools, versions and settings of Spare Cores (sparecores.com), who run
# them on instances they rent from each cloud and publish every score, so that the results can be compared
# with nearly all Azure and AWS types. Nothing is uploaded: the containers have no network.
#
#   bench.sh run DIR       runs it; the raw output and scores.json go to DIR, the disk test's file too
#   . bench.sh images      only names the images
#
# CPU: stress-ng div16 with one and with all CPUs (their "SCore"), and PassMark's CPU suite.
# RAM: lmbench bw_mem, reading 256 MB with each CPU at once, and their membench for the latency in 128 MB.
# Disk: fio with the settings of their storage image (libaio, direct, 2 s of ramp), on a file instead of a raw
# disk and for a shorter time, and one test of theirs that isn't: a 4 KiB write with fdatasync each time.
cores=ghcr.io/sparecores
stress=$cores/stress-ng@sha256:e7efdec1d47b96274327f1c7f520168ff82df56e867d0430876a3b371369366b
passmark=$cores/benchmark-passmark@sha256:0122fd0366956000dc9ce5a1936c921b689b1e8bee9dc5e7973cc4e719cfeaad
lmbench=$cores/benchmark@sha256:a29091ee6217fcf01c52e73c4fd4734e0d495e0d1f47809a9f91253216daa468
membench=$cores/membench@sha256:31b431e768cc5829989ee9e6a48e447e29c03767be1a2765319d0d69dc1934c5
# shellcheck disable=SC2034 # for prepare.sh
images=("$stress" "$passmark" "$lmbench" "$membench")
[ "${1:-}" != images ] || return 0

set -euo pipefail
[ "${1:-}" = run ] || { sed -n '2,/^cores=/{/^cores=/!s/^# \{0,1\}//p}' "$0"; exit 2; }
out=$2
mkdir -p "$out"
cd "$out"
n=$(nproc)
box=(docker run --rm --privileged --network none)
started=$(date +%s)
part() { printf '%4d s  %s\n' $(($(date +%s) - started)) "$1"; }

# The disk first: the CPU tests then don't wait for its writes.
file=$out/fio.dat
disk() { # name, block size, queue depth, seconds, further options
	local name=$1 bs=$2 depth=$3 seconds=$4 jobs=1
	shift 4
	if [ "$depth" -gt 1 ]; then jobs=$((n < 4 ? n : 4)); fi
	fio --name="$name" --filename="$file" --size=2G --bs="$bs" --iodepth=$((depth / jobs)) --numjobs=$jobs \
		--ioengine=libaio --direct=1 --norandommap=1 --randrepeat=0 --random_generator=tausworthe64 \
		--time_based=1 --runtime="$seconds" --ramp_time=2 --group_reporting --output-format=json "$@" > "fio-$name.json"
}
part "disk"
fio --name=fill --filename="$file" --size=2G --bs=1M --iodepth=64 --ioengine=libaio --direct=1 --rw=write --end_fsync=1 \
	--output-format=json > fio-fill.json
disk seqread_1m_qd64 1M 64 5 --rw=read --offset_increment=512M --size=512M
disk seqwrite_1m_qd64 1M 64 6 --rw=write --offset_increment=512M --size=512M
disk randread_4k_qd1 4k 1 5 --rw=randread
disk randread_4k_qd256 4k 256 5 --rw=randread
disk randwrite_4k_qd1 4k 1 5 --rw=randwrite
disk randwrite_4k_qd256 4k 256 6 --rw=randwrite
disk write_4k_fdatasync 4k 1 5 --rw=randwrite --fdatasync=1
rm -f "$file"

part "RAM"
# From a shell: as the container's first process it prints nothing.
"${box[@]}" --entrypoint sh "$lmbench" -c "nice -n -20 bw_mem -P $n 256M rd 2>&1; true" | sed "s/^/rd /" > bw_mem.txt
"${box[@]}" "$membench" -H -o latency -s 131072 -r 1 > membench.txt 2>&1 || true

part "CPU: stress-ng"
for c in 1 "$n"; do
	printf '%s,' "$c"
	"${box[@]}" "$stress" -c "nice -n -20 stress-ng --metrics --cpu $c --cpu-method div16 -t 10 2>&1 | grep 'metrc.*cpu' | awk '{print \$9}'"
done > stress-ng.txt
part "CPU: PassMark"
"${box[@]}" -e TERM=xterm --entrypoint sh "$passmark" -c 'cd /tmp; nice -n -20 pt_linux -r 1 >/dev/null 2>&1; cat results_cpu.yml' > passmark.yml || true
part "done"

python3 -I - "$out" "$(($(date +%s) - started))" <<'EOF'
import json, re, sys
from pathlib import Path
out, seconds = Path(sys.argv[1]), int(sys.argv[2])
scores = {"seconds": seconds}
for line in (out / "stress-ng.txt").read_text().split():
    n, value = line.split(",")
    scores[f"stress_ng_div16_{'1' if n == '1' else 'all'}"] = float(value)
for line in (out / "passmark.yml").read_text().splitlines():
    if m := re.match(r"\s*((?:SUMM_)?CPU\w*|SUMM_CPU|NumTestProcesses|Build): *([\d.]+)", line):
        scores["passmark_" + m[1]] = float(m[2])
for line in (out / "bw_mem.txt").read_text().splitlines():
    if m := re.match(r"(rd|wr) ([\d.]+) ([\d.]+)$", line):
        scores[f"bw_mem_{m[1]}_256m_mb_s"] = float(m[3])
for line in (out / "membench.txt").read_text().splitlines():
    f = line.split(",")
    if len(f) > 3 and f[1] == "latency":
        scores["membench_latency_128m_ns"] = float(f[3])
for path in sorted(out.glob("fio-*.json")):
    text = path.read_text()
    job = json.loads(text[text.index("{"):])["jobs"][0]
    side = job["read"] if job["read"]["io_bytes"] else job["write"]
    one = {"mb_s": round(side["bw_bytes"] / 1e6, 1), "iops": round(side["iops"], 1),
           "mean_ms": round(side["clat_ns"]["mean"] / 1e6, 3)}
    if job["sync"]["lat_ns"]["N"]:
        one["sync_ms"] = round(job["sync"]["lat_ns"]["mean"] / 1e6, 3)
    scores["fio_" + path.stem[4:]] = one
(out / "scores.json").write_text(json.dumps(scores, indent=1) + "\n")
print(json.dumps(scores, indent=1))
EOF
