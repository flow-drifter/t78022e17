#!/usr/bin/env bash
# Temporary: runs the workload once for each pair of builds, in an order that differs per runner.
#   run.sh SHARD PAIR...     PAIR is CORE[@ENV]/EDGE[@ENV][~QPS], the names of builds under bins/
set -uo pipefail
shard=$1; shift
root=$PWD
mkdir -p results
lscpu > results/lscpu.txt
wrap() { # program, binary name, name[@ENV], the unit's environment, destination directory
	local build=${3%%@*} env="" e
	mkdir -p "$5"
	[[ $3 != *@* ]] || env=${3#*@}
	{
		echo '#!/bin/sh'
		echo "export $4"
		IFS=, read -ra es <<< "$env"
		for e in "${es[@]}"; do
			case "$e" in
			mmap) echo 'export MALLOC_MMAP_THRESHOLD_=262144' ;;
			trim) echo 'export MALLOC_TRIM_THRESHOLD_=131072' ;;
			arena1) echo 'export MALLOC_ARENA_MAX=1' ;;
			arena4) echo 'export MALLOC_ARENA_MAX=4' ;;
			arena8) echo 'export MALLOC_ARENA_MAX=8' ;;
			mmap1m) echo 'export MALLOC_MMAP_THRESHOLD_=1048576' ;;
			mmap4m) echo 'export MALLOC_MMAP_THRESHOLD_=4194304' ;;
			tcache) echo 'export GLIBC_TUNABLES=glibc.malloc.tcache_count=64' ;;
			thp) echo 'export GLIBC_TUNABLES=glibc.malloc.hugetlb=1' ;;
			w2) echo 'export TOKIO_WORKER_THREADS=2' ;;
			purge) echo 'export _RJEM_MALLOC_CONF=background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:0,narenas:2' ;;
			*) echo "unknown environment $e" >&2; exit 2 ;;
			esac
		done
		echo "exec '$root/bins/$1-$build/$2' \"\$@\""
	} > "$5/$2"
	chmod +x "$5/$2"
}
pairs=("$@") n=$#
fail=0
for ((i = 0; i < n; i++)); do
	# Shards start at different places, and every other one runs backwards.
	k=$(((i + shard * (n / 3 + 1)) % n)); [[ $((shard % 2)) = 0 ]] || k=$((n - 1 - k))
	pair=${pairs[$k]}
	name=$(printf '%02d_%s' "$k" "${pair//\//__}")
	both=${pair%%~*} rate=()
	[[ $pair != *~* ]] || rate=(--rate "${pair#*~}")
	core=${both%/*} edge=${both#*/}
	wrap core picket-core "$core" MALLOC_ARENA_MAX=2 "wrap/$name"
	wrap edge picket-test-edge "$edge" "MALLOC_ARENA_MAX=4 MALLOC_MMAP_THRESHOLD_=262144" "wrap/$name"
	echo "::group::$((i + 1))/$n $pair"
	timeout 900 ./picket-workload run --core-bin "wrap/$name/picket-core" --edge-bin "wrap/$name/picket-test-edge" \
		--profile "${PROFILE:-standard}" --repeat 1 "${rate[@]}" --settle-s 20 --label "$pair" --out "results/$name" || { echo "::warning::$pair failed"; fail=1; }
	rm -rf "results/$name/work"
	echo "::endgroup::"
done
exit $fail
