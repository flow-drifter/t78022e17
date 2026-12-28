#!/usr/bin/env bash
# shellcheck disable=SC1091 # files that are only there at run time
set -euo pipefail

usage() {
	cat <<'EOF'
Measures how long a complete Picket release build with all its tests takes on this machine.

  curl -fsSL https://raw.githubusercontent.com/flow-drifter/t78022e17/bench/release-build-box/tools/release-build-box/run.sh | sudo bash
  … | sudo bash -s -- --bench-only

  --bench-only     only the bench (CPU, RAM, disk; about 3 minutes), no build
  --cpus N         use only N CPUs
  --ramdisk        build and temporary folders in RAM, as far as it is large enough
  --dir DIR        work in DIR/picket-build-box (default: /var/lib/picket-build-box; needs the free space)
  --only A,B       only these steps and what they need (for trials)
  --no-bench       leave the bench out
  --prepare-only   install and download, then stop
  --no-follow      start and return at once
  --clean          remove everything again: folders, containers, and the packages it installed

It needs a fresh x86-64 or arm64 Ubuntu (22.04 or later) or Debian (12 or later) with sudo and internet
access. It installs what is missing before the bench starts. Everything runs in containers of its own, so the
machine's accounts, services and firewall stay as they are. It sends nothing anywhere.

The work goes on without this terminal: Ctrl-C or a lost connection doesn't stop it. The same command
again shows the running one.
EOF
}

main() {
repository=flow-drifter/t78022e17
branch=bench/release-build-box
unit=picket-build-box
dir=/var/lib/picket-build-box
args=() follow=1 clean=0 bench_only=0 prev=
for a; do
	if [ "$prev" = --dir ]; then
		# Always a folder of its own, as --clean and a new run delete what is in it.
		[[ $a =~ ^/[A-Za-z0-9/._-]*$ && $a != *..* ]] || { echo "--dir needs a full path of letters, digits and / . _ -" >&2; exit 1; }
		dir=${a%/}
		[ "${dir##*/}" = picket-build-box ] || dir=$dir/picket-build-box
		prev=
		continue
	fi
	case $a in
	--dir) ;;
	--*=*) echo "write ${a%%=*} and its value apart" >&2; exit 1 ;;
	--no-follow) follow=0 ;;
	--clean) clean=1 ;;
	--bench-only) bench_only=1 args+=("$a") ;;
	-h | --help) usage; exit ;;
	*) args+=("$a") ;;
	esac
	prev=$a
done

problems=()
bad() { problems+=("$1"); }
[ "$(id -u)" = 0 ] || { echo "Run it as root: … | sudo bash" >&2; exit 1; }

show() {
	echo "Follows the run. Ctrl-C stops only this view, not the run. Later: sudo tail -F $dir/log"
	touch "$dir/log"
	tail -n +1 -F "$dir/log" 2>/dev/null &
	tail=$!
	trap 'kill $tail 2>/dev/null' EXIT
	while systemctl is-active --quiet $unit || [ "$(systemctl show -P ActiveState $unit)" = activating ]; do sleep 2; done
	sleep 1
	[ "$(cat "$dir/exit" 2>/dev/null)" = 0 ]
}

if systemctl is-active --quiet $unit 2>/dev/null; then
	[ $clean = 0 ] || { echo "A run is going on. Stop it first: sudo systemctl stop $unit" >&2; exit 1; }
	[ $follow = 0 ] || show
	exit
fi

if [ $clean = 1 ]; then
	[ -f "$dir/box/box.py" ] || { echo "nothing in $dir"; exit; }
	exec python3 -B "$dir/box/box.py" --dir "$dir" --clean
fi

# What the machine has.
. /etc/os-release
case "$(uname -m)" in x86_64 | aarch64) ;; *) bad "CPU: x86-64 or arm64 is needed, this is $(uname -m)" ;; esac
case "$ID:${VERSION_ID:-0}" in
ubuntu:2[2-9].* | ubuntu:[3-9]?.* | debian:1[2-9] | debian:[2-9]?) ;;
*) bad "System: Ubuntu 22.04 or later, or Debian 12 or later is needed, this is ${PRETTY_NAME:-unknown}" ;;
esac
[ "$(ps -p 1 -o comm=)" = systemd ] || bad "systemd isn't running the machine: a VM is needed, not a container"
[ -f /sys/fs/cgroup/cgroup.controllers ] || bad "cgroups version 2 are needed (the default since Ubuntu 22.04 and Debian 11)"
memory=$(awk '/^MemTotal/ { print int($2 / 1048576 + 0.5) }' /proc/meminfo)
probe=$dir
while [ ! -d "$probe" ]; do probe=$(dirname "$probe"); done
free=$(($(stat -f -c '%a * %S' "$probe") / 1073741824))
[ ! -d "$dir" ] || free=$((free + $(du -sxk "$dir" | cut -f1) / 1048576))
if [ $bench_only = 1 ]; then need_memory=2 need_disk=12; else need_memory=14 need_disk=${PICKET_BOX_DISK:-100}; fi
[ "$memory" -ge $need_memory ] || bad "RAM: $need_memory GB are needed, this has $memory GB"
[ "$free" -ge "$need_disk" ] || bad "Disk: $need_disk GB free are needed at $probe, there are $free GB (another place: --dir)"
curl -fsS --max-time 20 -o /dev/null https://github.com/robots.txt || bad "Internet: github.com can't be reached"
if [ ${#problems[@]} -gt 0 ]; then
	echo "This machine isn't ready:" >&2
	printf ' - %s\n' "${problems[@]}" >&2
	exit 1
fi
echo "Machine: $(nproc) CPUs, $memory GB of RAM, $free GB of free disk, $PRETTY_NAME, $(uname -m)."

echo "Installing what is missing on the machine (the rest goes into a container) ..."
mkdir -p "$dir/box"
packages=(systemd-container slirp4netns iproute2 kmod curl ca-certificates xz-utils python3 dbus)
missing=()
for p in "${packages[@]}"; do [[ "$(dpkg-query -W -f '${Status}' "$p" 2>/dev/null)" = *"ok installed" ]] || missing+=("$p"); done
if [ ${#missing[@]} -gt 0 ]; then
	dpkg-query -W -f '${binary:Package}\n' | sort > "$dir/before"
	export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
	for try in 1 2 3; do
		apt-get -o DPkg::Lock::Timeout=600 update -qq &&
			apt-get -o DPkg::Lock::Timeout=600 install -y -qq --no-install-recommends "${missing[@]}" > "$dir/apt.log" 2>&1 && break
		[ $try -lt 3 ] || { tail -n 20 "$dir/apt.log" >&2; exit 1; }
		sleep 10
	done
	dpkg-query -W -f '${binary:Package}\n' | sort | comm -13 "$dir/before" - >> "$dir/installed"
	rm "$dir/before"
fi

# The tool itself, unless it runs from a checkout.
here=$(cd "$(dirname "${BASH_SOURCE[0]:-/nowhere}")" 2>/dev/null && pwd || true)
if [ -f "$here/box.py" ]; then
	cp "$here"/* "$dir/box/"
else
	for f in box.py steps.py sampler.py summary.py prepare.sh bench.sh README.md; do
		curl -fsSL --retry 3 -o "$dir/box/$f" "https://raw.githubusercontent.com/$repository/$branch/tools/release-build-box/$f"
	done
fi

rm -f "$dir/exit" "$dir/log"
systemctl reset-failed $unit 2>/dev/null || true
systemd-run --quiet --collect --unit=$unit --property=KillMode=mixed --property=TimeoutStopSec=300 \
	--property="ExecStopPost=/usr/bin/python3 -B $dir/box/box.py --dir $dir --undo" --setenv=PYTHONUNBUFFERED=1 \
	--setenv=PICKET_BOX_SOURCE="${PICKET_BOX_SOURCE:-}" \
	--property="StandardOutput=append:$dir/log" --property="StandardError=append:$dir/log" \
	python3 -B "$dir/box/box.py" --dir "$dir" "${args[@]}"
[ $follow = 0 ] || show
}
# A function, so that all of it is read before anything runs when it comes through a pipe.
main "$@" </dev/null
