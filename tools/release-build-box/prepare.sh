#!/usr/bin/env bash
# Runs inside the box's container: installs the system, the toolchains and everything the build downloads.
#   prepare.sh system    as root, before the first boot: the packages
#   prepare.sh bench     as root, booted: the bench's images
#   prepare.sh tools     as the user build: Rust, Node, zig and the pinned CI tools
#   prepare.sh sources COMMIT   the sources, all dependencies and images
# shellcheck disable=SC1091 # files that are only there at run time
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
W=/work
host=$(uname -m)
if [ "$host" = x86_64 ]; then other=aarch64 deb=amd64 odeb=arm64; else other=x86_64 deb=arm64 odeb=amd64; fi
say() { printf '%s %s\n' "$(date +%T)" "$*"; }
again() { # tries a command three times
	for try in 1 2 3; do
		if "$@"; then return; fi
		say "attempt $try failed: $*"
		sleep 10
	done
	return 1
}

case $1 in
system)
	export DEBIAN_FRONTEND=noninteractive
	mirror() { if [ "$1" = amd64 ]; then echo http://archive.ubuntu.com/ubuntu; else echo http://ports.ubuntu.com/ubuntu-ports; fi; }
	security() { if [ "$1" = amd64 ]; then echo http://security.ubuntu.com/ubuntu; else echo http://ports.ubuntu.com/ubuntu-ports; fi; }
	rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
	for a in $deb $odeb; do
		printf 'deb [arch=%s] %s noble main universe\ndeb [arch=%s] %s noble-updates main universe\ndeb [arch=%s] %s noble-security main universe\n' \
			"$a" "$(mirror "$a")" "$a" "$(mirror "$a")" "$a" "$(security "$a")"
	done > /etc/apt/sources.list
	echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80retries
	printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
	chmod +x /usr/sbin/policy-rc.d
	bench=(systemd systemd-sysv dbus sudo curl ca-certificates fio docker.io docker-buildx docker-compose-v2 iptables iproute2 kmod procps python3 xz-utils)
	full=(git jq zip unzip zstd bzip2 patch dpkg-dev make pkg-config flex bison gcc g++ libc6-dev binutils file openssl libssl-dev openssh-client
		cmake minisign b3sum ipset ebtables nftables uidmap psmisc rsync lsof dnsutils netcat-openbsd systemd-container mmdebstrap
		debian-archive-keyring e2fsprogs adduser python3-venv qemu-user-static systemd-timesyncd
		"gcc-${other/_/-}-linux-gnu" "g++-${other/_/-}-linux-gnu" "libc6-dev-$odeb-cross"
		"libc6:$odeb" "libgcc-s1:$odeb" "libstdc++6:$odeb")
	if [ "${2:-}" = bench ]; then packages=("${bench[@]}"); else packages=("${bench[@]}" "${full[@]}") && dpkg --add-architecture "$odeb"; fi
	again apt-get update -qq
	again apt-get install -y -qq --no-install-recommends "${packages[@]}" > /var/log/box-apt.log 2>&1 || { tail -n 30 /var/log/box-apt.log; exit 1; }
	rm /usr/sbin/policy-rc.d
	# On arm64, /lib64 is another folder than the one where libc6 for x86-64 puts the loader its programs look for there.
	loader=/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
	[ ! -e "$loader" ] || [ -e /lib64/ld-linux-x86-64.so.2 ] || ln -s "$loader" /lib64/ld-linux-x86-64.so.2
	apt-get clean
	id build >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --uid 1000 build
	usermod -aG docker build
	echo 'build ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/build
	# The machine's business, not the container's.
	systemctl mask systemd-binfmt.service proc-sys-fs-binfmt_misc.automount tmp.mount systemd-resolved.service \
		systemd-networkd.service systemd-networkd-wait-online.service systemd-sysctl.service systemd-modules-load.service \
		systemd-udevd.service systemd-udev-trigger.service systemd-udevd-control.socket systemd-udevd-kernel.socket apt-daily.timer apt-daily-upgrade.timer e2scrub_all.timer fstrim.timer >/dev/null 2>&1
	# Docker's containers stay in the cgroup of the step that starts them, where they are measured.
	mkdir -p /etc/docker
	echo '{"exec-opts": ["native.cgroupdriver=cgroupfs"], "log-level": "warn"}' > /etc/docker/daemon.json
	cat > /usr/local/bin/docker <<-'EOF'
		#!/bin/sh
		case "${BOX_CGROUP:+$1}" in
		run | build | create) c=$1; shift; exec /usr/bin/docker "$c" --cgroup-parent="$BOX_CGROUP" "$@" ;;
		esac
		exec /usr/bin/docker "$@"
	EOF
	chmod +x /usr/local/bin/docker
	;;
bench)
	# shellcheck source=/dev/null
	. "$here/bench.sh" images
	# shellcheck disable=SC2154 # set there
	for i in "${images[@]}"; do again docker pull -q "$i"; done
	;;
qemu)
	# Ubuntu 24.04's QEMU (8.2.2) crashes with x86-64 programs on arm64. The other way round it works, and stays.
	image=docker.io/tonistiigi/binfmt:qemu-v10.2.3@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0
	again docker pull -q "$image"
	docker create --name box-qemu "$image" >/dev/null
	docker cp box-qemu:/usr/bin/qemu-x86_64 /usr/bin/qemu-x86_64-static.new
	docker rm box-qemu >/dev/null
	mv /usr/bin/qemu-x86_64-static.new /usr/bin/qemu-x86_64-static
	/usr/bin/qemu-x86_64-static --version | head -n 1
	;;
tools)
	cd "$W/ci"
	. scripts/ci-versions.env
	export PATH="$HOME/.cargo/bin:$PATH" GITHUB_PATH=$W/path.txt
	: > "$GITHUB_PATH"
	say "Rust"
	again curl -fsSL --retry 3 -o /tmp/rustup-init "https://static.rust-lang.org/rustup/dist/$host-unknown-linux-gnu/rustup-init"
	chmod +x /tmp/rustup-init
	again /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain none >/dev/null 2>&1
	again rustup toolchain install --no-self-update >/dev/null 2>&1
	again rustup component add llvm-tools
	again rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl
	rustc -V
	say "Node $(cat .node-version)"
	v=$(cat .node-version)
	if [ "$host" = x86_64 ]; then n=x64; else n=arm64; fi
	mkdir -p "$W/node"
	(cd /tmp && again curl -fsSL --retry 3 -O "https://nodejs.org/dist/v$v/node-v$v-linux-$n.tar.xz" &&
		curl -fsSL "https://nodejs.org/dist/v$v/SHASUMS256.txt" | grep " node-v$v-linux-$n.tar.xz\$" | sha256sum -c --quiet - &&
		tar -xJf "node-v$v-linux-$n.tar.xz" -C "$W/node" --strip-components=1 && rm "node-v$v-linux-$n.tar.xz")
	echo "$W/node/bin" >> "$GITHUB_PATH"
	say "zig and the pinned tools"
	sum=$ZIG_SHA256
	[ "$host" = x86_64 ] || sum=$ZIG_AARCH64_SHA256
	mkdir -p "$HOME/.local/zig"
	tarball=zig-$host-linux-$ZIG_VERSION.tar.xz
	for url in https://pkg.alexrp.com/zig https://pkg.hexops.org/zig https://zig.linus.dev/zig "https://ziglang.org/download/$ZIG_VERSION"; do
		if curl -fsSL --connect-timeout 20 --max-time 300 --retry 2 -o "/tmp/$tarball" "$url/$tarball" && echo "$sum  /tmp/$tarball" | sha256sum -c --quiet -; then break; fi
		rm -f "/tmp/$tarball"
	done
	tar -xJf "/tmp/$tarball" -C "$HOME/.local/zig" --strip-components=1
	rm "/tmp/$tarball"
	echo "$HOME/.local/zig" >> "$GITHUB_PATH"
	for t in typos zizmor shellcheck actionlint hadolint ruff cargo-nextest cargo-deny osv-scanner cargo-zigbuild cargo-auditable; do
		again scripts/install-ci-tool.sh "$t" >/dev/null
	done
	again cargo install -q cargo-deb --version "$CARGO_DEB_VERSION" --locked --root "$HOME/.local/cargo-deb"
	echo "$HOME/.local/cargo-deb/bin" >> "$GITHUB_PATH"
	echo "$HOME/.cargo/bin" >> "$GITHUB_PATH"
	say "A program for $other"
	echo 'int main(void) { return 0; }' | "$other-linux-gnu-gcc" -x c -o /tmp/other -
	cat > /tmp/other.rs <<-'EOF'
		fn main() {
		    let threads: Vec<_> = (0..64u64).map(|i| std::thread::spawn(move || (0..200_000).fold(i, |a, b| a.rotate_left(7) ^ (a * 3 + b) % 1_000_003))).collect();
		    let sum = threads.into_iter().map(|t| t.join().unwrap()).fold(0, u64::wrapping_add);
		    let maps = std::fs::read_to_string("/proc/self/maps").unwrap().len();
		    let args: Vec<_> = std::env::args().collect();
		    let right = sum > 0 && maps > 0 && args.len() == 3 && args[0].ends_with("other-rust") && args[1] == "--one" && args[2] == "two";
		    std::process::exit(if right { 0 } else { 1 });
		}
	EOF
	rustc -O --edition 2024 --target "$other-unknown-linux-gnu" -C "linker=$other-linux-gnu-gcc" -o /tmp/other-rust /tmp/other.rs
	(/tmp/other && for _ in 1 2 3 4 5; do /tmp/other-rust --one two || exit 1; done) || {
		say "programs for $other don't run here"
		ls -la /lib64 /usr/lib64/ /lib/ld-linux* || true
		dpkg-query -W 'libc6*' || true
		exit 1
	}
	rm /tmp/other /tmp/other.rs /tmp/other-rust
	;;
checkout)
	# Four copies: Core's tests are built without the UI, the extension's container writes as root, and the
	# packages want a clean tree.
	for d in ci ui ext pkg; do
		[ ! -d "$W/$d/.git" ] || continue
		git init -q "$W/$d"
		cd "$W/$d"
		git remote add origin https://github.com/flow-drifter/t78022e17
		if [ $d = ci ]; then again git fetch -q --depth 2 origin "$2"; else git fetch -q --depth 2 "$W/ci" HEAD; fi
		git checkout -q --detach FETCH_HEAD
	done
	git -C "$W/ci" log -1 --format='source: %H'
	;;
sources)
	cd "$W/ci"
	say "Rust dependencies"
	git ls-files '*Cargo.lock' | while read -r lock; do again cargo fetch -q --locked --manifest-path "${lock%.lock}.toml"; done
	again cargo deny --all-features --locked fetch 2>/dev/null || true
	say "Node dependencies"
	for d in ui browser-extension; do
		(cd $d && ../scripts/npm-ci.sh >/dev/null)
	done
	(cd ui && ./node_modules/.bin/playwright-core install --only-shell chromium >/dev/null && sudo env "PATH=$PATH" ./node_modules/.bin/playwright-core install-deps chromium >/dev/null 2>&1)
	rm -rf ui/node_modules browser-extension/node_modules
	cp -a "$HOME/.npm" "$W/npm-root" # for the browser tests' container, whose user is root
	say "Suricata's sources"
	mkdir -p "$W/suricata"
	SURICATA_CACHE=$W/suricata again scripts/build-suricata.sh source "$W/suricata/prefetch" >/dev/null
	rm -rf "$W/suricata/prefetch"
	say "Images"
	. scripts/ci-versions.env
	. scripts/semgrep-image.env
	{
		echo "$PLAYWRIGHT_IMAGE"
		echo "docker.io/$SEMGREP_IMAGE"
		grep -h '^FROM ' packaging/docker/Dockerfile packaging/docker/provider-run/Dockerfile | awk '{ print $2 }'
		sed -n 's/^  image: \(docker.io.*\)/\1/p' packaging/docker/provider-run/compose.proxy-test.yml
	} | sort -u | while read -r image; do again docker pull -q "$image" >/dev/null; done
	;;
esac
