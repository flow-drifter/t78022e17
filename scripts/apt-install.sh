#!/bin/bash
# Installs Ubuntu packages on a CI runner: apt-install.sh PACKAGE...
#
# A mirror that kept sending at 32 kB/s once made a step take 26 minutes instead of 16 seconds.
# So each try at the downloads gets 2 minutes (they usually take under 30 s), and the next try
# leaves out the mirror that was first. Finished packages and parts of packages are kept.
# The install has no limit, because stopping dpkg can leave the system half configured. With
# --no-download it can't wait for a mirror either.
set -euo pipefail
as_root() { if [[ "$(id -u)" -eq 0 ]]; then "$@"; else sudo "$@"; fi; }
[[ $# -gt 0 ]] || { echo "usage: $0 PACKAGE..." >&2; exit 2; }

for try in 1 2 3; do
    # shellcheck disable=SC2016  # the inner shell expands it
    if as_root timeout --kill-after=10s 2m sh -c '
        apt-get -o DPkg::Lock::Timeout=300 update -qq &&
        apt-get -o DPkg::Lock::Timeout=300 install -y --no-install-recommends --download-only "$@"
    ' sh "$@"; then
        as_root env DEBIAN_FRONTEND=noninteractive \
            apt-get -o DPkg::Lock::Timeout=300 install -y --no-install-recommends --no-download "$@"
        exit
    fi
    echo "Package download attempt $try of 3 failed or took over 2 minutes" >&2
    # The amd64 runners list three mirrors, the preferred one first; arm64 has one and no list.
    as_root sed -i '1{$!d}' /etc/apt/apt-mirrors.txt 2>/dev/null || true
done
exit 1
