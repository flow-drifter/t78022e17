#!/usr/bin/env bash
# Temporary: BOLT 22 from Debian 13, which has it for x86-64 and arm64 (Ubuntu 24.04 has no arm64 one).
#   bolt-tools.sh DIR    writes DIR/llvm-bolt and DIR/merge-fdata, which run in a container
set -euo pipefail
dir=$(mkdir -p "$1" && realpath "$1")
docker build -q -t bolt-tools - <<'DOCKER'
FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends bolt-22 >/dev/null
DOCKER
for tool in llvm-bolt merge-fdata; do
	# shellcheck disable=SC2016 # expanded when the tool runs
	printf '#!/bin/sh\nexec docker run --rm --user "$(id -u):$(id -g)" -v "%s:%s" -w "$PWD" bolt-tools /usr/lib/llvm-22/bin/%s "$@"\n' \
		"$PWD" "$PWD" "$tool" > "$dir/$tool"
	chmod +x "$dir/$tool"
done
"$dir/llvm-bolt" --version | head -5
