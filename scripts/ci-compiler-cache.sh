#!/bin/sh
# Configure a local compiler-object cache for the CI timing experiment.
set -eu
version=0.20.1
asset="sccache-v$version-x86_64-unknown-linux-musl"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 \
    "https://github.com/mozilla/sccache/releases/download/v$version/$asset.tar.gz" -o "$scratch/archive"
echo "c9f6c5a3ae84d9da0956b28c357a365827bda33f3383647fc0b67484c74a5ea9  $scratch/archive" | sha256sum --check --strict
tar -xzf "$scratch/archive" -C "$scratch" "$asset/sccache"
install -m 755 "$scratch/$asset/sccache" "$RUNNER_TEMP/sccache"
{
    echo "RUSTC_WRAPPER=$RUNNER_TEMP/sccache"
    echo "SCCACHE_DIR=$RUNNER_TEMP/compiler-objects"
} >> "$GITHUB_ENV"
