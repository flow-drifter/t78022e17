#!/bin/sh
# Configure a local compiler-object cache for the CI timing experiment.
set -eu
version=0.20.1
arch=$(uname -m)
case "$arch" in
    x86_64) checksum=c9f6c5a3ae84d9da0956b28c357a365827bda33f3383647fc0b67484c74a5ea9 ;;
    aarch64) checksum=505324daad5fcbb1a3cab5d57d26ef42baf4d10b236df7de93a008196f1f2230 ;;
    *) echo "unsupported sccache architecture: $arch" >&2; exit 1 ;;
esac
asset="sccache-v$version-$arch-unknown-linux-musl"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 \
    "https://github.com/mozilla/sccache/releases/download/v$version/$asset.tar.gz" -o "$scratch/archive"
echo "$checksum  $scratch/archive" | sha256sum --check --strict
tar -xzf "$scratch/archive" -C "$scratch" "$asset/sccache"
install -m 755 "$scratch/$asset/sccache" "$RUNNER_TEMP/sccache"
{
    echo "RUSTC_WRAPPER=$RUNNER_TEMP/sccache"
    echo "SCCACHE_DIR=$RUNNER_TEMP/compiler-objects"
} >> "$GITHUB_ENV"
