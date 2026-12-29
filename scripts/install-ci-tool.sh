#!/bin/sh
# Install checksum-pinned upstream binaries without compiling CI tooling from source (but cargo-deb,
# which has none).
# `tag` is the release's tag. Renovate updates it with the checksum (.github/renovate.json5).
set -eu

tool=${1:?usage: install-ci-tool.sh cargo-machete|cargo-hawk|cargo-deny|cargo-zigbuild|cargo-nextest|cargo-llvm-cov|cargo-auditable|typos|zizmor|shellcheck|actionlint|hadolint|osv-scanner|ruff|uv|zig|cargo-deb|node}
platform="$(uname -s)-$(uname -m)"
tools="${CI_TOOLS_ROOT:-$HOME/.local}"
on_path() {
    if [ -n "${GITHUB_PATH:-}" ]; then
        echo "$1" >> "$GITHUB_PATH"
    fi
}
# An archive for `root` from the first URL that gives the pinned file, without its top folder.
unpack() { # checksum, root, URLs
    sum=$1
    dir=$2
    shift 2
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT HUP INT TERM
    for url in "$@"; do
        if curl --proto '=https' --proto-redir '=https' -sSfL --connect-timeout 20 --max-time 180 --speed-limit 50000 \
            --speed-time 30 --retry 2 --retry-max-time 20 -o "$tmp/archive" "$url" &&
            echo "$sum  $tmp/archive" | sha256sum --check --quiet --strict -; then
            mkdir "$tmp/root"
            tar -xJf "$tmp/archive" -C "$tmp/root" --strip-components=1
            mkdir -p "$(dirname "$dir")"
            rm -rf "$dir"
            mv "$tmp/root" "$dir"
            return
        fi
    done
    echo "no source gave $tool for $platform with the pinned checksum" >&2
    return 1
}
# The tools whose versions are in scripts/ci-versions.env.
versions="$(dirname "$0")/ci-versions.env"
case "$tool:$platform" in
    zig:Linux-x86_64 | zig:Linux-aarch64)
        # shellcheck disable=SC1090 # beside this script
        . "$versions"
        root="$tools/zig-$ZIG_VERSION"
        arch=${platform#Linux-}
        sum=$ZIG_SHA256
        [ "$arch" = x86_64 ] || sum=$ZIG_AARCH64_SHA256
        file="zig-$arch-linux-$ZIG_VERSION.tar.xz"
        # Zig's community mirrors first: ziglang.org itself is slow from GitHub's runners.
        [ -x "$root/zig" ] || unpack "$sum" "$root" "https://pkg.alexrp.com/zig/$file" \
            "https://pkg.hexops.org/zig/$file" "https://zig.linus.dev/zig/$file" \
            "https://ziglang.org/download/$ZIG_VERSION/$file"
        "$root/zig" version
        on_path "$root"
        exit
        ;;
    node:Linux-x86_64 | node:Linux-aarch64) # for builds outside GitHub Actions, which has actions/setup-node
        # shellcheck disable=SC1090 # beside this script
        . "$versions"
        root="$tools/node-$NODE_VERSION"
        arch=x64 sum=$NODE_SHA256
        [ "$platform" = Linux-x86_64 ] || arch=arm64 sum=$NODE_AARCH64_SHA256
        [ -x "$root/bin/node" ] || unpack "$sum" "$root" \
            "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-$arch.tar.xz"
        "$root/bin/node" --version
        on_path "$root/bin"
        exit
        ;;
    cargo-deb:*)
        # shellcheck disable=SC1090 # beside this script
        . "$versions"
        root="$tools/cargo-deb-$CARGO_DEB_VERSION"
        [ -x "$root/bin/cargo-deb" ] ||
            cargo install cargo-deb --version "$CARGO_DEB_VERSION" --locked --root "$root"
        "$root/bin/cargo-deb" --version
        on_path "$root/bin"
        exit
        ;;
    zig:* | node:*)
        echo "no pinned $tool binary for $platform" >&2
        exit 1
        ;;
    *) ;; # one of those below
esac
case "$tool:$platform" in
    cargo-machete:Linux-x86_64)
        tag=v0.10.1
        checksum=785d381985140ffa172246d82089adeb7f2eb9c774d961c48f77a4494023afb5
        url="https://github.com/bnjbvr/cargo-machete/releases/download/$tag/cargo-machete-$tag-x86_64-unknown-linux-musl.tar.gz"
        ;;
    cargo-hawk:Linux-x86_64)
        tag=0.1.18
        checksum=84e2b65a8571d0aaa84fe1fea154abdbf88effff64e59a890abfb1d554ad78a1
        url="https://github.com/astral-sh/hawk/releases/download/$tag/cargo-hawk-x86_64-unknown-linux-gnu.tar.gz"
        # Works only with the Rust version it was built for: HAWK_RUST_VERSION in ci-versions.env.
        ;;
    cargo-deny:Linux-x86_64)
        tag=0.22.3
        checksum=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
        url="https://github.com/EmbarkStudios/cargo-deny/releases/download/$tag/cargo-deny-$tag-x86_64-unknown-linux-musl.tar.gz"
        ;;
    cargo-zigbuild:Linux-x86_64)
        tag=v0.25.1
        checksum=20a4b392889ff06823585df5df214db0ba10d083763efe2aa52f097f3fbb6715
        url="https://github.com/rust-cross/cargo-zigbuild/releases/download/$tag/cargo-zigbuild-x86_64-unknown-linux-musl.tar.xz"
        ;;
    cargo-zigbuild:Linux-aarch64)
        tag=v0.25.1
        checksum=87ebabb438bd71cc31c1a8602dd9e1d7c227f84aa120f85d57b3477d3bab9c38
        url="https://github.com/rust-cross/cargo-zigbuild/releases/download/$tag/cargo-zigbuild-aarch64-unknown-linux-gnu.tar.xz"
        ;;
    cargo-nextest:Linux-x86_64)
        tag=cargo-nextest-0.9.154
        checksum=20e8811cceb5e48aadaec635b5f8429933d358ab701891f2eebb31a8e1c080a1
        url="https://github.com/nextest-rs/nextest/releases/download/$tag/$tag-x86_64-unknown-linux-musl.tar.gz"
        ;;
    cargo-nextest:Linux-aarch64)
        tag=cargo-nextest-0.9.154
        checksum=175cfa276c1a5f13e26ea45ff75fed7e97e22b38d06bcd1dd0645d9c420c6358
        url="https://github.com/nextest-rs/nextest/releases/download/$tag/$tag-aarch64-unknown-linux-musl.tar.gz"
        ;;
    cargo-llvm-cov:Linux-x86_64)
        tag=v0.9.4
        checksum=bbb821cd0a04d712d80a667724b86139373fdf534e51cdbf158ece6d90613267
        url="https://github.com/taiki-e/cargo-llvm-cov/releases/download/$tag/cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz"
        ;;
    cargo-llvm-cov:Linux-aarch64)
        tag=v0.9.4
        checksum=b167ba9b715c7d250583b39e7f5c69ede91e68eafe0d40d2b447b13bb4278505
        url="https://github.com/taiki-e/cargo-llvm-cov/releases/download/$tag/cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz"
        ;;
    typos:Linux-x86_64)
        tag=v1.53.0
        checksum=e9f7ad767336661a22b4977e929bdb8fef3d3d1ddb630e0cace651058e762681
        url="https://github.com/crate-ci/typos/releases/download/$tag/typos-$tag-x86_64-unknown-linux-musl.tar.gz"
        ;;
    zizmor:Linux-x86_64)
        tag=v1.33.1
        checksum=3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43
        url="https://github.com/zizmorcore/zizmor/releases/download/$tag/zizmor-x86_64-unknown-linux-gnu.tar.gz"
        ;;
    shellcheck:Linux-x86_64)
        tag=v0.12.0
        checksum=28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754
        url="https://github.com/koalaman/shellcheck/releases/download/$tag/shellcheck-$tag.linux.x86_64.tar.xz"
        ;;
    actionlint:Linux-x86_64)
        tag=v1.7.12
        checksum=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
        url="https://github.com/rhysd/actionlint/releases/download/$tag/actionlint_${tag#v}_linux_amd64.tar.gz"
        ;;
    osv-scanner:Linux-x86_64)
        tag=v2.8.1
        checksum=57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f
        url="https://github.com/google/osv-scanner/releases/download/$tag/osv-scanner_linux_amd64"
        ;;
    cargo-auditable:Linux-x86_64)
        tag=v0.7.8
        checksum=b45933cd4e6ad7be0b70bf62de81efd7ff33c6d254bfba059137aa0a6a9b6783
        url="https://github.com/rust-secure-code/cargo-auditable/releases/download/$tag/cargo-auditable-x86_64-unknown-linux-gnu.tar.xz"
        ;;
    cargo-auditable:Linux-aarch64)
        tag=v0.7.8
        checksum=a5c316bafde3585b85c55c568dbb9153f144f7dbbaa6c663c2a9037e3df66fe9
        url="https://github.com/rust-secure-code/cargo-auditable/releases/download/$tag/cargo-auditable-aarch64-unknown-linux-gnu.tar.xz"
        ;;
    hadolint:Linux-x86_64)
        tag=v2.17.0
        checksum=f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3
        url="https://github.com/hadolint/hadolint/releases/download/$tag/hadolint-linux-x86_64"
        ;;
    ruff:Linux-x86_64)
        tag=0.17.8
        checksum=fdd7fac9ac7658db5c045c6683438e08e3f524f9bad68ed7e898b96e3915b96e
        url="https://github.com/astral-sh/ruff/releases/download/$tag/ruff-x86_64-unknown-linux-musl.tar.gz"
        ;;
    uv:Linux-x86_64)
        tag=0.14.0
        checksum=5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9
        url="https://github.com/astral-sh/uv/releases/download/$tag/uv-x86_64-unknown-linux-gnu.tar.gz"
        ;;
    cargo-machete:* | cargo-hawk:* | cargo-deny:* | cargo-zigbuild:* | cargo-nextest:* | cargo-llvm-cov:* | cargo-auditable:* | typos:* | zizmor:* | shellcheck:* | actionlint:* | hadolint:* | osv-scanner:* | ruff:* | uv:*)
        echo "no pinned $tool binary for $platform" >&2
        exit 1
        ;;
    *) echo "unsupported CI tool: $tool" >&2; exit 1 ;;
esac
version=${tag##*[!0-9.]}
root="$tools/$tool-$version"
if [ ! -x "$root/bin/$tool" ]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT HUP INT TERM
    download_url=$url
    for attempt in 1 2 3; do
        if status=$(curl --write-out '%{http_code}' --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 20 --max-time 180 --retry 2 "$download_url" -o "$tmp/archive"); then
            break
        else
            result=$?
        fi
        # GitHub release assets use expiring signed redirects. A cached redirect
        # can yield HTTP 618 (jwt:expired), which curl --retry does not retry.
        [ "$status" = 618 ] && [ "$attempt" -lt 3 ] || exit "$result"
        echo "HTTP 618 downloading $tool; requesting a fresh release redirect (retry $attempt/2)" >&2
        download_url="$url?cache-bust=$(date +%s)-$$-$attempt"
        sleep 2
    done
    echo "$checksum  $tmp/archive" | sha256sum --check --strict
    case "$url" in
        *.tar.*) tar -xf "$tmp/archive" -C "$tmp" ;;
        *) mv "$tmp/archive" "$tmp/$tool" ;;  # the release asset is the binary itself
    esac
    binary=$(find "$tmp" -type f -name "$tool" -print -quit)
    [ -n "$binary" ] || { echo "archive has no $tool binary" >&2; exit 1; }
    mkdir -p "$root/bin"
    if [ "$tool" = cargo-hawk ]; then
        # It runs cargo-hawk-driver and cargo-hawk-rustdoc from its own directory.
        install -m 755 "$binary"-* "$root/bin/"
    fi
    install -m 755 "$binary" "$root/bin/$tool"
fi
case "$tool" in
    cargo-llvm-cov) "$root/bin/$tool" llvm-cov --version ;;  # runs only as a cargo subcommand
    cargo-auditable)
        if command -v cargo >/dev/null 2>&1; then
            PATH="$root/bin:$PATH" cargo auditable --version
        else
            echo "cargo-auditable $version"
        fi
        ;;
    *) "$root/bin/$tool" --version ;;
esac
on_path "$root/bin"
