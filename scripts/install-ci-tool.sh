#!/bin/sh
# Install checksum-pinned upstream binaries without compiling CI tooling from source.
set -eu

tool=${1:?usage: install-ci-tool.sh cargo-machete|cargo-deny|cargo-zigbuild|cargo-nextest|cargo-llvm-cov|typos|zizmor|shellcheck|actionlint|osv-scanner}
platform="$(uname -s)-$(uname -m)"
case "$tool:$platform" in
    cargo-machete:Linux-x86_64)
        version=0.10.1
        requested=$version
        checksum=785d381985140ffa172246d82089adeb7f2eb9c774d961c48f77a4494023afb5
        url="https://github.com/bnjbvr/cargo-machete/releases/download/v$version/cargo-machete-v$version-x86_64-unknown-linux-musl.tar.gz"
        ;;
    cargo-deny:Linux-x86_64)
        version=0.22.1
        requested=${CARGO_DENY_VERSION:-$version}
        checksum=13f7e825e9cb811c2f8de63f29b0f45851dfb53004029f0f2501af524728364d
        url="https://github.com/EmbarkStudios/cargo-deny/releases/download/$version/cargo-deny-$version-x86_64-unknown-linux-musl.tar.gz"
        ;;
    cargo-zigbuild:Linux-x86_64)
        version=0.24.1
        requested=${CARGO_ZIGBUILD_VERSION:-$version}
        checksum=f09b180a517af0e4dd4bffc921bb88e5ab705452a9dd948c61e489b3020c68c2
        url="https://github.com/rust-cross/cargo-zigbuild/releases/download/v$version/cargo-zigbuild-x86_64-unknown-linux-musl.tar.xz"
        ;;
    cargo-nextest:Linux-x86_64)
        version=0.9.152
        requested=${CARGO_NEXTEST_VERSION:-$version}
        checksum=521c5f790ed07ee69d0a88403d9d86a8c8ab27977f12fc73f22aa4e7e14a0f71
        url="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$version/cargo-nextest-$version-x86_64-unknown-linux-musl.tar.gz"
        ;;
    cargo-nextest:Linux-aarch64)
        version=0.9.152
        requested=${CARGO_NEXTEST_VERSION:-$version}
        checksum=f168dbfe9c9c3a4b247cf10d9c260f3dac90a1373f5c4b1bfd3b0b8ac8d77095
        url="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$version/cargo-nextest-$version-aarch64-unknown-linux-musl.tar.gz"
        ;;
    cargo-llvm-cov:Linux-x86_64)
        version=0.9.4
        requested=${CARGO_LLVM_COV_VERSION:-$version}
        checksum=bbb821cd0a04d712d80a667724b86139373fdf534e51cdbf158ece6d90613267
        url="https://github.com/taiki-e/cargo-llvm-cov/releases/download/v$version/cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz"
        ;;
    cargo-llvm-cov:Linux-aarch64)
        version=0.9.4
        requested=${CARGO_LLVM_COV_VERSION:-$version}
        checksum=b167ba9b715c7d250583b39e7f5c69ede91e68eafe0d40d2b447b13bb4278505
        url="https://github.com/taiki-e/cargo-llvm-cov/releases/download/v$version/cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz"
        ;;
    typos:Linux-x86_64)
        version=1.52.2
        requested=${TYPOS_VERSION:-$version}
        checksum=3b13d1291281d39d01822e54035636487a7a0f228e70097899b1e33aeb0e7e93
        url="https://github.com/crate-ci/typos/releases/download/v$version/typos-v$version-x86_64-unknown-linux-musl.tar.gz"
        ;;
    zizmor:Linux-x86_64)
        version=1.32.0
        requested=${ZIZMOR_VERSION:-$version}
        checksum=bb110cc765eca9cd7efb2e284a956be5974c60027b0970f16397d86208a9957b
        url="https://github.com/zizmorcore/zizmor/releases/download/v$version/zizmor-x86_64-unknown-linux-gnu.tar.gz"
        ;;
    shellcheck:Linux-x86_64)
        version=0.11.0
        requested=${SHELLCHECK_VERSION:-$version}
        checksum=8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198
        url="https://github.com/koalaman/shellcheck/releases/download/v$version/shellcheck-v$version.linux.x86_64.tar.xz"
        ;;
    actionlint:Linux-x86_64)
        version=1.7.12
        requested=${ACTIONLINT_VERSION:-$version}
        checksum=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
        url="https://github.com/rhysd/actionlint/releases/download/v$version/actionlint_${version}_linux_amd64.tar.gz"
        ;;
    osv-scanner:Linux-x86_64)
        version=2.7.1
        requested=${OSV_SCANNER_VERSION:-$version}
        checksum=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
        url="https://github.com/google/osv-scanner/releases/download/v$version/osv-scanner_linux_amd64"
        ;;
    cargo-machete:* | cargo-deny:* | cargo-zigbuild:* | cargo-nextest:* | cargo-llvm-cov:* | typos:* | zizmor:* | shellcheck:* | actionlint:* | osv-scanner:*)
        echo "no pinned $tool binary for $platform" >&2
        exit 1
        ;;
    *) echo "unsupported CI tool: $tool" >&2; exit 1 ;;
esac
[ "$requested" = "$version" ] || { echo "update the pinned checksum for $tool $requested" >&2; exit 1; }
root="${CI_TOOLS_ROOT:-$HOME/.local}/$tool-$version"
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
    install -m 755 "$binary" "$root/bin/$tool"
fi
case "$tool" in
    cargo-llvm-cov) "$root/bin/$tool" llvm-cov --version ;;  # runs only as a cargo subcommand
    *) "$root/bin/$tool" --version ;;
esac
if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$root/bin" >> "$GITHUB_PATH"
fi
