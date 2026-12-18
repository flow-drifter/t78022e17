# Dependency Review and Selection Criteria

This document records the repository-wide dependency review tracked in issue #656, anchored to
baseline `main` commit `29ac47c1` (prior to the removals and trims implemented alongside this
document). It covers every direct third-party dependency across the main Rust workspace,
`tools/workload`, `fixtures/provider-workspace`, `fuzz/*`, `ui`, `browser-extension`,
`tools/dependency-health`, `tools/urlfilter-oracle`, Python scripts, pinned toolchains, CI tools,
GitHub Actions, and container base images.

## 1. Completed Removals and Replacements

| Dependency | Scope | Outcome | Rationale |
|---|---|---|---|
| `tar` (+ transitive `filetime`) | `picket-core` (shipped) | **Removed** | Replaced with a pure-safe USTAR encoder/decoder in `apps/picket-core/src/recovery/archive.rs` supporting 155+100 B `prefix`/`name` splits and GNU/star base-256 sizes (`>= 8 GiB`, up to the 64 GiB entry cap), preserving `.tar.zst` compatibility with 7-Zip and standard `tar`. Eliminates open `tar-rs` header/symlink advisories from `Cargo.lock`. |
| `chacha20poly1305` (+ RustCrypto XChaCha transitives) | `picket-core` (shipped) | **Replaced** | Replaced with `aws_lc_rs::aead::AES_256_GCM_SIV` (`RandomizedNonceKey`) in `apps/picket-core/src/config/secrets.rs`, unifying AEAD encryption at rest on `aws-lc-rs`. |
| `rust-embed` (+ proc-macro tree) | `picket-core` (shipped) | **Removed** | Replaced with a deterministic `ui/dist` asset table generator in `apps/picket-core/build.rs` that refuses symlinks, preserves missing-`ui/dist` builds, and retires the unmapped-host waiver in `tools/dependency-health/accepted.toml`. |
| `publicsuffix` (+ `psl-types`) | `picket-core` (shipped) | **Removed** | Consolidated onto `picket_rules::psl::PublicSuffixTrie::public_suffix_match`, parsing `public_suffix_list.dat` once instead of twice and retiring the `[quiet]` waiver in `tools/dependency-health/accepted.toml`. |
| `reqwest/brotli` (+ `brotli`, `brotli-decompressor`) | workspace, `tools/workload` (shipped & tool) | **Removed** | Presets and GitHub API endpoints negotiate `gzip` or plain responses; `gzip` remains enabled. |
| `prometheus-scraper` | `picket-core` (dev-only) | **Removed** | Replaced with a strict Prometheus text 0.0.4 parser in `apps/picket-core/tests/common/prom.rs` shared by unit and integration tests. |
| Orphaned `tokio` dev-dependency | `picket-lookup-http-json` (dev-only) | **Removed** | Unused after SDK testkit consolidation. |

## 2. Direct Rust Dependency Inventory (Baseline `29ac47c1`)

Shared crates are listed once with their consumers, build/test distinction, recommendation, and
rationale (`Cargo.lock` net change: `438 -> 401` packages).

### Async runtime, HTTP, networking, and DNS

| Crate | Consumers / Role | Recommendation | Rationale & Trigger |
|---|---|---|---|
| `tokio` | Workspace, `tools/workload`, `fuzz/{core,edge}` (shipped & dev) | **Reduce features (done)** | Standard async runtime. Trimmed workspace `features = ["full"]` to `["rt", "sync", "time"]` with minimal per-member features; unified `picket-unifi` and `picket-unifi-guard` onto workspace; moved `process` to `picket-core` dev-deps. |
| `tokio-util` | `core`, `edge`, `helper`, `provider-run`, `download`, `lookup`, `proxy`, `unifi`, `workload` (shipped) | **Keep** | Provides `CancellationToken`, `TaskTracker`, and framed codec helpers over `tokio`. |
| `futures-util` | `core`, `edge`, `provider-run`, `download`, `provider-sdk`, `unifi`, `workload` (shipped & dev) | **Keep** | Stream/sink combinators for HTTP body streaming, WebSockets, and async download pipelines (`default-features = false`). |
| `async-trait` | `core`, `edge`, `provider-run`, `download`, `lookup`, `provider-sdk`, providers (shipped) | **Keep** | Required for `dyn`-dispatched async provider traits (`DownloadModule`, `LookupModule`). Revisit if Rust stabilizes `dyn`-compatible async trait methods. |
| `axum` | `picket-core` (shipped) | **Keep** | Core HTTP API, SSE/WebSocket, and UI asset server; minimal feature set (`http1`, `json`, `query`, `tokio`, `ws`). |
| `hyper` | `core`, `edge`, `download`, `provider-sdk`, `unifi` (shipped & dev) | **Reduce features (done)** | Core HTTP/1.1 & HTTP/2 engine. Narrowed workspace default from `full` to `["client", "http1"]`; server/HTTP2 enabled only where required. |
| `hyper-util` | `core`, `edge`, `download`, `provider-sdk`, `unifi` (shipped & dev) | **Reduce features (done)** | Tokio I/O and server/client bridge for `hyper` 1.x. Narrowed workspace default to `["tokio"]`; `server-auto`/`client-legacy` enabled per consumer. |
| `http`, `http-body-util` | Workspace HTTP crates (shipped & dev) | **Keep** | Standard HTTP types and bounded body collectors shared by `axum`, `hyper`, and `reqwest`. |
| `tower` | `picket-core`, `picket-download` (shipped) | **Reduce features (done)** | Service trait glue for `axum` / `hyper`; dropped unused `timeout` and `limit`, keeping `["util"]`. |
| `reqwest` | `core`, `download`, `provider-sdk`, `proxy`, `download-github`, `workload` (shipped & dev) | **Reduce features (done)** | Outbound HTTP client for providers and proxies (`rustls-no-provider`, `gzip`, `http2`, `stream`; `socks` in `picket-proxy`). Dropped `brotli`; moved `json` to `picket-core` dev-deps. |
| `tokio-tungstenite` | `picket-edge` (shipped), `picket-core` (dev) | **Keep / monitor** | Edge-to-Core WebSocket client (`rustls-tls-webpki-roots` not used; explicit `rustls` config). Monitor `0.29` (dev via `axum` tests) vs `0.30` (edge) convergence when `axum` bumps `tungstenite`. |
| `hickory-proto` | `picket-wire`, `picket-core`, `fuzz/{core,wire}` (shipped & fuzz) | **Keep / monitor** | DNS wire parsing/encoding and DNSSEC types. Revisit if `domain` reaches full feature parity and eliminates the `once_cell/critical-section` transitive. |
| `hickory-net` | `picket-core` (shipped) | **Reduce features (done)** | Upstream DNS transport used by Core DNS client; dropped unused `tls-aws-lc-rs` and `https-aws-lc-rs`. |
| `hickory-resolver` | `picket-download` (shipped) | **Reduce features (done) / replace (#938)** | Dropped unused `dnssec-aws-lc-rs`. Follow-up #938 tracks replacing `hickory-resolver` with `reqwest::dns::Resolve` over Picket's own `CoreDns`. |
| `domain` | `picket-core` (shipped), `picket-wire` (dev), `fuzz/wire` (fuzz) | **Keep / monitor** | Independent DNS wire decoder used for wire checks and differential parity testing against `hickory-proto`. |
| `quinn-udp` | `picket-edge` (shipped) | **Keep** | High-throughput UDP `recvmmsg`/`sendmmsg` and ECN/pktinfo support on Linux for edge DNS sockets. |
| `socket2` | `picket-core`, `picket-edge` (shipped) | **Keep** | Low-level socket options (`SO_REUSEADDR`, dual-stack/bind options) not exposed in `std::net`. |
| `ipnet` | `core`, `edge`, `helper`, `unifi-guard`, `api` (shipped) | **Reduce features (done)** | CIDR prefix parsing and containment; dropped unused `serde` feature. |
| `url`, `percent-encoding` | Workspace HTTP/API/provider crates (shipped & dev) | **Keep** | RFC 3986 URL parsing, validation, and query/path encoding. |

### Cryptography, TLS, and signatures

| Crate | Consumers / Role | Recommendation | Rationale & Trigger |
|---|---|---|---|
| `aws-lc-rs` | `picket-core`, `picket-api`, `picket-unifi` (shipped) | **Consolidate / reduce features (done)** | Single cryptographic provider (TLS, HMAC, SHA, AES-256-GCM-SIV for secrets). Unified workspace and `picket-unifi` on `default-features = false, features = ["aws-lc-sys"]`. Hybrid PQ envelope encryption (`X25519 + ML-KEM-768`) tracked in #938. |
| `rustls` | `core`, `edge`, `unifi-guard`, `download`, `proxy`, `unifi`, `provider-sdk`, `workload` (shipped) | **Keep** | Memory-safe TLS 1.3 stack backed by `aws-lc-rs` (including hybrid PQ key exchange `X25519MLKEM768`). |
| `tokio-rustls` | `core`, `edge`, `download`, `provider-sdk`, `proxy`, `unifi`, `workload` (shipped) | **Keep** | Async TLS adapter for `tokio` streams. |
| `rustls-pki-types` | `core`, `edge`, `api`, `download`, `proxy`, `unifi`, `provider-sdk` (shipped) | **Keep** | Shared zero-copy certificate/key types across `rustls`, `rcgen`, and `x509-parser`. |
| `webpki-roots` | `picket-api` (shipped) | **Keep** | Mozilla root CAs for outbound HTTPS trust stores when custom roots are not configured. |
| `rustls-native-certs` | `picket-unifi-guard` (shipped) | **Consolidate (done)** | Loads host OS trust store for local UniFi controllers; promoted to `[workspace.dependencies]`. |
| `rcgen` | `core`, `edge`, `provider-sdk` (shipped), `download`, `proxy`, `unifi` (dev) | **Keep** | Generates Picket's LAN CA and leaf certificates (`docs/clocks-and-lan-ca.md`) and test TLS certificates. |
| `x509-parser` | `picket-core`, `picket-edge` (shipped) | **Reduce features (done)** | Parses and verifies X.509 leaf/CA certificate metadata and SANs; explicitly pinned to `features = ["verify-aws"]`. |
| `argon2` | `picket-core` (shipped) | **Keep** | Memory-hard Argon2id password hashing for operator login credentials. |
| `blake3` | `core`, `edge`, `api`, `bundle`, `release`, `edge-update`, `download` (shipped) | **Keep** | Fast cryptographic content hashing for bundles, blobs, and release artifacts. |
| `sha2` | `core`, `api`, `provider-sdk`, `workload` (shipped), `rules` (dev) | **Keep** | SHA-256 digests for package manifests, TLS fingerprints, and external API checksums. |
| `sha1` | `providers/download/github` (shipped), `picket-core` (dev) | **Keep / monitor** | Required only for Git blob SHA-1 object ID verification in the GitHub download provider and WebSocket RFC 6455 test handshake. |
| `minisign-verify` | `picket-core`, `picket-release` (shipped), `picket-edge-update` (dev) | **Keep** | Zero-dependency Ed25519/minisign release signature verifier (`[low-stars]` accepted). |
| `minisign` | `core`, `edge`, `edge-update`, `release`, `fuzz/update` (dev & fuzz only) | **Keep** | Test-only minisign keygen and signing for release/updater test fixtures; never shipped. |
| `rand` | `core`, `edge`, `api`, `lookup`, `rules`, `workload` (shipped & dev) | **Keep / monitor** | CSPRNG and test RNG (`0.10` direct; `0.9` remains transitive via `argon2` until `argon2` updates). |

### Serialization, parsing, compression, storage, and data structures

| Crate | Consumers / Role | Recommendation | Rationale & Trigger |
|---|---|---|---|
| `serde`, `serde_json` | Workspace, `tools/workload`, `fuzz/*`, `fixtures/*` (shipped, build & dev) | **Keep** | Universal JSON/API/manifest serialization; `serde_json` also used by `picket-core/build.rs` and OpenAPI generation. |
| `schemars` | `core`, `api`, `download`, `lookup`, `rules`, `provider-sdk`, providers (shipped) | **Keep** | Generates `ui/src/api/openapi.json` and provider config JSON Schemas from Rust types as single source of truth. |
| `serde_json_path` | `picket-provider-sdk` (shipped) | **Keep** | RFC 9535 JSONPath extraction for configurable HTTP JSON lookup providers (`picket-lookup-http-json`). |
| `rusqlite` | `picket-core`, `picket-provider-run` (shipped & dev) | **Reduce features (done)** | Bundled SQLite storage. Dropped unused `blob`; moved `functions` to `picket-core` dev-deps; kept `bundled`, `cache`, `fallible_uint`. |
| `flate2` | `core`, `edge`, `bundle`, `provider-sdk`, `download-http`, `download-github` (shipped) | **Keep** | Gzip/Deflate compression and decompression for feeds and bundles (`rust_backend`). |
| `ruzstd` | `picket-core` (shipped) | **Keep / monitor** | Pure-Rust zstd compression/decompression for `.tar.zst` instance backups (`docs/decisions/0240-instance-backup-and-restart-recovery.md`), bounded memory and zero C FFI. Revisit if measured backup throughput on real multi-GB deployments bottlenecks. |
| `base64`, `hex` | Workspace encoding crates (shipped & dev) | **Keep / trim consumers (done)** | Standard Base64 and hex codecs; splitting `picket-provider-sdk` into `lookup`/`download` removed `hex` from `picket-edge`. |
| `bytes`, `smallvec` | Workspace buffer/wire/bundle crates (shipped) | **Keep** | Zero-copy byte buffers and stack-allocated small vectors on hot DNS/bundle paths. |
| `fst` | `picket-bundle` (shipped) | **Keep** | Compact finite-state transducers for compiled domain block/allow bundles (`[quiet]` accepted). |
| `xorf`, `xxhash-rust` | `picket-bundle` (shipped) | **Keep** | Binary fuse filters (`xorf`) and fast non-cryptographic hashing (`xxhash-rust`) for O(1) edge bundle lookups. |
| `aho-corasick`, `regex`, `regex-automata`, `regex-syntax` | `picket-rules`, `picket-bundle`, `picket-provider-sdk`, `providers/download/http` (shipped) | **Keep** | Linear-time multi-pattern and regex rule compilation/matching with bounded DFA budgets (`crates/picket-rules/PARITY.md`). |
| `idna`, `icu_properties` | `picket-rules` (shipped) | **Keep** | UTS #46 IDNA punycode normalization and Unicode property checks for DNS/rule parity. |
| `quick_cache` | `picket-edge`, `picket-lookup` (shipped) | **Keep / monitor (#938)** | Concurrent bounded RAM cache on edge DNS and lookup hot paths. Dependabot hold on `0.7.0` pending contention benchmark for `0.8.0` (`#938`). |
| `arc-swap` | `picket-core`, `picket-edge`, `picket-lookup` (shipped) | **Keep** | Lock-free atomic pointer swaps for live bundle and configuration reloads. |
| `croner` | `picket-provider-sdk` (shipped) | **Keep** | Cron expression parsing and next-run scheduling for feed updates. |
| `jiff` | Workspace (shipped & dev) | **Keep** | Single UTC timestamp/duration library across the workspace. |
| `once_cell` | `picket-wire` (shipped) | **Monitor** | Retained only to supply `critical-section` workaround for `hickory-proto` lock initialization; drop once `hickory-proto` removes the need or `std::sync::OnceLock` suffices. |

### OS, Linux networking, CLI, logging, errors, and tooling

| Crate | Consumers / Role | Recommendation | Rationale & Trigger |
|---|---|---|---|
| `rustix` | `core`, `edge`, `edge-helper`, `edge-update`, `unifi`, `unifi-guard` (shipped) | **Reduce features (done)** | Safe Linux syscall wrappers (`fs`, `process`, `termios`, `net`, `param`). Narrowed workspace default to `["fs"]`, unified `picket-edge-update`, and enforced resolved `rustix` features in `scripts/check-updater-deps.sh`. |
| `rtnetlink`, `netlink-packet-route` | `picket-edge` (shipped) | **Keep** | Linux routing/interface and ARP/neighbor observation on edge hosts. |
| `netlink-sys`, `netlink-packet-core` | `picket-edge-helper` (shipped) | **Keep** | Netlink ipset/iptables control plane in `picket-edge-helper` (`CAP_NET_ADMIN`). |
| `notify` | `picket-edge-helper` (shipped) | **Monitor / replace (#938)** | Watches helper drop-in files via inotify; introduces `CC0-1.0` transitive. Follow-up #938 tracks replacing with direct `rustix::fs::inotify` (−6 crates). |
| `sd-notify` | `picket-edge`, `picket-edge-helper` (shipped) | **Keep** | Lightweight zero-dep systemd `READY=1` / watchdog notification. |
| `clap` | `core`, `edge`, `edge-helper`, `edge-update`, `provider-run`, `unifi-guard`, `workload` (shipped) | **Reduce features (done)** | CLI argument parsing. Narrowed workspace default to `std`, `derive`, `help`, `usage`, `error-context`; `env` enabled only on `picket-core`; unified `picket-unifi-guard`. |
| `tracing`, `tracing-subscriber` | Workspace binaries & providers (shipped) | **Reduce features (done)** | Structured diagnostic logging. Narrowed `tracing` to `["std"]`; dropped unused `tracing-subscriber/json`. |
| `anyhow`, `thiserror` | Workspace, `tools/workload`, `fuzz/*` (shipped & dev) | **Keep** | Application error context (`anyhow`) and typed library errors (`thiserror`). |
| `object` | `picket-api`, `picket-edge-update` (`package-ci` feature only) | **Consolidate (done)** | ELF section inspection used only when stamping/verifying release builds under `--features package-ci`; promoted to `[workspace.dependencies]` (`=0.41.1`, `read` + `std`) and guarded in `check-updater-deps.sh`. |
| `aws-sdk-sqs`, `aws-credential-types`, `aws-smithy-runtime-api`, `aws-smithy-types` | `picket-core` (shipped) | **Keep / monitor** | Retained deliberately (`docs/decisions/0080-sqs-on-the-aws-sdk.md`) for SigV4 canonicalisation, clock skew, and query-error wire semantics. Revisit only if AWS SDK maintenance stalls or creates blocking conflicts. |
| `aws-sigv4` | `picket-core` (dev-only) | **Keep** | Verifies SQS SigV4 signatures in the integration test fake queue. |
| `tempfile` | Workspace (dev-only) | **Keep** | Isolated temporary directories/files across unit and integration tests. |
| `stats_alloc`, `allocation-counter` | `core`, `edge`, `edge-helper`, `bundle`, `wire` (dev-only) | **Keep** | Memory-budget and peak-allocation regression tests (`[quiet]` accepted). Fixed `bytes_reallocated` double-count in `apps/picket-edge/tests/peak.rs`. |
| `libfuzzer-sys` | `fuzz/*` (10 fuzz workspaces, fuzz-only) | **Keep** | LibFuzzer harness entry point; `NCSA` license isolated to `fuzz/deny.toml`. |

### Internal SDK boundary change

- `crates/picket-provider-sdk`: split `modules` into `lookup` and `download` (`modules = ["lookup", "download"]`) so `picket-lookup`, `picket-lookup-dns`, `picket-lookup-http-json`, and `picket-edge` drop download-only helpers and transitive `hex`.

## 3. UI, Browser Extension, Go Oracle, and Python Dependencies

### `ui/package.json` (current `main`, tracked for redesign cutover in #932)

- **Runtime (15):** `react` `19.3.1`, `react-dom` `19.3.1`, `@base-ui/react` `1.9.0`, `lucide-react` `1.91.0` — **keep** across the redesign (`ui/console`). `@tanstack/react-query` `5.108.7`, `@tanstack/react-router` `1.171.0` — **revisit at cutover** (#932; expect to keep Query for async Core API/WebSocket state). `@codemirror/{commands,state,view}` (`[unmapped]` waivers), `radix-ui`, `recharts`, `sonner`, `clsx`, `tailwind-merge`, `class-variance-authority` — **remove at redesign cutover** (#932).
- **Dev & build (25):** `vite` `8.4.2`, `@vitejs/plugin-react` `6.3.1`, `typescript` `5.9.3`, `typescript-native` (`npm:typescript@7.0.2`), `eslint` `10.17.0`, `@eslint/js` `10.0.1`, `eslint-plugin-react-hooks` `7.1.1`, `@tanstack/eslint-plugin-query` `5.108.7`, `typescript-eslint` `8.75.0`, `globals` `17.15.0`, `@types/{node,react,react-dom}`, `vitest` `5.1.2`, `@vitest/coverage-v8` `5.1.2`, `jsdom` `31.3.0`, `@testing-library/{dom,jest-dom,react,user-event}`, `@hey-api/openapi-ts` `0.99.0`, `playwright-core` `1.66.0` (keep; pin consistency now verified against `scripts/ci-versions.env`); `tailwindcss` `4.3.5`, `@tailwindcss/vite` `4.3.5`, `tw-animate-css` `1.4.0` — **remove at redesign cutover** (#932).
- **npm overrides (3):** `@hey-api/json-schema-ref-parser@1.4.4 -> js-yaml ^4.3.3` and `@hey-api/shared@0.5.0 -> cross-spawn ^7.1.2, semver ^7.8.6` — **monitor** (#675, #676, #938; drop once upstream `@hey-api` bumps).

### `browser-extension/package.json` & `tools/dependency-health/package.json`

- **`browser-extension` (14 dev-only, 0 runtime):** `vite`, `typescript`, `typescript-native`, `eslint`, `@eslint/js`, `typescript-eslint`, `globals`, `@types/node`, `@types/webextension-polyfill`, `vitest`, `@vitest/coverage-v8`, `jsdom`, `@playwright/test` `1.66.0` (coupled to Playwright container image in `scripts/ci-versions.env` via Renovate), `addons-linter` `10.18.0` (Firefox AMO static checks; introduces accepted deprecated dev transitives `eslint 9.39.4` and `whatwg-encoding 3.1.1` plus `cheerio` overrides for `css-what` and `parse5*`) — **keep / monitor** overrides when `addons-linter` updates.
- **`tools/dependency-health` (1 dev-only):** `knip` `6.55.0` — **keep** (dead-code and unused-dependency analysis for JS/TS).

### Go parity oracle (`tools/urlfilter-oracle/go.mod`, test-only, never shipped)

- `github.com/AdguardTeam/urlfilter` `v0.23.4`, `github.com/AdguardTeam/golibs` `v0.35.22`, `github.com/miekg/dns` `v1.1.74` (plus indirect `c2h5oh/datasize` accepted `[quiet]` and `golang.org/x/{exp,net,sys,text}`) — **keep** as offline reference oracle for `crates/picket-rules/PARITY.md`.

### Python (`pyproject.toml` + `uv.lock`)

- `pillow` `13.0.0` (0 transitive Python dependencies) — **locked (done)** for `scripts/unifi-icons.py`. Scanned by OSV-Scanner, updated by Dependabot (`uv`), and exercised unconditionally in CI via `uv run --locked --no-build`. `CVE-2026-137940` (`PIL.ImageMath` integer divide/modulo on crafted mode-I TIFFs, `NO_FIX` in latest `13.0.0`) is unreachable because `scripts/unifi-icons.py` is an offline script that restricts `Image.open` to `formats=("JPEG", "PNG")` and never uses `ImageMath`. Drop `pyproject.toml` and `uv.lock` if `scripts/unifi-icons.py` is retired.

## 4. Toolchains, CI Tools, GitHub Actions, and Container Images

- **Toolchains:** Rust `1.100.1` (`rust-toolchain.toml`, synced with provider-run Dockerfile), Node `26.15.0` (`.node-version`), Go `1.27.5` (`tools/urlfilter-oracle/go.mod`), Zig `0.17.1` (`scripts/ci-versions.env`, SHA-256 pinned), `cargo-deb` `3.8.0` (`scripts/ci-versions.env`, cached in `packages.yml`) — **keep**; monitored daily by `dependency-health.yml`.
- **Pinned CI binaries (`scripts/install-ci-tool.sh`, SHA-256 verified, updated by Renovate except `cargo-deny`):** `cargo-machete`, `cargo-deny`, `cargo-zigbuild`, `cargo-nextest`, `cargo-llvm-cov`, `typos`, `zizmor`, `shellcheck`, `actionlint`, `osv-scanner` — **keep**; added checksum-pinned `hadolint` (`v2.16.1`), `cargo-auditable` (`v0.7.8` x86_64 + aarch64), and `uv` (`0.13.15`).
- **GitHub Actions (all commit-SHA pinned, updated by Dependabot):** `actions/checkout`, `actions/setup-node`, `actions/cache` (`/restore`, `/save`), `actions/upload-artifact`, `actions/download-artifact`, `actions/dependency-review-action`, `actions/upload-code-coverage`, `github/codeql-action/{init,analyze,upload-sarif}`, `Swatinem/rust-cache`, `dorny/paths-filter` — **keep**. Pinned remaining `ubuntu-latest` runners in `ci.yml` and `coverage.yml` to `ubuntu-26.04`.
- **Container base images (all `@sha256:` digest pinned, verified by `report.docker_digests()`):**
  - `docker.io/library/debian:13-slim@sha256:8aa5a7...` (`packaging/docker/Dockerfile`, `packaging/docker/provider-run/Dockerfile`) — **pinned (done)**, updated by Dependabot (`docker`).
  - `docker.io/library/rust:1.100.1-slim-trixie@sha256:996ea1...` (`packaging/docker/provider-run/Dockerfile`) — **pinned (done)**, synced with `rust-toolchain.toml`.
  - `docker.io/library/python:3.13-slim@sha256:168d3a...` (`packaging/docker/provider-run/compose.proxy-test.yml`) — **pinned (done)**, updated by Dependabot (`docker-compose`).
  - `mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38...` (`scripts/ci-versions.env`) and `renovate/renovate:45.32.2@sha256:4947fc...` (`scripts/renovate-image.env`) — **keep**, updated by Renovate.

## 5. Material Transitive Findings, Alternatives, and Evidence Gaps

### Transitive findings
- **Eliminated in this PR:** `tar` / `filetime` advisories (`Cargo.lock`), `brotli` / `brotli-decompressor`, `chacha20poly1305` / RustCrypto XChaCha family, `rust-embed` proc-macro tree, `publicsuffix` / `psl-types`, `prometheus-scraper`.
- **Non-blocking / tracked externally:** `bit-vec 0.9.1` (CVE-2026-68510, uncompiled optional dependency) and `picomatch` (withdrawn CVE-2026-112366) — mark `SAFE` in SonarQube Cloud (#938, #614). `NCSA` license confined to `libfuzzer-sys` via `fuzz/deny.toml`. `CC0-1.0` enters only through `notify` in `picket-edge-helper` (#938). Duplicate versions (`rand` 0.9/0.10, `tokio-tungstenite` 0.29/0.30, `windows-*` platform crates) remain tracked in root `deny.toml` `[bans].skip`.

### Alternatives considered & future ZIP guidance
- **SQS:** Considered replacing `aws-sdk-sqs` with a ~250-line `aws-lc-rs` SigV4 + JSON 1.0 client (−21 crates); kept `aws-sdk-sqs` per `docs/decisions/0080-sqs-on-the-aws-sdk.md` to avoid reintroducing manual SigV4/clock-skew/error-wire maintenance.
- **ZIP archive feeds (future guidance):** Do not add `zip` (large transitive compression/crypto tree) or `rc-zip`. If a future feed provider needs `.zip` extraction, prefer a small bounded Store+Deflate reader (~200 lines) over existing `flate2` and `crc32fast`, or evaluate `rawzip` once mature.

### Remaining evidence gaps
- **`ruzstd` throughput:** Pure-Rust zstd backup/restore throughput has not been benchmarked against C `zstd` on multi-GB real databases; trigger reassessment if backup windows become user-visible.
- **`quick_cache` 0.8.0:** Contention and allocation behaviour on edge DNS/lookup caches has not been measured yet (#938).
- **Release binary & build-time deltas:** Crate count reductions (`Cargo.lock` `438 -> 401`, `picket-core` 294, `picket-edge-helper` 92) are measured from the resolved graph; stripped release binary size and cold-build timing deltas were not re-measured locally to avoid release builds on shared hosts.
- **UI redesign cutover:** Final npm dependency counts and bundle sizes depend on wiring `ui/console` to real Core APIs in #932.
- **`fixtures/provider-workspace` Dependabot:** Still excluded due to upstream `dependabot/dependabot-core#15936`; scheduled for retest in #938.

## 6. Governance, Policies, and CI Hardening

- **Privileged binary boundaries:** `scripts/check-updater-deps.sh` enforces `apps/picket-edge-update/deny.toml` on default features and `--features package-ci` (permitting only `object` as the extra crate), verifies resolved `rustix` features via `cargo tree`, and checks `apps/picket-edge-helper/deny.toml` and `apps/picket-unifi-guard/deny.toml`.
- **Host-crate isolation (`#323`):** Added `picket-bundle`, `picket-release`, `picket-unifi`, `picket-edge-helper`, and `picket-edge-update` to root `deny.toml` `[bans].deny`.
- **Secondary Rust workspaces:** `scripts/check-deny.sh` checks `licenses` and `sources` across `tools/workload`, `fixtures/provider-workspace`, and all `fuzz/*` workspaces (`fuzz/deny.toml`). `tools/dependency-health/report.py` checks lockfile version sync across all 13 `Cargo.lock` files.
- **Containers and release SBOMs:** Pinned `@sha256:` digests on all Dockerfiles and compose files, aligned non-root `USER ${UID}:${GID}`, added `hadolint` to CI, added pinned `cargo-auditable` to `packages.yml` / `scripts/check-packages.sh`, and cached `cargo-deb`.
- **Python enforcement (`#659`):** Tightened `scripts/check-python-deps.py` for path-prefixed binaries, global `uv` options, `uv sync`/`uv run` lockfile flags, short/attached `-w` flags, YAML folded scalars, and project-scoped AST import checks.
- **Workflow and health checks (`#663`):** Hardened `renovate.yml` to parse `scripts/renovate-image.env` as validated data, scoped issue lookups to `app/github-actions`, safely reconciled duplicate bot-owned trackers without masking lookup errors or hiding incomplete-scan warnings, added `uv` and `docker_compose` to daily Dependabot monitoring, switched `cargo-machete` to `--with-metadata`, and added yanked-upgrade, crates.io owner/trusted-publishing, and `[stale-release]` checks.

## 7. Linked Issues and Follow-Ups (Ordered by Impact)

1. **#932** — Frontend UI redesign dependency consolidation checklist (retires Tailwind/Radix/CodeMirror/Recharts/Sonner/etc. on cutover).
2. **#938** — Deferred larger refactors and external housekeeping (`hickory-resolver` -> `CoreDns` `reqwest::dns::Resolve`, `quick_cache` 0.8.0 contention benchmark, `picket-edge-helper` `picket-api` decoupling & `notify` -> `rustix::fs::inotify`, hybrid `X25519 + ML-KEM-768` in `envelope.rs`, SonarQube Cloud `SAFE` markings, `SONAR_TOKEN` GitHub Environment, `#676` `semver` note, and Dependabot `fixtures/provider-workspace` retest).
3. **#614** — Lockfile/SonarQube Cloud dependency risk audit (non-UI risks closed here; UI overrides tracked in #675, #676, #932, and #938).
4. **#659** — Hardening `scripts/check-python-deps.py` (resolved in this PR).
5. **#663** — Reconciling duplicate dependency health trackers (resolved in this PR).

## 8. Standing Dependency Selection Criteria

Apply these criteria before adding a new direct dependency or promoting a transitive one (no
additional AI pipeline checks are required):

1. **Necessity and small-code threshold:** Do not add a crate or package for trivial glue, narrow format parsing, or helpers replaceable in ~100–200 lines of safe code over stdlib or existing workspace crates (for example: USTAR headers, Prometheus text test parsing, static asset embedding, simple binary protocols).
2. **Feature minimality:** Always set `default-features = false` (or the narrowest feature set) at the workspace level and enable extra features only on the member crate (or `[dev-dependencies]`) that needs them. Never use `features = ["full"]` in `[workspace.dependencies]`.
3. **Single stack per domain:** Reuse the workspace's chosen stack — `aws-lc-rs` + `rustls` for TLS and cryptography, `jiff` for UTC timestamps, `flate2` / `ruzstd` for compression, `picket-rules` for PSL/rules — rather than introducing parallel crypto, TLS, time, or parser ecosystems.
4. **Privileged binary isolation:** `picket-edge-update`, `picket-edge-helper`, and `picket-unifi-guard` must satisfy their `deny.toml` policies; any new crate or `rustix` feature entering a privileged binary requires explicit security review.
5. **Lockfile and scanner visibility:** Every dependency (Rust, npm, Go, Python `uv`, container base images, CI tools) must live in a tracked lockfile or checksum/digest-pinned file visible to Dependabot/Renovate, `cargo deny`, and OSV-Scanner.
6. **Health, licensing, and supply-chain checks:** Verify permissive OSI-approved licensing allowed in `deny.toml`, active maintenance (recent commits/releases, no deprecation or archive status, healthy maintainer ownership), zero known unfixed advisories, and acceptable transitive tree growth (review any addition adding >= 10 transitive packages or duplicating a locked major version).
7. **Pre-release discipline:** Never keep compatibility shims or legacy dependency versions for unused historical formats; replace cleanly and update tests together.
