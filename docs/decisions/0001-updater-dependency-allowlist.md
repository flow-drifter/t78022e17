# 0001: The updater's dependency allowlist is a scoped cargo-deny check

Issue: #150 (with the file move from #163).

## Context

`picket-edge-update` runs as root. Its dependencies support JSON, release verification and
filesystem operations. DNS, Internet transport, TLS and async code are excluded. CI enforced this with
`scripts/check-updater-deps.sh`, a POSIX shell script that read a JSON allowlist with `sed` and
compared it with the text output of `cargo tree -p picket-edge-update -e normal --target all`.
Parsing both formats by hand was fragile, and a violation named only the crate, not the chain
that pulled it in.

## Options

1. Keep the shell script.
2. cargo-deny's `bans` check scoped to the updater, with an updater-specific config whose
   `allow` list names every permitted crate. cargo-deny is already pinned (0.22.3) for the
   workspace-wide `deny` CI job.
3. A small development-only Rust checker over `cargo metadata`, which could keep separate
   policies for normal and build dependencies.

## Decision

Option 2. The policy is `apps/picket-edge-update/deny.toml`, next to the crate it governs.
Its `[bans] allow` list has one `{ crate, reason }` entry per crate.
`scripts/check-updater-deps.sh` is still the entry point. It runs
`cargo deny --manifest-path apps/picket-edge-update/Cargo.toml --config apps/picket-edge-update/deny.toml --locked check bans`.

- **Graph.** No `targets` are set, so every target is checked, as `--target all` did.
  `exclude-dev = true` leaves out dev-dependencies (picket-api, minisign, tempfile).
- **Build dependencies are checked too.** The old script checked only normal dependencies.
  Build-only crates also need an allowlist entry and a reason.
- **Release verification (#682).** The [edge release manifest](../edge-release.md) uses BLAKE3
  to match the blob IDs in core. The updater links the small `picket-release` library. The
  allowlist covers the hash implementation, CPU feature detection and the build tools
  BLAKE3 uses to compile optimized code. The signing program runs only during packaging.
- **Streaming updates (#683).** The updater accepts a local Unix socket using the
  standard library. It uses the filesystem feature of `rustix` for safe free-space
  checks on the open destination. Archive and gzip dependencies have been removed.
- **Missing or empty policy.** cargo-deny allows every crate when the `allow` list is empty or
  missing. The wrapper therefore fails when the file is missing or its `[bans] allow` list has no
  entry naming a crate. It reads the list as parsed TOML (Python 3.11+'s `tomllib`; the CI
  runner's `python3`), so a list whose entries are all commented out counts as the empty array
  it is. `scripts/test_check_updater_deps.py` covers the checked-in, empty, commented-out and
  missing lists; the `cargo deny` job runs it.
- **Scope of this config.** Duplicates and wildcards are set to `allow` here, because the root
  `deny.toml` (advisories, licences, duplicates, sources over the whole workspace) still covers
  them.
- **CI.** The check runs in the `cargo deny` job, where the pinned cargo-deny is installed. It is
  no longer in the Rust job. It runs even when the workspace-wide check fails, so an unrelated
  advisory can't hide its result. The job's path filter includes the policy file and the wrapper,
  as well as every `Cargo.toml` and `Cargo.lock`.

## Consequences

- A new dependency of the updater fails CI with cargo-deny's inclusion graph. To fix it, remove
  the dependency, or add an `allow` entry with a reason.
- Changing the allowlist means editing TOML that cargo-deny validates, not a line format that a
  `sed` expression has to match.
- Contributors running the check locally need cargo-deny (`scripts/install-ci-tool.sh cargo-deny`,
  or `cargo install cargo-deny --version 0.22.3 --locked`).
