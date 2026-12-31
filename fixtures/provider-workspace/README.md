# Composing a provider build

This directory is a separate Cargo workspace with its own lockfile. Its relative path
dependencies resolve against one enclosing Picket revision. In a downstream repository,
pin Picket as a Git submodule at the chosen commit and point all Picket dependencies at
that checkout. Use its toolchain and dependency policies. Set `overflow-checks = true`
and `panic = "unwind"` in the consumer's release profile. Cargo uses the root workspace
profile for the entire binary.

The reference module crates depend only on `picket-provider-sdk` and test against its
`testkit` ([the SDK's README](../../crates/picket-provider-sdk/README.md)). The core and
edge binary crates register the modules and call the same CLI entry points as the bundled
binaries; the runner crate registers them in a `picket-provider-run` that runs one module on its
own ([its README](../../apps/picket-provider-run/README.md)). From the checkout root, run `scripts/check-provider-workspace.sh` to verify
the lockfile, shared interface versions, SDK-only reference dependency graphs, release
profile, standalone module tests and both applications.

The checkout's package script builds UI assets before compiling the consumer and uses
the pinned helper and updater. From the checkout root on the package build host, run

```sh
export PICKET_CONSUMER_MANIFEST="$PWD/fixtures/provider-workspace/Cargo.toml"
export PICKET_DOWNLOAD_IDS='alphamountain_threat_1000 emerging_threats example_list github gitlab http misp'
export PICKET_LOOKUP_IDS='dns example_lookup http_json'
scripts/check-packages.sh assemble
scripts/check-packages.sh contents
```

The contents stage starts the packaged core, fetches its UI and checks the two catalogue
endpoints against those IDs. The updater retains its own dependency allowlist.

`scripts/check-provider-workspace.sh` builds this workspace (CI's `provider` check, when a change
reaches its path dependencies).
