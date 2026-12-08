# Fixtures

Test data shared across crates. Each directory's README says what its files are and how they were
made.

| Entry | What it is for | Used by |
|---|---|---|
| `bundles/` | Golden bundle files: a block bundle at its second version and a verdict set, with the decisions recorded when they were written | `crates/picket-bundle/tests/golden.rs` |
| `cron/` | Next run times of cron patterns recorded from croner 4, which `picket-lookup`'s own cron grammar must keep | `crates/picket-lookup/src/selftest.rs` (its golden test) |
| `provider-workspace/` | A downstream Cargo workspace building core and edge with reference download and lookup providers, as an independent author would | `scripts/check-provider-workspace.sh` (CI's `provider` check) |
| `rules/` | Filter lists, the AdGuard parity corpus and baseline, and recorded oracle tables | `picket-rules`'s parity and fixture tests, `picket-bundle`'s parity test, core's bundle tests and browser lists (see `rules/README.md`) |
| `unifi/` | Synthetic and reconstructed UniFi iptables/ip6tables layouts and `ip -j addr` output | `picket-edge-helper`'s layout tests (`tests/fixtures.rs`, `src/iptables/layout.rs`) and `picket-edge`'s `tests/helperkit` |
| `wire/` | Recorded DNS exchanges and client queries | `picket-wire`'s pipeline tests (`src/tests/fixtures.rs`) and allocation budgets (`tests/alloc_budget.rs`) |
| `mountinfo-visibility.txt` | `/proc/<pid>/mountinfo` visibility vectors, so both readers of the mount tree agree on overmounts | `picket-edge-update`'s `hostinfo`, `picket-edge`'s `storage`, and `tools/plan153`'s bundle measurement |
