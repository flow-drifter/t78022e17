# fixtures/rules

Filter lists and the AdGuard parity records (`crates/picket-rules/PARITY.md`).

| File | What it is | Used by |
|---|---|---|
| `adguard-dns-sample.txt`, `easylist-sample.txt`, `hagezi-adblock-sample.txt`, `hagezi-hosts-sample.txt`, `plain-mixed.txt`, `protocol-port.txt` | Samples of real list formats | `picket-rules`' `fixtures.rs`; most also `fuzz_smoke.rs` and the reference lists in `common/mod.rs` |
| `misp-list.json`, `misp-cidr.json` | MISP warninglists (names and CIDRs) | `picket-rules` tests: `fixtures.rs`, `fuzz_smoke.rs` |
| `suricata-sample.rules` | Suricata rules in the shape of Emerging Threats Open (example names, documentation addresses) | `picket-rules` tests: `fixtures.rs`, `fuzz_smoke.rs` |
| `firehol-level1-sample.netset` | An address list | `picket-rules`' `fixtures.rs`; core's `tests/compiler/bundles.rs` |
| `browser-allow-conversion.tsv` | Allow rules and what browser lists make of them | `picket-rules`' `fixtures.rs`; core's `src/lists/render.rs` |
| `parity-corpus.txt` | The hand-written parity corpus: rules × names with their expected decisions | `picket-rules`' `parity_corpus.rs` and `urlfilter_parity.rs`; `picket-bundle`'s `parity.rs`; core's `tests/compiler/bundles.rs` |
| `urlfilter-expectations.tsv` | Decisions recorded from AdGuard's urlfilter (`tools/urlfilter-oracle`) | `picket-rules`' `parity_table.rs`; `picket-bundle`'s `parity.rs` |
| `go-regex-expectations.tsv` | Verdicts recorded from Go's regexp | `picket-rules`' `goregex_parity.rs` |
| `recorded-answers.txt`, `response-expectations.tsv` | Recorded answers and urlfilter's response-stage decisions on them | `picket-rules`' `response_parity.rs` |
| `parity-baseline.txt` | The AdGuard Home, Go and oracle module versions the tables were recorded with, and each table's SHA-256 | `picket-rules`' `parity_baseline.rs`; `tools/urlfilter-oracle/live-parity.sh` |

A regenerated table needs a new baseline (PARITY.md §8).
