# Golden bundle files

Written by `crates/picket-bundle/tests/golden.rs` (regenerate with `PICKET_WRITE_GOLDEN_BUNDLES=1 cargo test -p picket-bundle --test integration golden::golden_files_read_identically`): a block bundle at its second version (`block-head.json`: hot, cold and IP shard bases with a hot, a cold and an IP delta, both segments, and `overrides.bin` with the head's `answers_digest` and `has_answers`) and a verdict set (`verdict-head.json`: base and delta). Every blob is under `blobs/<blake3>`. `expectations.tsv` holds the decisions recorded when the files were written, and `overrides.tsv` what `overrides.bin` held then (its allow keys, runs and patterns, the digest and `has_answers`); the test reads the files back (cold and verdict pages with `pread`) and requires the same decisions and the same overrides (build-and-test.md §4; #153 §6.6).

The format 6 block head illustrates incremental reuse, including codec 2 binary IP range deltas. Core's compiler can reuse compatible
bases from a previous head and append deltas to changed shards. Shard references and
`segment_hints` give the edge resident `ram` and temporary `scratch` costs.
The separate `overrides` entry identifies and costs the allow-only file used in a transition
layer. The verdict head's manifest identifies the page directory as `base_idx`.
