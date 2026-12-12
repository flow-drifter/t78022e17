# Regression checks for #601

Checking results alone missed the extra work that #608 removed. The old log decoder
returned the expected error after indexing the whole input. The old regex,
rewrite and glob implementations also returned the right results within
the test timeout. The checks in #640 put limits on the work itself.

## Allocation limits

[Four tests](../../apps/picket-core/tests/alloc/main.rs) measure cumulative
bytes requested by the calling thread, including reallocations. They prepare
the fixtures first and check the returned values after measuring. One separate
test binary keeps the counting allocator out of the rest of the suite.

| Operation and input | Before (bytes) | Fixed (bytes) | Limit |
|---|---:|---:|---:|
| Log decode, 65,536 one-byte lines | 2,097,088 | 32,704 | 64 KiB |
| Regex translation, 512 descending single-rune alternatives | 28,576,347 | 485,622 | 2 MiB |
| Rewrite attribution, 128 rewrites and 128 non-cancelling exceptions | 198,144 | 2,048 | 16 KiB |
| Glob mismatch, 128 double stars and 1,024 path segments | 182,298 | 47,978 | 96 KiB |

Measurements used Rust 1.100.1 and the CI profile on Linux x86-64. The same
fixtures gave identical counts in two runs on the reference
`afb52bae2732b9728bca26cc26ee46b54d103bd5` and 30 runs on the fixed snapshot
`a1233c2c44ba8a034709956f6606201fe70aa19f`. The decoder allocated the same
32,704 bytes for 1,001 and 65,536 lines on the fixed snapshot.

The limits leave headroom for library and compiler changes while staying
below the earlier measurements. They apply to these inputs only. A change
that adds CPU work without allocating can still pass.

## Other checks

- **Rewrite work.** In [the scan](../../crates/picket-rules/src/badfilter.rs),
  16 rewrites and 16 non-cancelling exceptions share a key across two feeds.
  With a budget of 128 the reference reported 64 units and finished. The
  fixed scan stops at 128 and reports 16 unproven exceptions. At 4,096 both
  finish with no cancellations.
- **Demo lint.** With Node 26.13.1, the typed `no-floating-promises` rule
  with `ignoreVoid: false` reported the old demo middleware chain and passed
  after the rejection handler was added. The default accepted both. Applying
  the stricter rule outside the demo produced 319 unrelated reports.
- **Pending updates.** The previous length check allowed a short request ID
  containing a control character. Replaying the updater regression fixture
  through the new assertion failed on the reference and passed on the fixed
  snapshot. A valid ID passed on both. The [corpus](../../fuzz/update/corpus/pending/control-character)
  now includes this case so the existing fuzz job replays it before mutation.

## Validation and cost

The four new Rust allocation tests failed on the reference at the counts
above. The rewrite budget test failed on the missing cap. The demo lint
flagged just the old middleware chain, and the committed seed tripped the
new updater assertion. All seven checks passed on the fixed code.

On a native GitHub Actions ARM64 runner, both runs of the allocation tests
gave exactly the fixed byte counts above. A cold build took 2m45s. Core's
tests normally run on x86-64, so the ARM64 run was a one-off validation.

With dependencies built, compiling and linking the extra test binary took
0.78s on local x86-64 and 3.93s on hosted ARM64. The four tests together
ran in 0.01s or less on each. The additional x86-64 binary compressed to
29.3 MiB with zstd level 3. The existing test shards each fetch the archive.
Full UI lint took 35.9s before and 35.5s after in one local pair, too close
to claim a speed change. The checks add no CI jobs or extra fuzzing time
budget.

## Repeating the checks

Run the Rust checks from the repository root. The normal UI lint and the
update workspace's existing fuzz job cover the other two cases.

```sh
cargo test --locked --profile ci -p picket-core --test alloc -- --nocapture --test-threads 1
cargo test --locked --profile ci -p picket-rules --lib the_scan_charges_for_rewrite_comparisons
(cd ui && npm run lint)
```
