# Collecting the changed keys of a large bundle

Why did core take hours to build a bundle of about 20 million names (#1727), and what fixes it?
Measured on GitHub Actions with `main` at `3a38404d` and the fix on top of it.

**Conclusion.** Every changed key was looked up in the temporary files already written. Once their
Bloom filters together passed the 4 MiB budget, each lookup evicted one filter to load another. Now
keys are not looked up when they are added, and no filter is evicted for another. The budget stays
at 4 MiB per stage. Collecting takes 1.6, 2.1 and 3.6 µs an entry at 1.8, 7.7 and 19.8 million
entries: more as the merges grow, but without a jump where the filters pass the budget. Larger
builds were not measured.

## Results

Fresh builds, unless stated. "Read" is what the process asked the kernel for; physical reads were
under 1 MiB in every run, so it all came from the page cache. Memory is the peak of the whole
process, with what the build added in brackets.

| workload | filter budget | time | collecting keys | read | temporary files | memory |
|---|---|---:|---:|---:|---:|---:|
| 7.7M entries, 4.3M names | `main`, 4 MiB | not done in 300 s | 300 s | 4.2 TiB | 26 MiB | 322 MiB (+33) |
| | `main`, 16 MiB | 50 s | 21 s | 0.6 GiB | 49 MiB | 410 MiB (+146) |
| | `main`, 64 MiB | 51, 47 s | 21, 20 s | 0.6 GiB | 49 MiB | 386, 474 MiB (+107, +169) |
| | fix, 4 MiB | 46, 42 s | 17, 16 s | 0.4 GiB | 63 MiB | 418, 424 MiB (+155, +143) |
| 19.8M entries, 13.4M names | `main`, 64 MiB | 294 s | 108 s | 2.7 GiB | 148 MiB | 547 MiB (+239) |
| | fix, 4 MiB | 238 s | 71 s | 1.3 GiB | 170 MiB | 611 MiB (+295) |
| Incremental, 6.7M entries changed in 6 feeds | `main`, 4 MiB | not done in 300 s | 301 s | 4.2 TiB | 26 MiB | 340 MiB (+26) |
| | `main`, 64 MiB | 67 s | 19 s | 0.9 GiB | 50 MiB | 476 MiB (+142) |
| | fix, 4 MiB | 67 s | 18 s | 0.8 GiB | 61 MiB | 429 MiB (+138) |
| Control: 1.8M entries, 1.1M names, filters fit | `main`, 4 MiB | 8.6, 8.0 s | 3.4, 3.2 s | 0.1 GiB | 12 MiB | 305, 288 MiB (+81, +62) |
| | fix, 4 MiB | 8.1, 8.2 s | 3.0, 3.0 s | 0.1 GiB | 15 MiB | 300, 284 MiB (+65, +96) |

- **Same output.** Every build that finished gave the same head id as its counterparts: fresh,
  incremental (50,000 names added, and the large one above) and full after a shard size change.
- **A larger budget only moves the limit.** At about 1.25 bytes a key, 4 MiB covers 3.4 million
  keys, 16 MiB 13 million and 64 MiB 54 million.
- **A full rebuild costs a little more.** It takes the keys of the last version and those of the
  feeds, so most come twice, and are now written twice before a merge drops one. At 7.7M entries it
  took 57 and 56 s with the fix, against 53 and 48 s for `main` at 64 MiB, and its temporary files
  peaked at 64 instead of 26 MiB. In the control it took 10.2 and 10.6 s, against 9.6 and 9.1 s.

## Method

- **Workload:** feeds of `||name^` lines drawn at random from one set of names, so each feed spans
  the whole key range and overlaps the others. 16 feeds of 500,000 lines from 6 million names, 40 of
  500,000 from 24 million, and 8 of 250,000 from 1.5 million. For the large incremental build, 6
  feeds went from 50,000 lines each to 1.2 million lines each, from 6 million names.
- **Build:** release profile without LTO, 16 codegen units. One process runs core and steps the build
  itself, with nothing else on the heavy lane. The fix was measured together with that of #1730,
  which does nothing here: no reference or allow bundle concerned the bundle.
- **Machine:** GitHub's `ubuntu-26.04` runner. The runs of one workload shared a runner, one after
  another, each on a new data directory. Two figures are two runs.

## Limits

- The reference mix of 114 lists was not run. Its 28.6 million entries are 1.4 times the largest
  workload here.
- The fix was measured at the 4 MiB budget only.
- Two large builds at once, and core under its packaged 1 GiB limit, were not measured.
- The memory figures vary by tens of MiB between equal runs and include the harness.
