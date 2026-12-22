# The warning check of a large bundle build

How much of a block bundle's build went to ending warnings that did not exist (#1730)? Nearly all
of it. Measured on GitHub Actions with `main` at `3a38404d` and the fix on top of it.

**Conclusion.** Each changed key queued one database update per reference or allow bundle and feed
that did not match it. The check now reads the bundle's open warnings first and ends only those that
no longer hold. With no open warning it writes none.

## Results

Seconds, with the warning check's share in brackets. Memory is the peak of the whole process.

| workload | build | `main` | fix |
|---|---|---:|---:|
| 40 feeds, 683,000 names, one reference bundle that matches nothing | fresh | 197, 202 (181, 185) | 15, 14 (0.4, 0.4) |
| | 50,000 names added | 16, 16 (13, 13) | 2.4, 2.4 (under 0.3) |
| | full, after a shard size change | 216, 218 (195, 198) | 18, 17 (0.6, 0.5) |
| | peak memory | 498, 503 MiB | 330, 315 MiB |
| 16 feeds, 485,000 names, 64,576 warnings | fresh, opens them all | 87 (82) | 32 (27) |
| | 50,000 names added | 6.5 (5.4) | 1.1 (under 0.3) |
| | full, 32,288 open | 87 (80) | 28 (21) |
| Control: 2 feeds, 37,000 names, no match | fresh | 1.8 (0.8) | 0.8 (under 0.3) |

- **Same output.** Each pair of builds gave the same head id and the same number of open warnings.
- **What is left is the matches.** Each one still adds or refreshes a warning in the database,
  about 0.4 ms for a new one and 0.7 ms for one already open.

## Method

- **Workload:** feeds of `||name^` lines drawn at random from one set of 750,000 names (300,000 in
  the control), all of a category whose safety check names one reference bundle. That costs the same
  as one allow bundle paired by a profile: one combination per key and feed. The reference bundle
  holds one name in no feed, or 30,000 names of the set.
- **Build:** release profile without LTO, 16 codegen units. One process runs core and steps the build
  itself, with nothing else on the heavy lane. The fix was measured together with that of #1727,
  which saves about a second here.
- **Machine:** GitHub's `ubuntu-26.04` runner; the runs of one workload shared a runner, one after
  another. Two figures are two runs. The control ran on a shared 16-thread machine.

## Limits

- The case in #1730, 19.8 million names and 114 feeds, was not run. The work saved grows with names
  times feeds, so the difference there is larger.
- The paired allow bundle itself is covered by tests, not by these timings.
