# CI minutes

What makes CI's jobs shorter, counted as GitHub bills them: each job rounded up to a whole minute. Measured on
28 December 2026 at `bf05cd917` on GitHub's 4-CPU runners, each pair on one runner
([run](https://github.com/flow-drifter/t78022e17/actions/runs/52231360836)).

| Change | Before | After | Taken |
|---|---:|---:|---|
| `picket-rules` and `picket-bundle` at opt-level 3, half of the edge tests | 233 s | 149 s | yes; the build takes 13 s more |
| The same for a quarter of the x86-64 tests | 485, 490 s | 454, 421 s | no; the build takes 29 to 68 s more, and pull requests wait for it |
| Live-core UI tests, 2, 3 and 4 at a time | 233 s | 124, 87, 80 s | 3 |
| The x86-64 test build in two jobs, integration tests apart | 309, 363 s | 280, 340 s | no; nearly twice the minutes |
| Saved incremental build output for the x86-64 tests, download and unpacking included, small change | 299, 381 s | 277, 190 s | no |
| The same with 25 files changed | as above | 457, 407 s | no; it also takes 3.6 GB of cache |
| The same for the edge tests | | not timed | no; 2.7 GB for each commit of `main`, beside 10 GB of caches |

**Shards.** From 61 runs, the edge tests' eight shards counted as 18 minutes for 10 minutes of tests: the rest was
setup and rounding. With the shorter tests, three shards count as about 9. Eight shards of the x86-64 tests count as
34 minutes, six as 33 and twelve as 37, so eight stay.

**Cache compression.** A set of compiled libraries, 1,006 MB, on one machine with 4 threads. Unpacking doesn't get slower.

| zstd level | Size | Time to pack |
|---|---:|---:|
| 3, the default | 130 MB | 1 s |
| 12 | 115 MB | 5 s |
| 19 | 98 MB | 47 s |

## Limits

- Two runners for each x86-64 comparison, one for the edge tests. GitHub's processors differ by up to 1.6 times.
- The shard counts for other numbers of shards are calculated from the runs' times.
