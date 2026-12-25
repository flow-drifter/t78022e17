# One read transaction for the hits of 100 names

What does a re-rank gain when 100 names look up their hits in one read transaction, not each name in its own (#2414)?

**Conclusion.** About 28 % less time for 5 million names: 51 s instead of 72 s without stored hits, and 58 s instead of
79 s with 200,000. The ranking takes about half as long, and compiling the names a quarter less. The WAL stays as small as
before. One transaction for a whole step is no faster and let the WAL grow, so it wasn't taken.

## Results

5 million names, 4.75 million of them `auto`, `hot_max_mib` 17. Each figure is the median of three re-ranks, which
differed by at most 2.2 s.

| Stored hits | | Whole re-rank | Ranking | Compiling | Longest step |
|---:|---|---:|---:|---:|---:|
| 0 | before | 71.8 s | 19.8 s | 43.5 s | 0.28 s |
| | now | 50.9 s | 9.8 s | 32.7 s | 0.17 s |
| 200,000 | before | 79.0 s | 22.8 s | 47.8 s | 0.31 s |
| | now | 58.4 s | 12.7 s | 37.2 s | 0.20 s |

## The WAL

While another task stored a new row every 4 to 5 ms, the largest size of `core.db`'s WAL after any step of a re-rank:

| Names in a transaction | Re-ranks | Whole re-rank | Largest WAL |
|---:|---:|---:|---:|
| 1 (before) | 6 | 65 to 72 s | 3.9 to 5.3 MiB |
| 100 (now) | 3 | 50 to 53 s | 4.0 to 4.1 MiB |
| 1,000 | 2 | 52 to 53 s | 4.0 MiB |
| 10,000 to 50,000 (a whole step) | 3 | 55 to 59 s | 7.0, 7.4 and 24.1 MiB |

SQLite starts the WAL over at 4 MiB, but only once a checkpoint has copied all of it, which a reader on an older state
prevents. With one transaction for a step, the next begins almost as soon as the last one ends.

## Method

- **Workload:** feeds of 250,000 `||name^` lines, one of them always hot and the others `auto`. Each re-rank follows
  another one with the same feeds and hits, and moves nothing.
- **All ways in one binary and process,** in turns, so that they use the same files. The switch isn't in the product.
  The last row of the second table and half of its first are from an earlier run.
- **Same result:** the version id was equal, and so was every name with its part, value and tier.
- **Build:** optimised (level 2), on a shared x86-64 machine.
- **Not measured:** 50 million names.
