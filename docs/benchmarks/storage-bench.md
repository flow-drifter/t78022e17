# Feed storage layouts

How core should store feed entries, their history and the compiler's key set, measured with
`tools/storage-bench`. Decision record [0003](../decisions/0003-feed-storage.md) chose the
`segments-z` layout from these results and has the other tables: bytes per entry, times per phase,
memory, other writers, reads, interruption and the sensitivity runs. The harness was retired once
the decision was settled (#448).

**Raw data.** The harness, every run, the tables with ranges and the machine records are in git
history at `15fde24e4ca3fa240399a6d4ca4b426e0e4cbd16`, under `tools/storage-bench/`. Its README
describes the layouts, workloads, phases and limits.

## Layout comparison

Medians of one to three runs a cell on a shared machine (4 CPUs, 15 GiB, ext4 on a virtual disk).
Sizes don't depend on the machine's load; times do. Every layout gave the same bundle heads, entry
ids and query answers.

- **Size.** `segments-z` is 0.82–1.12× the source text at every scale; the old schema
  (`sql-current`) is 17–23×.
- **Writes.** Over a whole run `segments-z` writes 110–1,343 MiB. The compacted SQL layouts write
  688 MiB to 77.5 GiB, an upper bound set by their loader.
- **Reads.** The SQL layouts explain a name or browse a page faster, but `segments-z` stays within
  a few milliseconds.

† `sql-current` on `scale-150` ran the import and the first build only.

### Store after the import and first build (MiB, and × the sources)

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 536.7 (22.60×) | 909.2 (17.39×) | 2 286.9 (21.85×) | 5 820.3 (22.87×) † |
| `sql-compact` | 117.3 (4.94×) | 225.3 (4.31×) | 556.0 (5.31×) | 1 444.8 (5.68×) |
| `sql-gen` | 117.3 (4.94×) | 225.2 (4.31×) | 556.0 (5.31×) | 1 444.5 (5.68×) |
| `snapshots` | 39.8 (1.68×) | 66.0 (1.26×) | 166.3 (1.59×) | 438.4 (1.72×) |
| `segments` | 39.8 (1.68×) | 66.0 (1.26×) | 166.3 (1.59×) | 438.4 (1.72×) |
| `segments-z` | 26.1 (1.10×) | 42.8 (0.82×) | 107.5 (1.03×) | 284.0 (1.12×) |

### Bytes written over the whole run (MiB)

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 28 133 | 77 232 | 163 057 | – |
| `sql-compact` | 688 | 5 233 | 18 376 | 77 547 |
| `sql-gen` | 810 | 5 213 | 19 204 | 75 681 |
| `snapshots` | 214 | 400 | 952 | 2 318 |
| `segments` | 185 | 367 | 864 | 2 071 |
| `segments-z` | 110 | 218 | 573 | 1 343 |

### Largest disk use at any moment (MiB)

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 1 056 | 1 727 | 3 803 | – |
| `sql-compact` | 306 | 589 | 1 162 | 2 832 |
| `sql-gen` | 306 | 589 | 1 106 | 2 622 |
| `snapshots` | 219 | 429 | 884 | 2 131 |
| `segments` | 127 | 297 | 531 | 1 161 |
| `segments-z` | 85 | 203 | 366 | 796 |

### Whole run, queries included (s)

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 424 | 1 188 | 2 671 | – |
| `sql-compact` | 79 | 281 | 869 | 2 127 |
| `sql-gen` | 70 | 252 | 931 | 1 731 |
| `snapshots` | 32 | 57 | 206 | 543 |
| `segments` | 31 | 50 | 159 | 416 |
| `segments-z` | 37 | 63 | 204 | 491 |

### Extra disk while the updates run (MiB)

The largest total sampled during an update phase, over the total before it.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 29 | 205 | 191 | – |
| `sql-compact` | 152 | 266 | 279 | 314 |
| `sql-gen` | 152 | 266 | 279 | 314 |
| `snapshots` | 89 | 181 | 305 | 660 |
| `segments` | 49 | 132 | 134 | 143 |
| `segments-z` | 37 | 98 | 99 | 105 |

### Extra disk while the full rebuild runs (MiB)

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 303 | 392 | 888 | – |
| `sql-compact` | 103 | 143 | 315 | 782 |
| `sql-gen` | 78 | 108 | 225 | 572 |
| `snapshots` | 19 | 28 | 61 | 153 |
| `segments` | 19 | 28 | 61 | 153 |
| `segments-z` | 14 | 22 | 48 | 121 |

## Core's shipped storage

The `core` layout drives `picket-core`'s own store. It was measured at product commit `8f60b8a9` on
another machine (Intel Xeon Platinum 8573C, four-core quota, 16 GiB limit). Values are upper medians
[min–max], historical layout → `core`:

| case | historical layout | repeats old → core | steady MiB | ending MiB | peak MiB | writes MiB | build s | RSS MiB |
|---|---|---|---|---|---|---|---|---|
| hagezi | segments-z | 3 → 3 | 46.50 [46.49–46.50] → 47.06 | 59.64 → 75.21 | 84.97 [84.89–85.04] → 219.02 [209.72–219.02] | 110.47 [110.21–111.60] → 132.11 [131.55–132.33] | 8.89 [7.53–10.18] → 36.84 [36.01–39.60] | 87.78 [86.12–93.73] → 86.01 [85.75–86.14] |
| scale-10 | sql-current | 2 → 3 | 1220.78 → 102.86 [102.85–102.86] | 1292.48 [1292.47–1292.48] → 157.42 [157.41–157.45] | 1726.89 [1726.69–1726.89] → 370.02 [368.81–370.14] | 77469.66 [76994.69–77469.66] → 561.11 [547.65–580.84] | 722.88 [640.33–722.88] → 735.09 [714.02–784.40] | 96.71 [96.66–96.71] → 98.47 [98.38–98.62] |
| scale-10 | segments-z | 3 → 3 | 96.87 → 102.86 [102.85–102.86] | 117.35 → 157.42 [157.41–157.45] | 203.15 [203.12–203.72] → 370.02 [368.81–370.14] | 217.79 [217.72–218.20] → 561.11 [547.65–580.84] | 24.98 [24.09–25.44] → 735.09 [714.02–784.40] | 106.76 [102.32–115.77] → 98.47 [98.38–98.62] |
| scale-50 | segments-z | 2 → 2 | 240.87 [240.86–240.87] → 252.06 | 301.36 → 346.40 [346.39–346.40] | 366.16 [365.92–366.16] → 846.28 [845.61–846.28] | 576.60 [570.36–576.60] → 2045.11 [2044.80–2045.11] | 109.78 [93.12–109.78] → 3671.84 [3664.35–3671.84] | 177.24 [172.98–177.24] → 185.56 [183.32–185.56] |

This isn't an isolated before and after: the formats, retention defaults, compile model and machine
all differ. `core` keeps up to three downloads a feed and stages builds in SQLite, which raises its
ending and peak disk.

**Incremental builds scaled badly with the number of feeds.** At 150 feeds the first incremental
build took 2,858.84 s, against 37.080 s for `segments-z`. The run was stopped during the second one,
so `scale-150` has no complete `core` result. At 10 feeds the second incremental build took 620 s,
against 205 s for `sql-current`. #28 tracked the fix, which landed in #46. The matrix wasn't rerun
afterwards (#27).
