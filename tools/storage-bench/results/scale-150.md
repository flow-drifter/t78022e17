## Workload `scale-150`

150 generated feeds, 12255887 lines in revision 0 (1 000 to 2 000 000 per feed), adblock, hosts and plain syntaxes, IP lists, one aggregate-mode feed in ten, four bundles over overlapping subsets

Sources of the first revision: 254.53 MiB. Results: 5.

Verified: all 5 results give the same head ids for every build, the same entry digests (ids, identities, lines, first-seen and dropped times, raw text) after the import, after the last revision and after retention, the same explanation, browse, search and export answers, and the same per-run and per-build counts.

### Disk (MiB)

`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what staging left behind. `× input` is `store` over the first revision's sources.

| layout | store after import + build | × input | sources | artifacts | scratch left | store at the end | peak: import | peak: fresh build | peak: updates | peak: incr. builds | peak: full build |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 1444.8 | 5.68 | 254.8 | 201.2 | 0.0 | 1512.7 | 1526 | 2245 | 2295 | 2288 | 2832 |
| `sql-gen` | 1444.5 | 5.68 | 254.8 | 201.2 | 0.0 | 1522.1 | 1527 | 1989 | 2295 | 2290 | 2622 |
| `snapshots` | 438.4 | 1.72 | 254.8 | 201.2 | 0.0 | 598.7 | 659 | 898 | 2031 | 1978 | 2131 |
| `segments` | 438.4 | 1.72 | 254.8 | 201.2 | 0.0 | 445.0 | 659 | 898 | 1080 | 1008 | 1161 |
| `segments-z` | 284.0 | 1.12 | 87.1 | 201.2 | 0.0 | 288.5 | 410 | 576 | 726 | 675 | 796 |

### Elapsed (s)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 425.0 | 438.7 | 0.0 | 211.8 | 60.6 | 101.0 | 322.1 | 140.2 | 38.1 | 275.3 | 18.6 | 0.2 |
| `sql-gen` | 407.9 | 309.9 | 0.0 | 209.6 | 55.0 | 82.3 | 184.2 | 117.6 | 30.8 | 216.4 | 19.7 | 2.0 |
| `snapshots` | 51.4 | 100.6 | 0.5 | 66.9 | 66.2 | 13.4 | 52.1 | 28.3 | 53.8 | 54.8 | 5.7 | 0.3 |
| `segments` | 44.4 | 102.6 | 0.4 | 48.4 | 29.6 | 9.9 | 37.3 | 23.7 | 28.7 | 38.9 | 0.2 | 8.3 |
| `segments-z` | 54.8 | 84.5 | 0.2 | 58.7 | 37.1 | 20.9 | 49.0 | 29.7 | 30.2 | 45.5 | 3.6 | 23.0 |

### Bytes written to storage (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 55674 | 5285 | 0 | 1870 | 859 | 3696 | 1178 | 582 | 510 | 4833 | 3047 | 13 |
| `sql-gen` | 55599 | 4020 | 0 | 1611 | 754 | 3710 | 1124 | 343 | 327 | 4622 | 3070 | 501 |
| `snapshots` | 589 | 365 | 0 | 594 | 53 | 165 | 50 | 278 | 45 | 171 | 6 | 0 |
| `segments` | 587 | 366 | 0 | 281 | 42 | 100 | 47 | 124 | 38 | 167 | 1 | 318 |
| `segments-z` | 330 | 296 | 0 | 116 | 44 | 46 | 47 | 54 | 38 | 137 | 2 | 232 |

### Peak resident memory (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 55 | 646 | 126 | 126 | 654 | 103 | 662 | 108 | 653 | 653 | 140 | 140 |
| `sql-gen` | 55 | 666 | 164 | 164 | 673 | 157 | 673 | 158 | 674 | 685 | 153 | 153 |
| `snapshots` | 94 | 619 | 111 | 117 | 628 | 139 | 670 | 121 | 616 | 631 | 142 | 142 |
| `segments` | 95 | 617 | 111 | 117 | 618 | 133 | 669 | 125 | 619 | 631 | 142 | 142 |
| `segments-z` | 95 | 618 | 104 | 116 | 621 | 133 | 666 | 157 | 621 | 635 | 146 | 146 |

### Build time without the shared special-rule compile (s)

Every build compiles the bundles' pattern, address and rich rules again with the same code on the same rules in every layout; this is the build's elapsed time less that part.

| layout | build-fresh | build-1 | build-2 | build-3 | build-full |
|---|---|---|---|---|---|
| `sql-compact` | 423.0 | 41.1 | 295.4 | 12.2 | 267.8 |
| `sql-gen` | 291.9 | 37.4 | 168.1 | 10.1 | 207.5 |
| `snapshots` | 74.8 | 40.0 | 27.0 | 27.7 | 45.1 |
| `segments` | 75.9 | 8.5 | 16.4 | 7.7 | 32.6 |
| `segments-z` | 64.9 | 14.2 | 27.4 | 10.1 | 38.7 |

### Durable-database contention (ms)

The longest write transaction of the layout on its durable database, and the commit latency of a second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).

| layout | ingest: longest txn | probe p99 | probe worst | full builds: longest txn | probe p99 | probe worst | incr. builds: longest txn | probe p99 | probe worst |
|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 2274 | 1134 | 6385 | 11831 | 21 | 11324 | 4519 | 34 | 3569 |
| `sql-gen` | 2918 | 1134 | 6386 | 432 | 1350 | 13158 | 2475 | 41 | 1940 |
| `snapshots` | 48 | 33 | 308 | 12 | 22 | 179 | 12 | 17 | 169 |
| `segments` | 134 | 34 | 255 | 4 | 26 | 276 | 6 | 40 | 387 |
| `segments-z` | 32 | 24 | 131 | 12 | 24 | 257 | 8 | 36 | 274 |

### Query latency (ms, median / p99 of the samples)

| layout | explain name (head) | explain name (first version) | explain name, first pass | explain address | browse page of 100 | search (100 hits or scan) | export a feed |
|---|---|---|---|---|---|---|---|
| `sql-compact` | 0.49 / 1.42 | 0.63 / 1.14 | 0.49 / 0.71 | 0.52 / 1.16 | 0.16 / 0.32 | 0.72 / 718.80 | 659.73 / 7986.02 |
| `sql-gen` | 0.62 / 4.80 | 0.48 / 4.63 | 0.61 / 4.45 | 0.63 / 0.71 | 0.12 / 0.42 | 0.71 / 681.26 | 793.99 / 9653.22 |
| `snapshots` | 1.10 / 5.25 | 1.04 / 5.69 | 1.01 / 5.23 | 3.72 / 9.15 | 1.02 / 5.77 | 1.11 / 725.44 | 1.35 / 1247.17 |
| `segments` | 1.17 / 2.02 | 1.17 / 1.96 | 1.22 / 8.15 | 3.60 / 6.37 | 1.05 / 1.78 | 1.10 / 651.57 | 1.33 / 1595.44 |
| `segments-z` | 1.84 / 6.77 | 1.75 / 6.21 | 1.90 / 10.50 | 4.42 / 7.49 | 6.25 / 9.74 | 1.68 / 798.68 | 1.88 / 1547.95 |

