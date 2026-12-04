# Summary across workloads

Medians of each workload's repeats. Runs per cell:

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 3 | 2 | 1 | 1 † |
| `sql-compact` | 3 | 3 | 2 | 1 |
| `sql-gen` | 3 | 3 | 2 | 1 |
| `snapshots` | 3 | 3 | 2 | 1 |
| `segments` | 3 | 3 | 2 | 1 |
| `segments-z` | 3 | 3 | 2 | 1 |

† `sql-current` on `scale-150`: the import and the first build only (`first-build-only/`). Cells marked † cover those phases; cells that need a later phase are empty. The run's entry digests after the import, its per-run counts and the head ids and key counts of its first builds are the same as the complete runs' of the workload.

| workload | feeds | entries after the import | sources (MiB) |
|---|---|---|---|
| `hagezi` | 2 | 1 154 184 | 23.7 |
| `scale-10` | 10 | 1 745 687 | 52.3 |
| `scale-50` | 50 | 4 395 001 | 104.7 |
| `scale-150` | 150 | 11 790 551 | 254.5 |

### Store after the import and first build (MiB, and × the sources)

The layout's own data: database and log, or segment and key-set files. Kept sources, published artifacts and leftover scratch are separate (next table).

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 536.7 (22.60×) | 909.2 (17.39×) | 2 286.9 (21.85×) | 5 820.3 (22.87×) † |
| `sql-compact` | 117.3 (4.94×) | 225.3 (4.31×) | 556.0 (5.31×) | 1 444.8 (5.68×) |
| `sql-gen` | 117.3 (4.94×) | 225.2 (4.31×) | 556.0 (5.31×) | 1 444.5 (5.68×) |
| `snapshots` | 39.8 (1.68×) | 66.0 (1.26×) | 166.3 (1.59×) | 438.4 (1.72×) |
| `segments` | 39.8 (1.68×) | 66.0 (1.26×) | 166.3 (1.59×) | 438.4 (1.72×) |
| `segments-z` | 26.1 (1.10×) | 42.8 (0.82×) | 107.5 (1.03×) | 284.0 (1.12×) |

### Kept sources / scratch left behind / published artifacts at the same point (MiB)

The benchmark keeps one download per feed, the newest applied one (gzip in `segments-z`). Core keeps every download a retained run names for 72 hours, so the first figure is a lower bound for core in every layout.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 23.8 / 174.7 / 12.9 | 52.3 / 220.9 / 38.4 | 104.8 / 239.7 / 98.9 | 254.8 / 312.2 / 201.2 † |
| `sql-compact` | 23.8 / 0.0 / 12.9 | 52.3 / 0.0 / 38.4 | 104.8 / 0.0 / 98.9 | 254.8 / 0.0 / 201.2 |
| `sql-gen` | 23.8 / 0.0 / 12.9 | 52.3 / 0.0 / 38.4 | 104.8 / 0.0 / 98.9 | 254.8 / 0.0 / 201.2 |
| `snapshots` | 23.8 / 0.0 / 12.9 | 52.3 / 0.0 / 38.4 | 104.8 / 0.0 / 98.9 | 254.8 / 0.0 / 201.2 |
| `segments` | 23.8 / 0.0 / 12.9 | 52.3 / 0.0 / 38.4 | 104.8 / 0.0 / 98.9 | 254.8 / 0.0 / 201.2 |
| `segments-z` | 7.5 / 0.0 / 12.9 | 15.7 / 0.0 / 38.4 | 34.4 / 0.0 / 98.9 | 87.1 / 0.0 / 201.2 |

### Bytes per entry after the import, before any build

Database and log, or segment files, over the entries imported.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 355 | 289 | 310 | 320 † |
| `sql-compact` | 78 | 77 | 79 | 84 |
| `sql-gen` | 78 | 77 | 79 | 84 |
| `snapshots` | 26 | 24 | 26 | 28 |
| `segments` | 26 | 24 | 26 | 28 |
| `segments-z` | 18 | 18 | 19 | 20 |

### Largest disk use at any moment of the run (MiB)

Everything under the store directory, published artifacts and scratch included.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 1 056 | 1 727 | 3 803 | – |
| `sql-compact` | 306 | 589 | 1 162 | 2 832 |
| `sql-gen` | 306 | 589 | 1 106 | 2 622 |
| `snapshots` | 219 | 429 | 884 | 2 131 |
| `segments` | 127 | 297 | 531 | 1 161 |
| `segments-z` | 85 | 203 | 366 | 796 |

### Bytes written to storage over the whole run (MiB)

The SQL layouts' figures are upper bounds: `sql-compact` and `sql-gen` insert rows in file order, 50 000 per commit (`chunk-500k.md` has the same run with 500 000), and the replica of the current schema follows core's step sizes under a bounded log.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 28 133 | 77 232 | 163 057 | – |
| `sql-compact` | 688 | 5 233 | 18 376 | 77 547 |
| `sql-gen` | 810 | 5 213 | 19 204 | 75 681 |
| `snapshots` | 214 | 400 | 952 | 2 318 |
| `segments` | 185 | 367 | 864 | 2 071 |
| `segments-z` | 110 | 218 | 573 | 1 343 |

### At the end of the run: store / everything (MiB)

After three revisions, six builds, retention to two versions and maintenance. Everything adds the kept sources, the published artifacts of the retained versions and whatever scratch is left.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 538.9 / 764.2 | 962.3 / 1 292.5 | 2 365.7 / 2 867.1 | – |
| `sql-compact` | 118.1 / 167.9 | 240.4 / 349.7 | 585.4 / 847.0 | 1 512.7 / 2 089.0 |
| `sql-gen` | 119.4 / 169.1 | 247.1 / 356.4 | 583.1 / 844.7 | 1 522.1 / 2 098.4 |
| `snapshots` | 39.9 / 89.6 | 72.1 / 183.9 | 213.1 / 510.1 | 598.7 / 1 287.0 |
| `segments` | 39.9 / 89.6 | 69.0 / 178.3 | 170.2 / 431.8 | 445.0 / 1 021.3 |
| `segments-z` | 26.2 / 59.6 | 44.7 / 117.3 | 110.1 / 301.4 | 288.5 / 697.0 |

### Extra disk while the three updates run (MiB)

The largest sampled total during an update phase, over the total before that phase: every feed of the workload is updated in turn, so this is the transient of the largest feed plus what the phase added.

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

### Import: elapsed / written

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 36.6 s / 1 304 MiB | 114.6 s / 7 120 MiB | 309.0 s / 21 322 MiB | 882.8 s / 82 790 MiB † |
| `sql-compact` | 9.7 s / 313 MiB | 28.0 s / 2 076 MiB | 117.2 s / 11 499 MiB | 425.0 s / 55 674 MiB |
| `sql-gen` | 10.5 s / 310 MiB | 30.4 s / 2 087 MiB | 160.5 s / 11 872 MiB | 407.9 s / 55 599 MiB |
| `snapshots` | 3.2 s / 53 MiB | 5.3 s / 93 MiB | 20.6 s / 219 MiB | 51.4 s / 589 MiB |
| `segments` | 3.2 s / 53 MiB | 6.1 s / 93 MiB | 17.6 s / 218 MiB | 44.4 s / 587 MiB |
| `segments-z` | 5.1 s / 29 MiB | 9.5 s / 47 MiB | 25.0 s / 120 MiB | 54.8 s / 330 MiB |

### First build: elapsed / written

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 137.7 s / 12 641 MiB | 341.0 s / 39 949 MiB | 787.4 s / 85 051 MiB | 1 318.1 s / 169 201 MiB † |
| `sql-compact` | 20.6 s / 82 MiB | 68.5 s / 336 MiB | 222.5 s / 980 MiB | 438.7 s / 5 285 MiB |
| `sql-gen` | 10.9 s / 82 MiB | 45.8 s / 255 MiB | 209.1 s / 840 MiB | 309.9 s / 4 020 MiB |
| `snapshots` | 3.7 s / 26 MiB | 7.6 s / 69 MiB | 40.6 s / 174 MiB | 100.6 s / 365 MiB |
| `segments` | 3.4 s / 26 MiB | 9.3 s / 70 MiB | 36.0 s / 173 MiB | 102.6 s / 366 MiB |
| `segments-z` | 4.5 s / 21 MiB | 10.1 s / 57 MiB | 40.9 s / 146 MiB | 84.5 s / 296 MiB |

### Small update: ingest of revision 1: elapsed / written

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 42.1 s / 354 MiB | 111.9 s / 655 MiB | 193.0 s / 2 162 MiB | – |
| `sql-compact` | 8.7 s / 77 MiB | 30.1 s / 189 MiB | 91.1 s / 578 MiB | 211.8 s / 1 870 MiB |
| `sql-gen` | 10.4 s / 78 MiB | 32.3 s / 190 MiB | 118.2 s / 849 MiB | 209.6 s / 1 611 MiB |
| `snapshots` | 4.0 s / 53 MiB | 5.7 s / 93 MiB | 20.9 s / 219 MiB | 66.9 s / 594 MiB |
| `segments` | 3.5 s / 25 MiB | 6.1 s / 55 MiB | 15.8 s / 114 MiB | 48.4 s / 281 MiB |
| `segments-z` | 4.8 s / 10 MiB | 8.2 s / 19 MiB | 22.9 s / 45 MiB | 58.7 s / 116 MiB |

### Incremental build after it: elapsed / written

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 1.1 s / 90 MiB | 16.0 s / 555 MiB | 51.6 s / 1 390 MiB | – |
| `sql-compact` | 0.6 s / 27 MiB | 4.6 s / 146 MiB | 23.0 s / 352 MiB | 60.6 s / 859 MiB |
| `sql-gen` | 0.6 s / 27 MiB | 6.1 s / 146 MiB | 34.2 s / 403 MiB | 55.0 s / 754 MiB |
| `snapshots` | 1.9 s / 1 MiB | 4.2 s / 8 MiB | 25.5 s / 31 MiB | 66.2 s / 53 MiB |
| `segments` | 0.1 s / 0 MiB | 2.2 s / 7 MiB | 11.0 s / 27 MiB | 29.6 s / 42 MiB |
| `segments-z` | 0.4 s / 0 MiB | 3.1 s / 8 MiB | 14.6 s / 28 MiB | 37.1 s / 44 MiB |

### Large churn: ingest of revision 2: elapsed / written

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 35.0 s / 239 MiB | 140.1 s / 5 085 MiB | 153.4 s / 6 252 MiB | – |
| `sql-compact` | 9.6 s / 42 MiB | 32.8 s / 1 463 MiB | 50.7 s / 2 085 MiB | 101.0 s / 3 696 MiB |
| `sql-gen` | 9.3 s / 42 MiB | 35.0 s / 1 454 MiB | 80.7 s / 2 037 MiB | 82.3 s / 3 710 MiB |
| `snapshots` | 3.7 s / 53 MiB | 6.7 s / 87 MiB | 8.6 s / 100 MiB | 13.4 s / 165 MiB |
| `segments` | 4.1 s / 25 MiB | 5.5 s / 58 MiB | 6.0 s / 65 MiB | 9.9 s / 100 MiB |
| `segments-z` | 5.0 s / 9 MiB | 7.7 s / 23 MiB | 12.1 s / 27 MiB | 20.9 s / 46 MiB |

### Incremental build after the large churn: elapsed / written

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 0.4 s / 37 MiB | 162.5 s / 2 603 MiB | 338.8 s / 4 770 MiB | – |
| `sql-compact` | 0.2 s / 10 MiB | 55.5 s / 225 MiB | 115.2 s / 520 MiB | 322.1 s / 1 178 MiB |
| `sql-gen` | 0.2 s / 10 MiB | 55.7 s / 210 MiB | 133.8 s / 535 MiB | 184.2 s / 1 124 MiB |
| `snapshots` | 1.9 s / 1 MiB | 6.1 s / 11 MiB | 19.8 s / 30 MiB | 52.1 s / 50 MiB |
| `segments` | 0.1 s / 0 MiB | 5.0 s / 10 MiB | 15.6 s / 28 MiB | 37.3 s / 47 MiB |
| `segments-z` | 0.3 s / 0 MiB | 5.3 s / 8 MiB | 18.8 s / 28 MiB | 49.0 s / 47 MiB |

### Full rebuild of the first bundle: elapsed / written

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 126.6 s / 12 829 MiB | 158.7 s / 19 209 MiB | 502.0 s / 37 706 MiB | – |
| `sql-compact` | 18.8 s / 82 MiB | 32.5 s / 182 MiB | 147.1 s / 878 MiB | 275.3 s / 4 833 MiB |
| `sql-gen` | 14.1 s / 141 MiB | 21.1 s / 199 MiB | 86.4 s / 840 MiB | 216.4 s / 4 622 MiB |
| `snapshots` | 3.2 s / 26 MiB | 4.3 s / 30 MiB | 16.1 s / 67 MiB | 54.8 s / 171 MiB |
| `segments` | 3.5 s / 26 MiB | 4.0 s / 30 MiB | 14.8 s / 66 MiB | 38.9 s / 167 MiB |
| `segments-z` | 3.7 s / 21 MiB | 4.7 s / 24 MiB | 15.3 s / 54 MiB | 45.5 s / 137 MiB |

### Whole run, queries included (s)

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 424 | 1 188 | 2 671 | – |
| `sql-compact` | 79 | 281 | 869 | 2 127 |
| `sql-gen` | 70 | 252 | 931 | 1 731 |
| `snapshots` | 32 | 57 | 206 | 543 |
| `segments` | 31 | 50 | 159 | 416 |
| `segments-z` | 37 | 63 | 204 | 491 |

### Noise: the whole run's fastest and slowest repeat (s)

The machine was shared with other builds; the spread of the repeats is the error bar of every time in this file.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 343–441 | 1 094–1 283 | one run | – |
| `sql-compact` | 64–93 | 263–342 | 801–936 | one run |
| `sql-gen` | 57–70 | 207–319 | 779–1 082 | one run |
| `snapshots` | 30–37 | 46–58 | 188–223 | one run |
| `segments` | 29–33 | 50–52 | 159–160 | one run |
| `segments-z` | 34–42 | 63–66 | 189–218 | one run |

### Peak resident memory: feed runs / builds (MiB)

The process's high-water mark, reset before every phase. The builds include the special-rule compile and the shard writer of `picket-bundle`, which are the same code in every layout: at 150 feeds that compile, of 345 000 address rules held in memory, is what every layout's builds peak at. A feed run's figure includes heap the allocator kept from the build before it.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 80 / 90 | 65 / 97 | 151 / 153 | 72 / 668 † |
| `sql-compact` | 52 / 75 | 67 / 94 | 131 / 188 | 126 / 662 |
| `sql-gen` | 73 / 106 | 78 / 122 | 131 / 209 | 164 / 685 |
| `snapshots` | 81 / 88 | 102 / 104 | 124 / 173 | 139 / 670 |
| `segments` | 81 / 88 | 95 / 102 | 125 / 171 | 133 / 669 |
| `segments-z` | 84 / 88 | 101 / 107 | 109 / 175 | 157 / 666 |

### Longest write transaction / second writer's p99 / its worst commit (ms), largest of any phase

On the layout's durable database: `core.db` for the SQL layouts, the control store for the file layouts. These are the matrix runs; side runs of `segments-z` that shared the machine with other runs of the benchmark saw worst commits of 1.0 to 2.5 s on the control store, for a reason not established.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 5 003 / 5 015 / 25 508 | 7 057 / 7 110 / 21 443 | 22 316 / 4 577 / 23 746 | 21 519 / 4 238 / 18 170 † |
| `sql-compact` | 870 / 252 / 1 234 | 1 804 / 849 / 5 216 | 6 084 / 1 108 / 6 091 | 11 831 / 1 134 / 11 324 |
| `sql-gen` | 296 / 1 639 / 2 456 | 959 / 1 636 / 5 255 | 2 148 / 1 705 / 10 552 | 2 918 / 1 350 / 13 158 |
| `snapshots` | 3 / 36 / 56 | 27 / 64 / 96 | 55 / 60 / 466 | 48 / 69 / 308 |
| `segments` | 4 / 27 / 45 | 12 / 68 / 84 | 31 / 62 / 182 | 134 / 40 / 387 |
| `segments-z` | 12 / 33 / 44 | 27 / 64 / 97 | 16 / 35 / 478 | 32 / 36 / 274 |

### Explain a name at the newest version: median / p99 (ms)

All reads are warm (the files had just been written) and run over at most four segments per feed: three revisions, no merge.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 0.01 / 0.04 | 0.03 / 0.08 | 0.05 / 0.74 | – |
| `sql-compact` | 0.02 / 0.06 | 0.07 / 0.10 | 0.21 / 2.32 | 0.49 / 1.42 |
| `sql-gen` | 0.02 / 0.07 | 0.07 / 0.14 | 0.21 / 0.36 | 0.62 / 4.80 |
| `snapshots` | 0.04 / 0.09 | 0.09 / 0.21 | 0.48 / 1.05 | 1.10 / 5.25 |
| `segments` | 0.05 / 0.13 | 0.10 / 0.95 | 0.52 / 1.21 | 1.17 / 2.02 |
| `segments-z` | 0.11 / 0.25 | 0.17 / 0.55 | 0.75 / 1.86 | 1.84 / 6.77 |

### Explain a name at the first version: median / p99 (ms)

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 0.01 / 0.04 | 0.03 / 0.10 | 0.05 / 0.09 | – |
| `sql-compact` | 0.02 / 0.05 | 0.07 / 0.12 | 0.21 / 2.37 | 0.63 / 1.14 |
| `sql-gen` | 0.02 / 0.73 | 0.07 / 0.14 | 0.19 / 0.63 | 0.48 / 4.63 |
| `snapshots` | 0.04 / 0.08 | 0.10 / 0.22 | 0.35 / 0.75 | 1.04 / 5.69 |
| `segments` | 0.05 / 0.11 | 0.10 / 0.20 | 0.42 / 2.77 | 1.17 / 1.96 |
| `segments-z` | 0.10 / 0.23 | 0.18 / 0.61 | 0.75 / 1.76 | 1.75 / 6.21 |

### Explain an address: median / p99 (ms)

`hagezi` has no address rules: its figure is one query for an address in no feed. The other workloads ask 14, 66 and 82 queries.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 0.04 / 0.04 | 0.09 / 0.12 | 0.08 / 0.58 | – |
| `sql-compact` | 0.04 / 0.04 | 0.09 / 0.13 | 0.24 / 2.30 | 0.52 / 1.16 |
| `sql-gen` | 0.05 / 0.05 | 0.10 / 0.16 | 0.24 / 1.47 | 0.63 / 0.71 |
| `snapshots` | 0.02 / 0.02 | 0.18 / 0.28 | 1.25 / 2.07 | 3.72 / 9.15 |
| `segments` | 0.03 / 0.03 | 0.22 / 0.33 | 1.52 / 2.66 | 3.60 / 6.37 |
| `segments-z` | 0.04 / 0.04 | 0.26 / 0.39 | 1.93 / 3.45 | 4.42 / 7.49 |

### Browse a page of 100 entries: median / slowest (ms)

Thirty pages: ten each of the largest, a middle and the smallest feed.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 670.55 / 1 122.94 | 0.58 / 6 572.63 | 0.73 / 10 537.17 | – |
| `sql-compact` | 0.13 / 0.34 | 0.11 / 0.31 | 0.13 / 0.34 | 0.16 / 0.32 |
| `sql-gen` | 0.14 / 0.52 | 0.13 / 0.32 | 0.12 / 0.34 | 0.12 / 0.42 |
| `snapshots` | 1.24 / 1.53 | 1.03 / 2.12 | 1.37 / 2.13 | 1.02 / 5.77 |
| `segments` | 1.36 / 4.12 | 1.41 / 4.03 | 1.21 / 1.98 | 1.05 / 1.78 |
| `segments-z` | 5.57 / 7.62 | 6.25 / 7.83 | 5.79 / 7.26 | 6.25 / 9.74 |

### Search: slowest of nine (ms)

Three terms in three feeds; the slowest is a term the largest feed does not contain.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 907 | 4 949 | 10 585 | – |
| `sql-compact` | 385 | 642 | 958 | 719 |
| `sql-gen` | 438 | 710 | 873 | 681 |
| `snapshots` | 667 | 509 | 489 | 725 |
| `segments` | 729 | 560 | 663 | 652 |
| `segments-z` | 903 | 861 | 838 | 799 |

### Export the largest feed (ms)

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 1 468 | 6 232 | 9 946 | – |
| `sql-compact` | 1 558 | 6 893 | 10 323 | 7 986 |
| `sql-gen` | 2 226 | 5 911 | 8 224 | 9 653 |
| `snapshots` | 946 | 1 040 | 1 253 | 1 247 |
| `segments` | 869 | 1 182 | 1 257 | 1 595 |
| `segments-z` | 933 | 1 475 | 1 511 | 1 548 |

### Interruption

Per layout and workload, over the four abort points: was unfinished work invisible to a reader before recovery, was the last published state restored, and the longest recovery. The abort is `abort()`: the page cache survives it, so the order of sync and rename is not tested, and no abort point lies in a fold, a merge, retention or a deletion.

| layout | workload | unfinished work invisible | restored | longest recovery (ms) |
|---|---|---|---|---|
| `sql-current` | `hagezi` | 2 of 4 | 4 of 4 | 531 |
| `sql-compact` | `hagezi` | 4 of 4 | 4 of 4 | 178 |
| `sql-gen` | `hagezi` | 4 of 4 | 4 of 4 | 195 |
| `snapshots` | `hagezi` | 4 of 4 | 4 of 4 | 26 |
| `segments` | `hagezi` | 4 of 4 | 4 of 4 | 16 |
| `segments-z` | `hagezi` | 4 of 4 | 4 of 4 | 16 |
| `sql-compact` | `scale-10` | 4 of 4 | 4 of 4 | 390 |
| `sql-gen` | `scale-10` | 4 of 4 | 4 of 4 | 268 |
| `snapshots` | `scale-10` | 4 of 4 | 4 of 4 | 32 |
| `segments` | `scale-10` | 4 of 4 | 4 of 4 | 36 |
| `segments-z` | `scale-10` | 4 of 4 | 4 of 4 | 25 |

### Reads with core's registry modelled

`segments-z` twice, back to back: as in the matrix, where every explanation asks the control store for the version and for each member feed's segment list and reads one filter block per segment from its file; and with `BENCH_REGISTRY=1`, where versions, opened segment lists and key filters are held in memory, as core's registry of open segments holds them. Both give the heads, entries and query answers of the matrix's runs. Median / p99 in ms (browse: median / slowest).

| workload | read | as in the matrix | registry modelled |
|---|---|---|---|
| `scale-50` | explain a name, newest version | 0.61 / 5.40 | 0.20 / 0.90 |
| `scale-50` | explain a name, first version | 0.52 / 5.18 | 0.19 / 0.85 |
| `scale-50` | explain an address | 1.53 / 3.38 | 0.91 / 5.62 |
| `scale-50` | browse a page | 7.41 / 13.18 | 4.91 / 7.81 |
| `scale-150` | explain a name, newest version | 1.75 / 3.83 | 0.41 / 2.55 |
| `scale-150` | explain a name, first version | 1.73 / 3.93 | 0.46 / 1.79 |
| `scale-150` | explain an address | 4.26 / 7.47 | 2.58 / 5.15 |
| `scale-150` | browse a page | 6.24 / 7.04 | 4.90 / 7.02 |

| workload | key filters held in memory (MiB) | open segments | peak resident memory, feed runs / builds (MiB): matrix code, registry |
|---|---|---|---|
| `scale-50` | 5.2 | 50 | 124 / 166, 114 / 171 |
| `scale-150` | 14.1 | 150 | 183 / 672, 158 / 678 |

### One large feed

`segments-z` on 5 feeds of 8 122 618 entries, the largest of 10 000 000 lines (203.2 MiB of sources): five times the largest feed of the matrix. Per phase: elapsed / written / peak resident memory / extra disk over the state before the phase. Both runs shared the machine with SQL runs of the matrix (load average at the start: 3.38 and 8.29), so their times are not a comparison of the two; memory, disk and written bytes are.

| phase | sort runs as in the matrix | sort runs compressed |
|---|---|---|
| import | 59.4 s / 319 MiB / 76 MiB / 795 MiB | 69.7 s / 329 MiB / 80 MiB / 625 MiB |
| first build (four bundles) | 112.0 s / 328 MiB / 178 MiB / 288 MiB | 123.5 s / 324 MiB / 177 MiB / 288 MiB |
| update, 0.5 % replaced | 65.2 s / 402 MiB / 82 MiB / 496 MiB | 92.5 s / 254 MiB / 86 MiB / 233 MiB |
| incremental build after it | 41.1 s / 38 MiB / 173 MiB / 22 MiB | 53.9 s / 39 MiB / 171 MiB / 22 MiB |
| update, 10 % of the large feed replaced | 75.2 s / 579 MiB / 84 MiB / 543 MiB | 75.7 s / 260 MiB / 86 MiB / 281 MiB |
| incremental build after it | 73.8 s / 84 MiB / 204 MiB / 130 MiB | 73.8 s / 158 MiB / 211 MiB / 130 MiB |
| full rebuild of the first bundle | 53.0 s / 106 MiB / 178 MiB / 90 MiB | 37.1 s / 101 MiB / 175 MiB / 89 MiB |

| at the end of the import | sort runs as in the matrix | sort runs compressed |
|---|---|---|
| segment files (MiB) | 146.9 | 146.9 |
| kept downloads, gzip (MiB) | 71.6 | 71.6 |

