## Workload `scale-10`

10 generated feeds, 2143189 lines in revision 0 (1 000 to 2 000 000 per feed), adblock, hosts and plain syntaxes, IP lists, one aggregate-mode feed in ten, four bundles over overlapping subsets

Sources of the first revision: 52.27 MiB. Results: 2.

Verified: all 2 results give the same head ids for every build, the same entry digests (ids, identities, lines, first-seen and dropped times, raw text) after the import, after the last revision and after retention, the same explanation, browse, search and export answers, and the same per-run and per-build counts.

### Disk (MiB)

`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what staging left behind. `× input` is `store` over the first revision's sources.

| layout | store after import + build | × input | sources | artifacts | scratch left | store at the end | peak: import | peak: fresh build | peak: updates | peak: incr. builds | peak: full build |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 225.3 | 4.31 | 52.3 | 38.4 | 0.0 | 240.5 | 409 | 447 | 623 | 412 | 490 |
| `sql-gen` | 225.3 | 4.31 | 52.3 | 38.4 | 0.0 | 247.1 | 408 | 355 | 622 | 409 | 464 |

### Elapsed (s)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 35.1 | 85.6 | 0.0 | 32.4 | 6.5 | 34.2 | 58.8 | 1.0 | 1.5 | 29.9 | 1.9 | 0.1 |
| `sql-gen` | 21.3 | 35.4 | 0.0 | 21.7 | 4.2 | 28.6 | 51.0 | 1.6 | 1.9 | 24.9 | 2.5 | 0.4 |

### Bytes written to storage (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 514 | 412 | 0 | 181 | 146 | 693 | 224 | 7 | 10 | 185 | 328 | 12 |
| `sql-gen` | 531 | 254 | 0 | 180 | 146 | 612 | 209 | 7 | 10 | 237 | 374 | 96 |

### Peak resident memory (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 58 | 98 | 55 | 55 | 55 | 56 | 81 | 67 | 67 | 95 | 55 | 55 |
| `sql-gen` | 58 | 122 | 72 | 72 | 72 | 72 | 82 | 69 | 69 | 122 | 82 | 82 |

### Build time without the shared special-rule compile (s)

Every build compiles the bundles' pattern, address and rich rules again with the same code on the same rules in every layout; this is the build's elapsed time less that part.

| layout | build-fresh | build-1 | build-2 | build-3 | build-full |
|---|---|---|---|---|---|
| `sql-compact` | 82.3 | 4.3 | 57.5 | 0.2 | 29.6 |
| `sql-gen` | 33.8 | 3.0 | 49.5 | 0.2 | 24.3 |

### Durable-database contention (ms)

The longest write transaction of the layout on its durable database, and the commit latency of a second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).

| layout | ingest: longest txn | probe p99 | probe worst | full builds: longest txn | probe p99 | probe worst | incr. builds: longest txn | probe p99 | probe worst |
|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | 3463 | 528 | 5344 | 1589 | 35 | 1586 | 857 | 68 | 835 |
| `sql-gen` | 2945 | 462 | 4056 | 1035 | 1133 | 7254 | 1045 | 80 | 1038 |

### Query latency (ms, median / p99 of the samples)

| layout | explain name (head) | explain name (first version) | explain name, first pass | explain address | browse page of 100 | search (100 hits or scan) | export a feed |
|---|---|---|---|---|---|---|---|
| `sql-compact` | 0.07 / 0.10 | 0.06 / 0.11 | 0.07 / 0.12 | 0.10 / 0.11 | 0.10 / 0.58 | 0.53 / 531.78 | 76.07 / 5971.12 |
| `sql-gen` | 0.07 / 0.10 | 0.06 / 0.09 | 0.07 / 0.11 | 0.09 / 0.12 | 0.12 / 0.29 | 0.56 / 600.08 | 79.99 / 5679.23 |

