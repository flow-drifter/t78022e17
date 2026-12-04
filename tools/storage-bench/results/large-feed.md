## Workload `scale-5-largest-10000000`

5 generated feeds, 10022249 lines in revision 0 (1 000 to 10000000 per feed), adblock, hosts and plain syntaxes, IP lists, one aggregate-mode feed in ten, four bundles over overlapping subsets

Sources of the first revision: 203.16 MiB. Results: 1.

Verified: all 1 results give the same head ids for every build, the same entry digests (ids, identities, lines, first-seen and dropped times, raw text) after the import, after the last revision and after retention, the same explanation, browse, search and export answers, and the same per-run and per-build counts.

### Disk (MiB)

`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what staging left behind. `× input` is `store` over the first revision's sources.

| layout | store after import + build | × input | sources | artifacts | scratch left | store at the end | peak: import | peak: fresh build | peak: updates | peak: incr. builds | peak: full build |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 223.0 | 1.10 | 71.6 | 212.4 | 0.0 | 225.0 | 795 | 511 | 1112 | 692 | 714 |

### Elapsed (s)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 59.4 | 112.0 | 0.1 | 65.2 | 41.1 | 75.2 | 73.8 | 60.3 | 58.8 | 53.0 | 0.3 | 19.2 |

### Bytes written to storage (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 319 | 328 | 0 | 402 | 38 | 579 | 84 | 321 | 115 | 106 | 0 | 234 |

### Peak resident memory (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 76 | 178 | 52 | 82 | 173 | 84 | 204 | 87 | 170 | 178 | 108 | 108 |

### Build time without the shared special-rule compile (s)

Every build compiles the bundles' pattern, address and rich rules again with the same code on the same rules in every layout; this is the build's elapsed time less that part.

| layout | build-fresh | build-1 | build-2 | build-3 | build-full |
|---|---|---|---|---|---|
| `segments-z` | 81.2 | 10.4 | 44.9 | 20.7 | 39.6 |

### Durable-database contention (ms)

The longest write transaction of the layout on its durable database, and the commit latency of a second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).

| layout | ingest: longest txn | probe p99 | probe worst | full builds: longest txn | probe p99 | probe worst | incr. builds: longest txn | probe p99 | probe worst |
|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 14 | 92 | 2471 | 3 | 30 | 1906 | 12 | 31 | 451 |

### Query latency (ms, median / p99 of the samples)

| layout | explain name (head) | explain name (first version) | explain name, first pass | explain address | browse page of 100 | search (100 hits or scan) | export a feed |
|---|---|---|---|---|---|---|---|
| `segments-z` | 0.18 / 4.38 | 0.17 / 0.38 | 0.28 / 4.48 | 0.24 / 0.36 | 6.85 / 14.65 | 1.65 / 16288.10 | 1.86 / 22722.46 |

