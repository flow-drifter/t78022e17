## Workload `scale-5-largest-10000000`

5 generated feeds, 10022249 lines in revision 0 (1 000 to 10000000 per feed), adblock, hosts and plain syntaxes, IP lists, one aggregate-mode feed in ten, four bundles over overlapping subsets

Sources of the first revision: 203.16 MiB. Results: 1.

Verified: all 1 results give the same head ids for every build, the same entry digests (ids, identities, lines, first-seen and dropped times, raw text) after the import, after the last revision and after retention, the same explanation, browse, search and export answers, and the same per-run and per-build counts.

### Disk (MiB)

`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what staging left behind. `× input` is `store` over the first revision's sources.

| layout | store after import + build | × input | sources | artifacts | scratch left | store at the end | peak: import | peak: fresh build | peak: updates | peak: incr. builds | peak: full build |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 223.0 | 1.10 | 71.6 | 212.4 | 0.0 | 225.0 | 625 | 511 | 850 | 693 | 714 |

### Elapsed (s)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 69.7 | 123.5 | 0.2 | 92.5 | 53.9 | 75.7 | 73.8 | 78.4 | 46.7 | 37.1 | 0.3 | 15.4 |

### Bytes written to storage (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 329 | 324 | 0 | 254 | 39 | 260 | 158 | 204 | 110 | 101 | 0 | 152 |

### Peak resident memory (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 80 | 177 | 59 | 86 | 171 | 86 | 211 | 94 | 162 | 175 | 97 | 97 |

### Build time without the shared special-rule compile (s)

Every build compiles the bundles' pattern, address and rich rules again with the same code on the same rules in every layout; this is the build's elapsed time less that part.

| layout | build-fresh | build-1 | build-2 | build-3 | build-full |
|---|---|---|---|---|---|
| `segments-z` | 88.2 | 14.1 | 42.7 | 17.0 | 26.3 |

### Durable-database contention (ms)

The longest write transaction of the layout on its durable database, and the commit latency of a second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).

| layout | ingest: longest txn | probe p99 | probe worst | full builds: longest txn | probe p99 | probe worst | incr. builds: longest txn | probe p99 | probe worst |
|---|---|---|---|---|---|---|---|---|---|
| `segments-z` | 33 | 116 | 1488 | 39 | 154 | 494 | 37 | 149 | 487 |

### Query latency (ms, median / p99 of the samples)

| layout | explain name (head) | explain name (first version) | explain name, first pass | explain address | browse page of 100 | search (100 hits or scan) | export a feed |
|---|---|---|---|---|---|---|---|
| `segments-z` | 0.20 / 0.49 | 0.18 / 0.45 | 0.24 / 12.60 | 0.23 / 0.36 | 6.42 / 7.63 | 2.38 / 8495.55 | 2.11 / 12286.09 |

