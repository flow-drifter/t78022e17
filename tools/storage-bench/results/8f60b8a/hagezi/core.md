## Workload `hagezi`

HaGeZi ultimate.txt and tif.txt (adblock syntax) at ab2e0f4933f66031db77ca88ff9b4b622ff518b0 then fa79f66d98f842d2d688d8b24ed1914299915068, one bundle of both, 1 000 000 keys per shard

Sources of the first revision: 23.75 MiB. Results: 3.

Verified heads, feed digests, ingest and build counts, exports and explanation counts across 3 results. Ordered query digests agree within each search order. Reports with split digests also agree on explanations, unfiltered browse, search counts and complete search results.

### Disk (MiB)

`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what staging left behind. `× input` is `store` over the first revision's sources.

| layout | store after import + build | × input | sources | artifacts | scratch left | store at the end | peak: import | peak: fresh build | peak: updates | peak: incr. builds | peak: full build |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 26.7 | 1.12 | 7.5 | 12.9 | 0.0 | 26.9 | 69 | 181 (177–182) | 105 (104–105) | 66 (66–67) | 219 (210–219) |

### Elapsed (s)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 16.3 (14.8–16.3) | 17.2 (16.3–17.4) | 0.0 | 13.1 (12.9–13.1) | 1.2 (1.2–1.6) | 13.0 (12.3–13.0) | 0.5 (0.5–0.7) | 17.8 (16.5–21.6) | 0.0 | 2.8 (2.7–2.9) |

### Bytes written to storage (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 31 (30–31) | 28 | 0 | 13 (12–13) | 1 | 13 (12–13) | 0 | 28 (28–30) | 0 | 18 |

### Peak resident memory (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 67 | 74 | 74 | 78 | 78 (78–79) | 78 (78–79) | 78 (78–79) | 86 | 86 | 86 |

### Build time without the shared special-rule compile (s)

Every build compiles the bundles' pattern, address and rich rules again with the same code on the same rules in every layout; this is the build's elapsed time less that part.

| layout | build-fresh | build-1 | build-2 | build-full |
|---|---|---|---|---|
| `core` | 17.2 (16.3–17.4) | 1.2 (1.2–1.6) | 0.5 (0.5–0.7) | 17.8 (16.5–21.6) |

### Durable-database contention (ms)

The longest write transaction of the layout on its durable database, and the commit latency of a second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).

| layout | ingest: longest txn | probe p99 | probe worst | full builds: longest txn | probe p99 | probe worst | incr. builds: longest txn | probe p99 | probe worst |
|---|---|---|---|---|---|---|---|---|---|
| `core` | 5 (4–10) | 6 (5–9) | 81 (25–270) | 3 (2–3) | 5 (4–25) | 39 (26–113) | 1 | 12 (10–12) | 12 (12–26) |

### Query latency (ms, median / p99 of the samples)

| layout | explain name (head) | explain name (first version) | explain name, first pass | explain address | browse page of 100 | search (100 hits or scan) | export a feed |
|---|---|---|---|---|---|---|---|
| `core` | 0.15 / 0.46 (0.41–0.72) | 0.15 (0.14–0.23) / 0.41 (0.38–2.38) | 0.15 (0.14–0.16) / 1.04 (0.50–1.56) | 0.01 / 0.01 | 18.48 (15.72–19.71) / 25.61 (23.70–30.89) | 226.57 (210.43–232.88) / 634.99 (580.76–640.77) | 2992.78 (2918.28–3092.41) / 2992.78 (2918.28–3092.41) |
