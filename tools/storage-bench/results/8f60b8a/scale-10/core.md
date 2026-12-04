## Workload `scale-10`

10 generated feeds, 2143189 lines in revision 0 (1 000 to 2 000 000 per feed), adblock, hosts and plain syntaxes, IP lists, one aggregate-mode feed in ten, four bundles over overlapping subsets

Sources of the first revision: 52.27 MiB. Results: 3.

Verified heads, feed digests, ingest and build counts, exports and explanation counts across 3 results. Ordered query digests agree within each search order. Reports with split digests also agree on explanations, unfiltered browse, search counts and complete search results.

### Disk (MiB)

`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what staging left behind. `× input` is `store` over the first revision's sources.

| layout | store after import + build | × input | sources | artifacts | scratch left | store at the end | peak: import | peak: fresh build | peak: updates | peak: incr. builds | peak: full build |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 48.7 | 0.93 | 15.7 | 38.4 | 0.0 | 54.0 (53.9–54.0) | 129 | 293 (292–293) | 207 | 197 (197–198) | 370 (369–370) |

### Elapsed (s)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 25.5 (25.1–29.0) | 51.0 (50.4–53.1) | 0.0 (0.0–0.1) | 22.0 (20.8–22.0) | 35.0 (33.6–38.1) | 21.5 (21.0–22.6) | 620.2 (603.4–663.4) | 1.2 (1.1–1.3) | 4.2 (3.7–4.6) | 24.7 (22.9–25.2) | 0.0 | 5.0 (4.6–5.1) |

### Bytes written to storage (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 54 (54–55) | 80 (80–81) | 1 (0–1) | 25 | 21 (21–22) | 28 (28–29) | 277 (267–294) | 2 | 3 (3–4) | 35 | 1 | 33 (33–34) |

### Peak resident memory (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 49 | 90 (89–90) | 41 (38–42) | 74 (73–76) | 49 (48–50) | 80 (79–81) | 77 | 51 (50–56) | 54 (54–56) | 98 (98–99) | 52 (51–60) | 60 (59–61) |

### Build time without the shared special-rule compile (s)

Every build compiles the bundles' pattern, address and rich rules again with the same code on the same rules in every layout; this is the build's elapsed time less that part.

| layout | build-fresh | build-1 | build-2 | build-3 | build-full |
|---|---|---|---|---|---|
| `core` | 48.7 (48.2–51.0) | 33.3 (32.0–36.1) | 618.3 (601.7–661.6) | 2.4 (2.2–2.7) | 24.1 (22.4–24.6) |

### Durable-database contention (ms)

The longest write transaction of the layout on its durable database, and the commit latency of a second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).

| layout | ingest: longest txn | probe p99 | probe worst | full builds: longest txn | probe p99 | probe worst | incr. builds: longest txn | probe p99 | probe worst |
|---|---|---|---|---|---|---|---|---|---|
| `core` | 5 (4–9) | 6 (5–9) | 45 (34–348) | 9 (7–10) | 4 (3–4) | 21 (16–103) | 9 (8–15) | 4 (4–5) | 211 (130–654) |

### Query latency (ms, median / p99 of the samples)

| layout | explain name (head) | explain name (first version) | explain name, first pass | explain address | browse page of 100 | search (100 hits or scan) | export a feed |
|---|---|---|---|---|---|---|---|
| `core` | 0.19 (0.17–0.19) / 2.60 (0.74–2.73) | 0.18 (0.18–0.20) / 2.00 (0.77–2.86) | 0.18 (0.16–0.20) / 0.83 (0.63–3.16) | 0.08 (0.07–0.08) / 0.20 (0.15–1.46) | 15.91 (14.65–17.15) / 47.46 (32.05–69.00) | 0.97 (0.86–1.01) / 1399.05 (1305.04–1696.59) | 3.25 (3.09–3.34) / 7367.61 (6994.29–7669.03) |
