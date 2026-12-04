## Workload `scale-50`

50 generated feeds, 4793322 lines in revision 0 (1 000 to 2 000 000 per feed), adblock, hosts and plain syntaxes, IP lists, one aggregate-mode feed in ten, four bundles over overlapping subsets

Sources of the first revision: 104.67 MiB. Results: 2.

Verified heads, feed digests, ingest and build counts, exports and explanation counts across 2 results. Ordered query digests agree within each search order. Reports with split digests also agree on explanations, unfiltered browse, search counts and complete search results.

### Disk (MiB)

`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what staging left behind. `× input` is `store` over the first revision's sources.

| layout | store after import + build | × input | sources | artifacts | scratch left | store at the end | peak: import | peak: fresh build | peak: updates | peak: incr. builds | peak: full build |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 118.7 | 1.13 | 34.4 | 99.0 | 0.0 | 127.3 | 198 | 581 (580–581) | 413 (411–413) | 399 (398–399) | 846 |

### Elapsed (s)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 63.6 (57.9–63.6) | 132.7 (125.8–132.7) | 0.3 (0.2–0.3) | 50.3 (45.8–50.3) | 404.2 (400.7–404.2) | 22.4 (20.4–22.4) | 2978.1 (2955.1–2978.1) | 19.8 (17.3–19.8) | 113.3 (112.4–113.3) | 60.0 (53.9–60.0) | 0.1 | 10.9 (10.6–10.9) |

### Bytes written to storage (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 134 (133–134) | 197 (196–197) | 1 | 58 (57–58) | 184 (180–184) | 32 | 1190 (1181–1190) | 24 (22–24) | 69 (68–69) | 80 (76–80) | 4 | 83 |

### Peak resident memory (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `core` | 65 | 157 | 81 (71–81) | 133 (107–133) | 130 (128–130) | 130 (112–130) | 144 (135–144) | 148 (120–148) | 142 (133–142) | 186 (183–186) | 89 (84–89) | 89 (84–89) |

### Build time without the shared special-rule compile (s)

Every build compiles the bundles' pattern, address and rich rules again with the same code on the same rules in every layout; this is the build's elapsed time less that part.

| layout | build-fresh | build-1 | build-2 | build-3 | build-full |
|---|---|---|---|---|---|
| `core` | 123.2 (116.4–123.2) | 394.9 (392.5–394.9) | 2968.8 (2946.0–2968.8) | 104.0 (103.9–104.0) | 56.9 (51.2–56.9) |

### Durable-database contention (ms)

The longest write transaction of the layout on its durable database, and the commit latency of a second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).

| layout | ingest: longest txn | probe p99 | probe worst | full builds: longest txn | probe p99 | probe worst | incr. builds: longest txn | probe p99 | probe worst |
|---|---|---|---|---|---|---|---|---|---|
| `core` | 34 (9–34) | 13 (5–13) | 167 (39–167) | 14 (12–14) | 10 (4–10) | 168 (79–168) | 30 (25–30) | 6 | 439 (352–439) |

### Query latency (ms, median / p99 of the samples)

| layout | explain name (head) | explain name (first version) | explain name, first pass | explain address | browse page of 100 | search (100 hits or scan) | export a feed |
|---|---|---|---|---|---|---|---|
| `core` | 0.31 / 2.36 (2.05–2.36) | 0.30 (0.28–0.30) / 1.81 (1.59–1.81) | 0.34 (0.32–0.34) / 4.98 (2.52–4.98) | 0.46 (0.38–0.46) / 0.91 (0.88–0.91) | 14.72 (13.89–14.72) / 33.79 (27.77–33.79) | 1.10 (0.74–1.10) / 1315.41 (1311.27–1315.41) | 3.77 (2.60–3.77) / 7146.66 (6692.96–7146.66) |
