## Workload `hagezi`

HaGeZi ultimate.txt and tif.txt (adblock syntax) at ab2e0f4933f66031db77ca88ff9b4b622ff518b0 then fa79f66d98f842d2d688d8b24ed1914299915068, one bundle of both, 1 000 000 keys per shard

Sources of the first revision: 23.75 MiB. Results: 18.

Verified: all 18 results give the same head ids for every build, the same entry digests (ids, identities, lines, first-seen and dropped times, raw text) after the import, after the last revision and after retention, the same explanation, browse, search and export answers, and the same per-run and per-build counts.

### Disk (MiB)

`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what staging left behind. `× input` is `store` over the first revision's sources.

| layout | store after import + build | × input | sources | artifacts | scratch left | store at the end | peak: import | peak: fresh build | peak: updates | peak: incr. builds | peak: full build |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 536.7 | 22.60 | 23.8 | 12.9 | 174.7 | 538.9 | 654 (654–657) | 1036 (1036–1037) | 777 (776–780) | 795 | 1056 (1055–1056) |
| `sql-compact` | 117.3 | 4.94 | 23.8 | 12.9 | 0.0 | 118.1 (118.1–118.2) | 281 (264–299) | 244 (243–244) | 306 | 169 (164–169) | 258 (257–258) |
| `sql-gen` | 117.3 (117.2–117.3) | 4.94 | 23.8 | 12.9 | 0.0 | 119.4 (119.3–119.4) | 298 (262–299) | 178 (177–181) | 306 (306–307) | 169 | 233 (233–234) |
| `snapshots` | 39.8 | 1.68 | 23.8 | 12.9 | 0.0 | 39.9 | 90 (89–90) | 78 | 219 (218–220) | 183 | 202 (201–202) |
| `segments` | 39.8 | 1.68 | 23.8 | 12.9 | 0.0 | 39.9 | 87 (87–89) | 78 | 127 | 79 | 97 (92–97) |
| `segments-z` | 26.1 | 1.10 | 7.5 | 12.9 | 0.0 | 26.2 | 70 (70–71) | 48 | 85 | 49 | 63 |

### Elapsed (s)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 36.6 (31.7–39.4) | 137.7 (107.7–146.4) | 1.3 (1.0–1.4) | 42.1 (30.5–50.8) | 1.1 (1.0–1.3) | 35.0 (31.4–41.5) | 0.4 (0.3–0.4) | 126.6 (108.9–136.9) | 0.8 | 0.8 (0.8–0.9) |
| `sql-compact` | 9.7 (9.3–10.4) | 20.6 (15.8–24.5) | 0.0 | 8.7 (7.1–11.9) | 0.6 (0.5–0.6) | 9.6 (6.8–10.4) | 0.2 (0.1–0.5) | 18.8 (16.2–23.9) | 0.3 (0.3–0.4) | 0.0 (0.0–0.1) |
| `sql-gen` | 10.5 (9.0–11.6) | 10.9 (8.6–11.4) | 0.0 | 10.4 (8.7–11.8) | 0.6 (0.6–0.8) | 9.3 (8.3–10.3) | 0.2 (0.2–0.3) | 14.1 (11.6–14.8) | 0.3 (0.3–0.4) | 0.5 (0.4–0.5) |
| `snapshots` | 3.2 (3.2–4.4) | 3.7 (3.2–4.1) | 0.0 | 4.0 (3.6–4.6) | 1.9 (1.8–2.3) | 3.7 (3.5–3.8) | 1.9 (1.7–2.5) | 3.2 (3.1–4.7) | 0.1 | 0.0 |
| `segments` | 3.2 (3.0–3.4) | 3.4 (3.2–4.2) | 0.0 | 3.5 (3.5–4.5) | 0.1 (0.1–0.2) | 4.1 (3.6–4.2) | 0.1 | 3.5 (3.3–4.8) | 0.0 | 1.2 |
| `segments-z` | 5.1 (4.6–6.4) | 4.5 (3.3–5.4) | 0.0 | 4.8 (4.8–5.2) | 0.4 (0.3–0.5) | 5.0 (4.9–5.0) | 0.3 (0.2–0.3) | 3.7 (3.7–4.1) | 0.0 | 1.9 (1.8–2.1) |

### Bytes written to storage (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 1304 (1289–1368) | 12641 (12634–12765) | 285 | 354 (353–354) | 90 (83–91) | 239 (238–242) | 37 (30–38) | 12829 (12813–13397) | 123 (121–128) | 120 (119–120) |
| `sql-compact` | 313 (309–313) | 82 (81–83) | 0 | 77 (77–78) | 27 | 42 (41–42) | 10 | 82 (81–83) | 57 (56–57) | 0 |
| `sql-gen` | 310 | 82 | 0 | 78 (77–78) | 27 (27–28) | 42 | 10 | 141 (140–141) | 57 (56–57) | 63 |
| `snapshots` | 53 | 26 | 0 | 53 (53–54) | 1 | 53 | 1 | 26 | 0 | 0 |
| `segments` | 53 | 26 | 0 | 25 (25–26) | 0 | 25 | 0 | 26 | 0 | 29 |
| `segments-z` | 29 (28–29) | 21 (21–22) | 0 | 10 (9–10) | 0 | 9 | 0 | 21 (21–22) | 0 | 20 |

### Peak resident memory (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 71 (65–72) | 80 (80–81) | 80 (80–81) | 80 (80–81) | 80 (80–81) | 80 (80–81) | 80 (80–81) | 90 (86–93) | 91 (86–93) | 91 (86–93) |
| `sql-compact` | 32 (31–38) | 65 (64–65) | 52 | 52 | 52 | 52 | 52 | 75 (74–78) | 52 | 52 |
| `sql-gen` | 32 | 95 | 73 (72–74) | 73 (72–74) | 73 (72–74) | 73 (72–74) | 73 (72–74) | 106 (106–107) | 63 (63–64) | 63 (63–64) |
| `snapshots` | 77 | 81 | 81 | 81 | 81 | 81 | 81 | 88 (83–88) | 88 (83–88) | 88 (83–88) |
| `segments` | 77 | 81 | 81 | 81 | 81 | 81 | 81 | 88 | 88 | 88 |
| `segments-z` | 77 | 84 (84–85) | 84 (84–85) | 84 (84–85) | 84 (84–85) | 84 (84–85) | 84 (84–85) | 88 (86–94) | 88 (86–94) | 88 (86–94) |

### Build time without the shared special-rule compile (s)

Every build compiles the bundles' pattern, address and rich rules again with the same code on the same rules in every layout; this is the build's elapsed time less that part.

| layout | build-fresh | build-1 | build-2 | build-full |
|---|---|---|---|---|
| `sql-current` | 137.7 (107.7–146.4) | 1.1 (1.0–1.3) | 0.4 (0.3–0.4) | 126.6 (108.9–136.9) |
| `sql-compact` | 20.6 (15.8–24.5) | 0.6 (0.5–0.6) | 0.2 (0.1–0.5) | 18.8 (16.2–23.9) |
| `sql-gen` | 10.9 (8.6–11.4) | 0.6 (0.6–0.8) | 0.2 (0.2–0.3) | 14.1 (11.6–14.8) |
| `snapshots` | 3.7 (3.2–4.1) | 1.9 (1.8–2.3) | 1.9 (1.7–2.5) | 3.2 (3.1–4.7) |
| `segments` | 3.4 (3.2–4.2) | 0.1 (0.1–0.2) | 0.1 | 3.5 (3.3–4.8) |
| `segments-z` | 4.5 (3.3–5.4) | 0.4 (0.3–0.5) | 0.3 (0.2–0.3) | 3.7 (3.7–4.1) |

### Durable-database contention (ms)

The longest write transaction of the layout on its durable database, and the commit latency of a second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).

| layout | ingest: longest txn | probe p99 | probe worst | full builds: longest txn | probe p99 | probe worst | incr. builds: longest txn | probe p99 | probe worst |
|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 2812 (1906–4256) | 5015 (1946–5500) | 25508 (23109–30697) | 5003 (3948–5586) | 1236 (971–1254) | 4693 (3642–5196) | 322 (278–374) | 850 (652–899) | 850 (652–899) |
| `sql-compact` | 321 (263–364) | 252 (201–338) | 1234 (946–1550) | 870 (764–963) | 35 (20–49) | 860 (736–931) | 140 (124–174) | 107 (102–232) | 107 (102–232) |
| `sql-gen` | 296 (210–299) | 233 (192–448) | 1440 (1140–1769) | 222 (145–261) | 1639 (1255–2201) | 2456 (2441–5354) | 99 (83–124) | 84 (81–103) | 84 (81–103) |
| `snapshots` | 3 (1–8) | 19 (18–36) | 37 (22–52) | 1 | 25 (7–32) | 56 (15–64) | 1 (0–2) | 6 (2–45) | 15 (4–79) |
| `segments` | 4 (3–5) | 17 (12–48) | 45 (25–69) | 2 (0–7) | 11 (5–36) | 13 (11–58) | 1 (0–4) | 6 (4–12) | 6 (4–12) |
| `segments-z` | 12 (5–19) | 19 (9–26) | 44 (26–48) | 1 (1–2) | 25 (8–33) | 35 (28–44) | 1 (0–4) | 8 (8–36) | 8 (8–36) |

### Query latency (ms, median / p99 of the samples)

| layout | explain name (head) | explain name (first version) | explain name, first pass | explain address | browse page of 100 | search (100 hits or scan) | export a feed |
|---|---|---|---|---|---|---|---|
| `sql-current` | 0.01 / 0.04 (0.03–0.04) | 0.01 (0.01–0.02) / 0.04 (0.03–0.07) | 0.02 (0.01–0.02) / 0.23 (0.14–0.27) | 0.04 (0.04–0.05) / 0.04 (0.04–0.05) | 670.55 (652.50–853.78) / 1122.94 (767.33–1591.39) | 798.19 (755.16–1147.32) / 907.26 (812.30–1288.27) | 1467.56 (1244.08–1592.07) / 1467.56 (1244.08–1592.07) |
| `sql-compact` | 0.02 (0.02–0.03) / 0.06 (0.04–0.12) | 0.02 / 0.05 (0.04–0.05) | 0.03 / 0.07 (0.07–0.08) | 0.04 (0.04–0.05) / 0.04 (0.04–0.05) | 0.13 (0.10–0.13) / 0.34 (0.32–0.34) | 121.11 (83.27–136.86) / 385.15 (340.34–417.30) | 1557.98 (1237.65–1769.33) / 1557.98 (1237.65–1769.33) |
| `sql-gen` | 0.02 (0.02–0.03) / 0.07 (0.05–0.83) | 0.02 (0.02–0.04) / 0.73 (0.07–4.11) | 0.03 / 0.29 (0.08–0.46) | 0.05 (0.04–0.05) / 0.05 (0.04–0.05) | 0.14 (0.12–0.19) / 0.52 (0.28–2.49) | 113.97 (94.14–142.14) / 438.30 (391.43–639.25) | 2226.12 (1287.60–2292.38) / 2226.12 (1287.60–2292.38) |
| `snapshots` | 0.04 (0.03–0.04) / 0.09 (0.09–0.15) | 0.04 (0.03–0.04) / 0.08 (0.07–0.28) | 0.04 / 0.09 (0.09–0.13) | 0.02 (0.02–0.03) / 0.02 (0.02–0.03) | 1.24 (1.20–1.94) / 1.53 (1.47–7.33) | 511.17 (474.57–533.91) / 667.06 (644.56–723.96) | 946.33 (866.09–1013.47) / 946.33 (866.09–1013.47) |
| `segments` | 0.05 (0.05–0.06) / 0.13 (0.12–0.17) | 0.05 (0.04–0.05) / 0.11 (0.10–1.21) | 0.05 / 0.34 (0.14–0.35) | 0.03 (0.03–0.04) / 0.03 (0.03–0.04) | 1.36 (1.32–1.40) / 4.12 (1.59–26.22) | 557.37 (499.98–699.13) / 729.47 (624.67–1246.27) | 869.32 (847.37–1408.38) / 869.32 (847.37–1408.38) |
| `segments-z` | 0.11 (0.10–0.15) / 0.25 (0.25–0.37) | 0.10 (0.08–0.13) / 0.23 (0.21–3.26) | 0.10 (0.10–0.14) / 0.31 (0.25–0.63) | 0.04 (0.04–0.05) / 0.04 (0.04–0.05) | 5.57 (5.40–6.39) / 7.62 (6.30–9.18) | 669.79 (588.69–691.33) / 902.89 (891.94–922.70) | 932.84 (885.28–1241.00) / 932.84 (885.28–1241.00) |

## Interruption

The process is aborted at each point of the first update and the following incremental build; a new process recovers. `unfinished work invisible` is true when a reader of the store as the abort left it (before any recovery) gets every feed's entry digest and every bundle's head as they were before the interrupted step: what a reader sees while a run or build is under way. `restored` is the same check after recovery. Disk in MiB.

| layout | workload | aborted at | aborted | unfinished work invisible | restored | recovery ms | disk before | after the abort | after recovery |
|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | hagezi | ingest-mid | true | false | true | 75 | 573.1 | 644.7 | 584.2 |
| `sql-current` | hagezi | ingest-before-publish | true | false | true | 531 | 573.1 | 659.0 | 600.8 |
| `sql-current` | hagezi | build-mid | true | true | true | 4 | 750.3 | 575.6 | 575.1 |
| `sql-current` | hagezi | build-before-publish | true | true | true | 21 | 750.3 | 578.2 | 576.2 |
| `sql-compact` | hagezi | ingest-mid | true | true | true | 121 | 153.9 | 205.7 | 161.8 |
| `sql-compact` | hagezi | ingest-before-publish | true | true | true | 178 | 153.9 | 214.8 | 175.2 |
| `sql-compact` | hagezi | build-mid | true | true | true | 79 | 154.6 | 154.9 | 154.6 |
| `sql-compact` | hagezi | build-before-publish | true | true | true | 99 | 154.6 | 155.2 | 154.6 |
| `sql-gen` | hagezi | ingest-mid | true | true | true | 106 | 153.9 | 205.8 | 161.8 |
| `sql-gen` | hagezi | ingest-before-publish | true | true | true | 195 | 153.9 | 218.9 | 175.2 |
| `sql-gen` | hagezi | build-mid | true | true | true | 110 | 154.6 | 154.9 | 154.6 |
| `sql-gen` | hagezi | build-before-publish | true | true | true | 110 | 154.6 | 155.2 | 154.6 |
| `snapshots` | hagezi | ingest-mid | true | true | true | 20 | 76.5 | 95.4 | 76.5 |
| `snapshots` | hagezi | ingest-before-publish | true | true | true | 26 | 76.5 | 90.0 | 76.5 |
| `snapshots` | hagezi | build-mid | true | true | true | 0 | 129.3 | 128.9 | 128.4 |
| `snapshots` | hagezi | build-before-publish | true | true | true | 3 | 129.3 | 129.0 | 128.4 |
| `segments` | hagezi | ingest-mid | true | true | true | 8 | 76.5 | 82.9 | 76.5 |
| `segments` | hagezi | ingest-before-publish | true | true | true | 16 | 76.5 | 82.9 | 76.5 |
| `segments` | hagezi | build-mid | true | true | true | 0 | 77.5 | 76.8 | 76.8 |
| `segments` | hagezi | build-before-publish | true | true | true | 13 | 77.5 | 76.9 | 76.8 |
| `segments-z` | hagezi | ingest-mid | true | true | true | 16 | 46.5 | 48.7 | 46.5 |
| `segments-z` | hagezi | ingest-before-publish | true | true | true | 5 | 46.5 | 48.7 | 46.5 |
| `segments-z` | hagezi | build-mid | true | true | true | 0 | 47.5 | 46.7 | 46.7 |
| `segments-z` | hagezi | build-before-publish | true | true | true | 2 | 47.5 | 46.9 | 46.7 |

