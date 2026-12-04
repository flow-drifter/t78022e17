## Workload `scale-10`

10 generated feeds, 2143189 lines in revision 0 (1 000 to 2 000 000 per feed), adblock, hosts and plain syntaxes, IP lists, one aggregate-mode feed in ten, four bundles over overlapping subsets

Sources of the first revision: 52.27 MiB. Results: 17.

Verified: all 17 results give the same head ids for every build, the same entry digests (ids, identities, lines, first-seen and dropped times, raw text) after the import, after the last revision and after retention, the same explanation, browse, search and export answers, and the same per-run and per-build counts.

### Disk (MiB)

`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what staging left behind. `× input` is `store` over the first revision's sources.

| layout | store after import + build | × input | sources | artifacts | scratch left | store at the end | peak: import | peak: fresh build | peak: updates | peak: incr. builds | peak: full build |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 909.2 | 17.39 | 52.3 | 38.4 | 220.9 | 962.3 | 940 | 1624 (1623–1624) | 1440 | 1554 (1551–1554) | 1727 |
| `sql-compact` | 225.3 | 4.31 | 52.3 | 38.4 | 0.0 | 240.4 | 382 (381–387) | 445 (398–446) | 589 (585–589) | 409 (409–410) | 490 (490–491) |
| `sql-gen` | 225.2 | 4.31 | 52.3 | 38.4 | 0.0 | 247.1 (247.0–247.1) | 379 (377–380) | 355 (355–357) | 589 (585–589) | 411 (409–412) | 455 (455–456) |
| `snapshots` | 66.0 | 1.26 | 52.3 | 38.4 | 0.0 | 72.1 | 181 | 159 (159–160) | 429 (428–431) | 356 | 384 |
| `segments` | 66.0 | 1.26 | 52.3 | 38.4 | 0.0 | 69.0 | 180 (178–180) | 159 (159–160) | 297 (297–298) | 183 (182–183) | 211 |
| `segments-z` | 42.8 | 0.82 | 15.7 | 38.4 | 0.0 | 44.7 | 143 (141–144) | 100 | 203 (203–204) | 119 | 141 |

### Elapsed (s)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 122.0 (107.2–122.0) | 347.2 (334.9–347.2) | 1.7 (1.4–1.7) | 127.8 (96.0–127.8) | 17.2 (14.8–17.2) | 152.2 (128.0–152.2) | 204.6 (120.4–204.6) | 2.9 (2.4–2.9) | 3.5 (3.4–3.5) | 166.9 (150.4–166.9) | 17.2 (8.0–17.2) | 1.2 |
| `sql-compact` | 28.0 (27.9–33.4) | 68.5 (62.4–83.8) | 0.0 | 30.1 (27.3–37.0) | 4.6 (4.5–6.4) | 32.8 (32.3–36.9) | 55.5 (55.1–78.7) | 1.9 (1.2–2.2) | 1.6 (1.5–1.7) | 32.5 (32.4–45.7) | 3.1 (3.0–3.3) | 0.1 (0.1–0.2) |
| `sql-gen` | 30.4 (27.9–43.7) | 45.8 (34.2–51.6) | 0.0 | 32.3 (25.4–43.0) | 6.1 (4.3–7.9) | 35.0 (29.0–60.5) | 55.7 (46.5–68.8) | 1.7 (1.3–1.7) | 1.6 (1.4–1.7) | 21.1 (19.5–24.8) | 3.1 (2.6–3.4) | 0.4 |
| `snapshots` | 5.3 (5.0–6.5) | 7.6 (7.4–10.6) | 0.0 (0.0–0.1) | 5.7 (5.3–7.6) | 4.2 (3.5–6.1) | 6.7 (5.6–8.4) | 6.1 (5.4–6.9) | 0.5 (0.3–0.8) | 2.7 (2.1–3.0) | 4.3 (3.9–4.5) | 0.2 (0.1–0.3) | 0.1 (0.0–0.1) |
| `segments` | 6.1 (5.7–6.2) | 9.3 (7.9–11.3) | 0.0 (0.0–0.1) | 6.1 (5.6–7.0) | 2.2 (2.2–2.6) | 5.5 (4.5–5.7) | 5.0 (5.0–5.3) | 0.5 (0.4–0.6) | 1.9 (1.8–2.2) | 4.0 (3.7–5.4) | 0.0 (0.0–0.1) | 1.1 (1.0–1.3) |
| `segments-z` | 9.5 (9.1–10.1) | 10.1 (9.6–10.2) | 0.0 (0.0–0.1) | 8.2 (8.0–9.5) | 3.1 (2.5–3.2) | 7.7 (7.7–8.9) | 5.3 (5.3–5.6) | 0.6 (0.6–0.7) | 1.8 (1.8–2.3) | 4.7 (4.3–4.8) | 0.0 (0.0–0.1) | 2.0 (1.8–2.3) |

### Bytes written to storage (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 7165 (7076–7165) | 40087 (39810–40087) | 395 | 657 (654–657) | 572 (538–572) | 5096 (5075–5096) | 2622 (2584–2622) | 37 | 44 (32–44) | 19299 (19120–19299) | 1380 | 206 (203–206) |
| `sql-compact` | 2076 (2063–2094) | 336 (254–413) | 0 | 189 (189–209) | 146 (145–146) | 1463 (1463–1487) | 225 (210–243) | 7 (7–8) | 10 | 182 (164–188) | 584 | 12 |
| `sql-gen` | 2087 (2053–2162) | 255 (254–256) | 0 | 190 (189–319) | 146 | 1454 (1334–1466) | 210 (208–227) | 7 (7–8) | 10 | 199 (199–238) | 554 (554–584) | 96 |
| `snapshots` | 93 | 69 (69–70) | 0 | 93 (93–94) | 8 (8–9) | 87 (86–87) | 11 | 6 | 1 | 30 | 0 | 0 |
| `segments` | 93 | 70 (69–70) | 0 | 55 | 7 | 58 | 10 | 3 | 1 | 30 (29–30) | 0 | 39 |
| `segments-z` | 47 (47–48) | 57 | 0 | 19 | 8 (7–8) | 23 | 8 (8–9) | 1 | 1 | 24 | 0 | 29 (29–30) |

### Peak resident memory (MiB)

| layout | import | build-fresh | settle | update-1 | build-1 | update-2 | build-2 | update-3 | build-3 | build-full | retain | maintain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 65 | 97 | 64 | 64 | 64 | 64 | 89 (88–89) | 64 (63–64) | 64 | 94 | 66 (65–66) | 66 (65–66) |
| `sql-compact` | 55 | 89 (87–92) | 54 (54–56) | 54 (54–56) | 55 (54–57) | 55 (55–57) | 81 (80–81) | 67 | 67 | 94 (88–100) | 55 | 55 |
| `sql-gen` | 55 | 122 (116–122) | 72 (72–74) | 72 (72–74) | 72 (72–74) | 72 (72–74) | 82 (82–83) | 78 (69–83) | 78 (69–83) | 122 (121–122) | 82 (82–84) | 82 (82–84) |
| `snapshots` | 91 | 101 (95–102) | 102 (95–102) | 102 (100–102) | 102 (100–102) | 102 (100–102) | 104 (102–105) | 88 (88–102) | 88 (88–102) | 97 (85–102) | 97 (85–102) | 97 (85–102) |
| `segments` | 91 | 81 (81–86) | 81 (81–87) | 95 | 95 | 95 | 102 | 60 | 60 | 86 | 86 | 86 |
| `segments-z` | 91 (91–101) | 98 (95–101) | 95 (59–98) | 95 (93–103) | 95 (93–103) | 95 (93–103) | 102 (99–107) | 99 (59–107) | 99 (59–107) | 107 (83–116) | 107 (83–116) | 107 (83–115) |

### Build time without the shared special-rule compile (s)

Every build compiles the bundles' pattern, address and rich rules again with the same code on the same rules in every layout; this is the build's elapsed time less that part.

| layout | build-fresh | build-1 | build-2 | build-3 | build-full |
|---|---|---|---|---|---|
| `sql-current` | 345.4 (333.1–345.4) | 15.3 (12.4–15.3) | 202.2 (118.8–202.2) | 1.7 (1.2–1.7) | 166.5 (150.0–166.5) |
| `sql-compact` | 65.5 (60.3–81.4) | 3.2 (3.1–4.6) | 54.1 (53.7–76.2) | 0.3 (0.2–0.3) | 31.9 (31.8–45.2) |
| `sql-gen` | 42.9 (32.7–48.5) | 4.1 (3.1–5.9) | 54.1 (45.3–67.2) | 0.2 | 20.5 (19.1–24.2) |
| `snapshots` | 6.0 (6.0–7.2) | 2.4 (2.0–3.6) | 4.4 (4.0–5.1) | 1.0 (0.7–1.1) | 3.8 (3.4–3.9) |
| `segments` | 6.7 (6.4–8.5) | 0.7 | 3.3 (3.3–3.5) | 0.2 | 3.4 (3.2–4.7) |
| `segments-z` | 7.8 (7.6–8.5) | 1.5 (1.2–1.5) | 4.1 (4.0–4.2) | 0.4 (0.3–0.7) | 4.2 (3.8–4.3) |

### Durable-database contention (ms)

The longest write transaction of the layout on its durable database, and the commit latency of a second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).

| layout | ingest: longest txn | probe p99 | probe worst | full builds: longest txn | probe p99 | probe worst | incr. builds: longest txn | probe p99 | probe worst |
|---|---|---|---|---|---|---|---|---|---|
| `sql-current` | 5721 (4445–5721) | 6670 (3756–6670) | 32092 (10795–32092) | 6829 (6216–6829) | 1239 (1145–1239) | 6297 (5840–6297) | 3573 (2647–3573) | 2146 (766–2146) | 3571 (2143–3571) |
| `sql-compact` | 816 (756–1137) | 470 (432–650) | 5216 (2425–5388) | 1804 (1679–1988) | 31 (22–56) | 1772 (1632–1975) | 804 (771–1232) | 105 (40–185) | 814 (770–1208) |
| `sql-gen` | 737 (729–1908) | 543 (471–767) | 4878 (3140–5255) | 135 (99–462) | 1636 (1635–1956) | 5121 (4457–7992) | 812 (707–879) | 117 (106–132) | 797 (702–873) |
| `snapshots` | 27 (6–84) | 38 (28–71) | 71 (37–96) | 3 (1–24) | 16 (12–39) | 55 (26–135) | 4 (4–5) | 40 (23–63) | 64 (26–71) |
| `segments` | 12 (9–15) | 40 (40–50) | 56 (53–88) | 4 (4–8) | 24 (22–48) | 62 (37–100) | 6 (5–12) | 28 (15–46) | 35 (20–65) |
| `segments-z` | 27 (10–76) | 31 (30–84) | 88 (64–243) | 4 (1–4) | 28 (9–46) | 97 (65–101) | 7 (4–12) | 26 (12–44) | 65 (36–112) |

### Query latency (ms, median / p99 of the samples)

| layout | explain name (head) | explain name (first version) | explain name, first pass | explain address | browse page of 100 | search (100 hits or scan) | export a feed |
|---|---|---|---|---|---|---|---|
| `sql-current` | 0.03 / 0.10 (0.06–0.10) | 0.03 / 0.13 (0.06–0.13) | 0.03 / 0.08 (0.07–0.08) | 0.11 (0.07–0.11) / 0.15 (0.09–0.15) | 0.62 (0.53–0.62) / 8703.47 (4441.79–8703.47) | 0.49 (0.46–0.49) / 5303.09 (4595.39–5303.09) | 0.86 (0.85–0.86) / 6686.70 (5776.46–6686.70) |
| `sql-compact` | 0.07 (0.05–0.07) / 0.10 (0.09–0.62) | 0.07 (0.06–0.07) / 0.12 (0.09–0.59) | 0.07 (0.05–0.07) / 0.21 (0.13–0.27) | 0.09 (0.07–0.10) / 0.13 (0.11–0.14) | 0.11 (0.11–0.13) / 0.31 (0.27–0.40) | 0.57 (0.51–0.66) / 642.20 (572.04–724.36) | 87.63 (79.18–123.44) / 6892.70 (5409.57–8937.87) |
| `sql-gen` | 0.07 / 0.14 (0.10–0.28) | 0.07 / 0.14 (0.12–0.18) | 0.07 / 0.13 (0.13–0.22) | 0.10 / 0.16 (0.13–0.16) | 0.13 (0.12–0.14) / 0.32 (0.30–4.71) | 0.62 (0.57–0.65) / 709.87 (590.06–737.13) | 97.84 (90.97–107.91) / 5911.40 (5271.92–6544.13) |
| `snapshots` | 0.09 (0.08–0.10) / 0.21 (0.15–0.23) | 0.10 (0.09–0.10) / 0.22 (0.21–0.84) | 0.09 (0.08–0.10) / 0.23 (0.17–0.23) | 0.18 (0.16–0.21) / 0.28 (0.22–0.29) | 1.03 (1.01–1.11) / 2.12 (1.86–3.86) | 0.95 (0.91–1.18) / 508.83 (453.86–558.31) | 1.20 (1.10–1.29) / 1039.63 (968.94–1074.55) |
| `segments` | 0.10 (0.09–0.11) / 0.95 (0.22–2.45) | 0.10 (0.09–0.11) / 0.20 (0.18–0.50) | 0.11 (0.10–0.11) / 0.23 (0.21–0.98) | 0.22 (0.18–0.24) / 0.33 (0.25–0.34) | 1.41 (1.04–1.43) / 4.03 (3.14–5.31) | 1.43 (1.16–1.45) / 560.47 (529.45–590.04) | 1.30 (1.12–1.68) / 1181.55 (1148.99–1491.43) |
| `segments-z` | 0.17 (0.17–0.22) / 0.55 (0.47–0.60) | 0.18 (0.17–0.21) / 0.61 (0.46–1.40) | 0.17 (0.17–0.18) / 0.48 (0.45–0.70) | 0.26 (0.25–0.45) / 0.39 (0.37–0.57) | 6.25 (6.23–6.41) / 7.83 (7.03–18.98) | 1.50 (1.45–5.10) / 861.42 (844.69–910.84) | 1.62 (1.49–1.69) / 1475.32 (1368.20–1570.71) |

## Interruption

The process is aborted at each point of the first update and the following incremental build; a new process recovers. `unfinished work invisible` is true when a reader of the store as the abort left it (before any recovery) gets every feed's entry digest and every bundle's head as they were before the interrupted step: what a reader sees while a run or build is under way. `restored` is the same check after recovery. Disk in MiB.

| layout | workload | aborted at | aborted | unfinished work invisible | restored | recovery ms | disk before | after the abort | after recovery |
|---|---|---|---|---|---|---|---|---|---|
| `sql-compact` | scale-10 | ingest-mid | true | true | true | 233 | 315.9 | 316.1 | 315.9 |
| `sql-compact` | scale-10 | ingest-before-publish | true | true | true | 244 | 315.9 | 316.1 | 315.9 |
| `sql-compact` | scale-10 | build-mid | true | true | true | 201 | 317.2 | 317.6 | 317.2 |
| `sql-compact` | scale-10 | build-before-publish | true | true | true | 390 | 317.2 | 321.5 | 317.2 |
| `sql-gen` | scale-10 | ingest-mid | true | true | true | 214 | 315.8 | 316.0 | 315.9 |
| `sql-gen` | scale-10 | ingest-before-publish | true | true | true | 268 | 315.8 | 316.1 | 315.9 |
| `sql-gen` | scale-10 | build-mid | true | true | true | 232 | 317.2 | 317.6 | 317.2 |
| `sql-gen` | scale-10 | build-before-publish | true | true | true | 214 | 317.2 | 321.3 | 317.2 |
| `snapshots` | scale-10 | ingest-mid | true | true | true | 6 | 156.7 | 156.8 | 156.7 |
| `snapshots` | scale-10 | ingest-before-publish | true | true | true | 17 | 156.7 | 156.8 | 156.7 |
| `snapshots` | scale-10 | build-mid | true | true | true | 0 | 248.8 | 247.6 | 247.4 |
| `snapshots` | scale-10 | build-before-publish | true | true | true | 32 | 248.8 | 250.9 | 247.4 |
| `segments` | scale-10 | ingest-mid | true | true | true | 32 | 156.7 | 156.7 | 156.7 |
| `segments` | scale-10 | ingest-before-publish | true | true | true | 23 | 156.7 | 156.7 | 156.7 |
| `segments` | scale-10 | build-mid | true | true | true | 0 | 158.3 | 157.1 | 157.1 |
| `segments` | scale-10 | build-before-publish | true | true | true | 36 | 158.3 | 160.5 | 157.1 |
| `segments-z` | scale-10 | ingest-mid | true | true | true | 18 | 96.9 | 96.9 | 96.9 |
| `segments-z` | scale-10 | ingest-before-publish | true | true | true | 22 | 96.9 | 96.9 | 96.9 |
| `segments-z` | scale-10 | build-mid | true | true | true | 0 | 98.8 | 97.2 | 97.2 |
| `segments-z` | scale-10 | build-before-publish | true | true | true | 25 | 98.8 | 100.6 | 97.2 |

