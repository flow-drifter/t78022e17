# 0003: Feed entries and compiled key sets live in segment files; SQLite is the control store

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

Status: accepted, and built. Proposed by the comparison of #149; an independent review of the
method and the results agreed with the choice and asked for the changes this text carries: the
limits of the evidence stated, the target design completed, and the build split into steps.
All five steps of "The build" are in: the seam (#161), Merge A (feeds on segments), Merge B (key
sets, address runs, and the work tables in files of the build) and the one publication.
Record 0060 holds what was built where it differs from this text (§6 to §9); the code follows
0060. The benchmark harness, `tools/storage-bench`, was retired once this decision was settled
(#448). It is in git history at `15fde24e4ca3fa240399a6d4ca4b426e0e4cbd16`.

## Context

Core at 4b93300 keeps every feed entry, its history and the compiler's key set in `core.db`:
`feed_entries` with eleven indexes, `bundle_keys` with five, a staging table, an undo journal and
the build work tables. Issue #149 measured the two HaGeZi lists of the issue (23.75 MiB of
text) becoming a database of more than 1 GiB, and the owner's direction is that this cannot be
the design when many more feeds of very different sizes are added: compare the real options by
test, then build the best one.

Whatever stores the entries has to keep what #149 lists as hard requirements:

1. the verbatim raw text of every entry;
2. per-feed membership and history (which run added and which run closed an entry);
3. stable entry ids and first-seen times;
4. complete explanations for every retained bundle version, not only the newest;
5. readers see a completed version, never a run or build in progress;
6. bounded memory, whatever the feed size;
7. crash safety;
8. bounded cleanup (no unbounded transaction, no step that must finish in one go).

## Options compared

All six were implemented in `tools/storage-bench` (retired, see Status) behind one trait and run
by one driver.

| name | option of the brief | what it is |
|---|---|---|
| `sql-current` | 1 | The schema and statement flows of 4b93300, with the maintenance fixes only: vacuum stepped to completion, write-ahead log bounded. |
| `sql-compact` | 2 | SQLite, compacted: interned ids, packed type columns, raw text and value stored only when they cannot be rendered from the key, one key index, id ranges per run in place of per-feed indexes; staging and work tables in a scratch database deleted after every run and build; a run is invisible until the feed's head moves, so there is no undo journal. |
| `sql-gen` | 3 | `sql-compact` plus generations: a full build writes a new generation of the key set and publishes it by switching the bundle's generation. |
| `snapshots` | 4 | Files: one immutable sorted segment of the feed's open entries per run; SQLite only as the control store. |
| `segments` | 5 | Files: per feed a base segment plus small delta segments, every record carrying the runs that added and closed it; compiled key sets as sorted key → value files with deltas; a key filter per segment; SQLite only as the control store. |
| `segments-z` | 5, compressed | `segments` with DEFLATE-compressed blocks, and the kept download gzip-compressed. |

Every layout of the benchmark keeps one download per feed, the newest applied one, and only
`segments-z` compresses it. Core at 4b93300 keeps more: every download a retained run names,
for `retention.raw_downloads` (72 hours). The kept-sources figures are therefore a lower bound
for core today in every layout, and the tables count them separately from the store: neither
compressing downloads nor how many are kept depends on the layout. The target layout decides
both ("Raw downloads").

## Method

The full method is in `tools/storage-bench/README.md` in git history; the points that decide
how far the numbers can be trusted:

* **Same work, checked.** Every layout parses with `picket-rules` and compiles with
  `picket-bundle`. A comparison is printed only if all results of a workload have the same head
  id for every build, the same entry digests (ids, identities, line numbers, first-seen and
  dropped times, raw text) after the import, after the last revision and after retention, the
  same answers to every explanation, browse, search and export query, and the same per-run and
  per-build counts. All results below passed.
* **Workloads.** The pinned HaGeZi revisions of the issue with a small third revision, and
  generated sets of 10, 50 and 150 feeds of 1 000 to 2 000 000 lines with shared names, mixed
  syntaxes, address lists, aggregate-mode feeds, four overlapping bundles and three revisions
  (0.5 % of every feed; 10 % of every fifth feed; 0.2 % of every second feed).
* **Phases**: import, first build, three updates each followed by an incremental build, the
  queries, a full rebuild, retention to two versions, maintenance. Per phase: disk by component
  at the end and at the sampled peak, bytes written to the block layer, elapsed time, peak
  resident memory, the longest write transaction on the durable database and the commit latency
  of a second writer on it.
* **Interruption**: the process is aborted inside an update and inside a build, at two points
  each; a reader of the store as the abort left it, and the store after recovery, are compared
  with the state before the interrupted step.
* **The baseline is a replica**, not the application: core's tables, indexes and statements,
  driven by the benchmark. Where it differs from core it does less work than core does
  (README, "Fidelity of `sql-current`").
* **Not modelled, in any layout**: tiering (every key is hot), shard splits in incremental
  builds, and core's stepped passes over pattern and address rules. Every layout hands a
  bundle's pattern, address and rich rules to `picket-bundle`'s reference compile in memory, so
  no layout carries `bundle_ip_ranges` or the address work tables, and build memory includes
  that compile (Memory, below). The target layout says what becomes of those tables; their
  cost is in none of the tables.
* **One run is bounded.** On the 150-feed workload the baseline ran the import and the first
  build only, under a guard that would have stopped it with less than 8 GiB of disk free (the
  lowest was 13 GiB). Those two phases wrote 246 GiB. The whole run wrote 159 GiB at 50 feeds
  and would have written about 380 GiB here, on a disk shared with other work, for a trend
  three smaller workloads already show. Its cells are marked †; measures that need a later
  phase are empty for it. Its entries after the import and its first-build heads were checked
  against the complete runs.
* **Conditions.** A 4-CPU, 15 GiB virtual machine, ext4 on a virtual disk, shared with other
  builds: the load average was between 2 and 18 throughout. Disk figures do not depend on the
  load; times do, and the spread of the repeated runs is shown. The README lists which side
  runs overlapped with which matrix run.

### What the evidence does not cover

The independent review set these limits. The choice stands with them, and the build measures
what they leave open (last section).

* **The SQL layouts' write and time figures are upper bounds.** `sql-compact` and `sql-gen`
  insert rows in file order into an index keyed by (key, feed), 50 000 rows per commit. With
  500 000 rows per commit the import writes a quarter as much and the whole 10-feed run half as
  much (Sensitivity, below), and inserting in key order would cut it further. Their sizes are
  what SQLite can give; their writes and times are what this loader gives.
* **The baseline's write figure is not the issue's.** The issue's own SQL mock of the current
  layout wrote 5.07 GiB for the HaGeZi import, builds, one update and a full rebuild; the
  replica wrote 26.6 GiB for the same phases (27.5 GiB with the second update and maintenance).
  The mock's harness is not in the repository, so the difference was not bisected. What is
  known: 12.3 and 12.5 GiB of the replica's total are the first build and the full rebuild,
  which follow core's 10 000-key steps, each a transaction of its own committed with
  `synchronous = FULL`; and the replica checkpoints whenever the log passes 64 MiB, which
  writes a page into the database again each time it is dirtied in a new cycle of the log.
  Both raise the count, and the rows-per-commit run shows how far commit size alone moves it.
  The comparison the choice rests on holds with either figure: the issue's direct-from-file
  mock wrote 288 MiB against its 5.07 GiB, `segments-z` 110 MiB against the replica's
  27.5 GiB.
* **Three revisions, no soak.** A feed has at most three deltas when the reads are measured,
  so reads ran over at most four segments per feed; the merge of more than eight deltas never
  ran; and a fold ran outside the maintenance phase only where the 10 % update took a feed's
  deltas past a quarter of its base. Retention is by count (two versions), not core's 72
  hours. Nothing ran long enough to show drift in disk use or read latency.
* **Reads were warm.** Every file had just been written when it was read. Cold reads were not
  measured.
* **Interruption is `abort()` only.** The process dies and the page cache survives, so nothing
  tests the order of `fsync`, rename and directory sync. There is no abort point in a fold, a
  merge, a key-set merge, retention or a feed deletion.
* **The compiler is not modelled**: tiering, shard splits, the stepped address fold, warnings
  and the guard, the DNS oracle of `lists/`, retroactive attribution. The benchmark validates
  the storage format and its costs, not the rewrite of the compiler on top of it.
* **The second writer's result holds for the matrix only.** There the control store's second
  writer never waited half a second. In five of the six side runs of `segments-z` (large feed,
  registry), which overlapped other runs of the benchmark, its worst commit was 1.0 to 2.5 s
  and its p99 up to 190 ms. The cause was not established.

## Results

Every cell is the median of the workload's repeats. The tables with ranges are in
`tools/storage-bench/results/<workload>.md` and the raw runs in
`results/<workload>/<layout>-<n>.json`, both in git history at
`15fde24e4ca3fa240399a6d4ca4b426e0e4cbd16`
([summary](../benchmarks/storage-bench.md)). Runs per cell,
and the workloads:

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 3 | 2 | 1 | 1 † |
| `sql-compact` | 3 | 3 | 2 | 1 |
| `sql-gen` | 3 | 3 | 2 | 1 |
| `snapshots` | 3 | 3 | 2 | 1 |
| `segments` | 3 | 3 | 2 | 1 |
| `segments-z` | 3 | 3 | 2 | 1 |

† `sql-current` on `scale-150`: the import and the first build only (`first-build-only/`). Cells
marked † cover those phases; cells that need a later phase are empty. The run's entry digests after
the import, its per-run counts and the head ids and key counts of its first builds are the same as
the complete runs' of the workload.

| workload | feeds | entries after the import | sources (MiB) |
|---|---|---|---|
| `hagezi` | 2 | 1 154 184 | 23.7 |
| `scale-10` | 10 | 1 745 687 | 52.3 |
| `scale-50` | 50 | 4 395 001 | 104.7 |
| `scale-150` | 150 | 11 790 551 | 254.5 |

### Disk

**Store after the import and first build (MiB, and × the sources).** The layout's own data: database
and log, or segment and key-set files. Kept sources, published artifacts and leftover scratch are
separate (next table).

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 536.7 (22.60×) | 909.2 (17.39×) | 2 286.9 (21.85×) | 5 820.3 (22.87×) † |
| `sql-compact` | 117.3 (4.94×) | 225.3 (4.31×) | 556.0 (5.31×) | 1 444.8 (5.68×) |
| `sql-gen` | 117.3 (4.94×) | 225.2 (4.31×) | 556.0 (5.31×) | 1 444.5 (5.68×) |
| `snapshots` | 39.8 (1.68×) | 66.0 (1.26×) | 166.3 (1.59×) | 438.4 (1.72×) |
| `segments` | 39.8 (1.68×) | 66.0 (1.26×) | 166.3 (1.59×) | 438.4 (1.72×) |
| `segments-z` | 26.1 (1.10×) | 42.8 (0.82×) | 107.5 (1.03×) | 284.0 (1.12×) |

The issue's case is the first column. The current schema's database is `feed_entries`
(191 MiB), its indexes (201 MiB) and `bundle_keys` with its indexes (146 MiB), as `dbstat`
gives them at the end of the run, when the database is 539 MiB. The staging file left behind
adds 175 MiB, and the run peaks at 1 056 MiB: the gigabyte of the issue, with the log already
bounded. At 150 feeds the same schema is 5.7 GiB for 255 MiB of text after the import and the
first build, which together wrote 246 GiB and peaked at 7.4 GiB on disk.

**Bytes per entry after the import, before any build.** Database and log, or segment files, over the
entries imported.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 355 | 289 | 310 | 320 † |
| `sql-compact` | 78 | 77 | 79 | 84 |
| `sql-gen` | 78 | 77 | 79 | 84 |
| `snapshots` | 26 | 24 | 26 | 28 |
| `segments` | 26 | 24 | 26 | 28 |
| `segments-z` | 18 | 18 | 19 | 20 |

**Kept sources / scratch left behind / published artifacts at the same point (MiB).** The benchmark
keeps one download per feed, the newest applied one (gzip in `segments-z`). Core keeps every
download a retained run names for 72 hours, so the first figure is a lower bound for core in every
layout.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 23.8 / 174.7 / 12.9 | 52.3 / 220.9 / 38.4 | 104.8 / 239.7 / 98.9 | 254.8 / 312.2 / 201.2 † |
| `sql-compact` | 23.8 / 0.0 / 12.9 | 52.3 / 0.0 / 38.4 | 104.8 / 0.0 / 98.9 | 254.8 / 0.0 / 201.2 |
| `sql-gen` | 23.8 / 0.0 / 12.9 | 52.3 / 0.0 / 38.4 | 104.8 / 0.0 / 98.9 | 254.8 / 0.0 / 201.2 |
| `snapshots` | 23.8 / 0.0 / 12.9 | 52.3 / 0.0 / 38.4 | 104.8 / 0.0 / 98.9 | 254.8 / 0.0 / 201.2 |
| `segments` | 23.8 / 0.0 / 12.9 | 52.3 / 0.0 / 38.4 | 104.8 / 0.0 / 98.9 | 254.8 / 0.0 / 201.2 |
| `segments-z` | 7.5 / 0.0 / 12.9 | 15.7 / 0.0 / 38.4 | 34.4 / 0.0 / 98.9 | 87.1 / 0.0 / 201.2 |

**At the end of the run: store / everything (MiB).** After three revisions, six builds, retention to
two versions and maintenance. Everything adds the kept sources, the published artifacts of the
retained versions and whatever scratch is left.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 538.9 / 764.2 | 962.3 / 1 292.5 | 2 365.7 / 2 867.1 | – |
| `sql-compact` | 118.1 / 167.9 | 240.4 / 349.7 | 585.4 / 847.0 | 1 512.7 / 2 089.0 |
| `sql-gen` | 119.4 / 169.1 | 247.1 / 356.4 | 583.1 / 844.7 | 1 522.1 / 2 098.4 |
| `snapshots` | 39.9 / 89.6 | 72.1 / 183.9 | 213.1 / 510.1 | 598.7 / 1 287.0 |
| `segments` | 39.9 / 89.6 | 69.0 / 178.3 | 170.2 / 431.8 | 445.0 / 1 021.3 |
| `segments-z` | 26.2 / 59.6 | 44.7 / 117.3 | 110.1 / 301.4 | 288.5 / 697.0 |

**Largest disk use at any moment of the run (MiB).** Everything under the store directory, published
artifacts and scratch included.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 1 056 | 1 727 | 3 803 | – |
| `sql-compact` | 306 | 589 | 1 162 | 2 832 |
| `sql-gen` | 306 | 589 | 1 106 | 2 622 |
| `snapshots` | 219 | 429 | 884 | 2 131 |
| `segments` | 127 | 297 | 531 | 1 161 |
| `segments-z` | 85 | 203 | 366 | 796 |

### Bytes written and time

**Bytes written to storage over the whole run (MiB).** The SQL layouts' figures are upper bounds:
`sql-compact` and `sql-gen` insert rows in file order, 50 000 per commit (`chunk-500k.md` has the
same run with 500 000), and the replica of the current schema follows core's step sizes under a
bounded log.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 28 133 | 77 232 | 163 057 | – |
| `sql-compact` | 688 | 5 233 | 18 376 | 77 547 |
| `sql-gen` | 810 | 5 213 | 19 204 | 75 681 |
| `snapshots` | 214 | 400 | 952 | 2 318 |
| `segments` | 185 | 367 | 864 | 2 071 |
| `segments-z` | 110 | 218 | 573 | 1 343 |

**Import: elapsed / written.**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 36.6 s / 1 304 MiB | 114.6 s / 7 120 MiB | 309.0 s / 21 322 MiB | 882.8 s / 82 790 MiB † |
| `sql-compact` | 9.7 s / 313 MiB | 28.0 s / 2 076 MiB | 117.2 s / 11 499 MiB | 425.0 s / 55 674 MiB |
| `sql-gen` | 10.5 s / 310 MiB | 30.4 s / 2 087 MiB | 160.5 s / 11 872 MiB | 407.9 s / 55 599 MiB |
| `snapshots` | 3.2 s / 53 MiB | 5.3 s / 93 MiB | 20.6 s / 219 MiB | 51.4 s / 589 MiB |
| `segments` | 3.2 s / 53 MiB | 6.1 s / 93 MiB | 17.6 s / 218 MiB | 44.4 s / 587 MiB |
| `segments-z` | 5.1 s / 29 MiB | 9.5 s / 47 MiB | 25.0 s / 120 MiB | 54.8 s / 330 MiB |

**First build: elapsed / written.**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 137.7 s / 12 641 MiB | 341.0 s / 39 949 MiB | 787.4 s / 85 051 MiB | 1 318.1 s / 169 201 MiB † |
| `sql-compact` | 20.6 s / 82 MiB | 68.5 s / 336 MiB | 222.5 s / 980 MiB | 438.7 s / 5 285 MiB |
| `sql-gen` | 10.9 s / 82 MiB | 45.8 s / 255 MiB | 209.1 s / 840 MiB | 309.9 s / 4 020 MiB |
| `snapshots` | 3.7 s / 26 MiB | 7.6 s / 69 MiB | 40.6 s / 174 MiB | 100.6 s / 365 MiB |
| `segments` | 3.4 s / 26 MiB | 9.3 s / 70 MiB | 36.0 s / 173 MiB | 102.6 s / 366 MiB |
| `segments-z` | 4.5 s / 21 MiB | 10.1 s / 57 MiB | 40.9 s / 146 MiB | 84.5 s / 296 MiB |

**Small update: ingest of revision 1: elapsed / written.**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 42.1 s / 354 MiB | 111.9 s / 655 MiB | 193.0 s / 2 162 MiB | – |
| `sql-compact` | 8.7 s / 77 MiB | 30.1 s / 189 MiB | 91.1 s / 578 MiB | 211.8 s / 1 870 MiB |
| `sql-gen` | 10.4 s / 78 MiB | 32.3 s / 190 MiB | 118.2 s / 849 MiB | 209.6 s / 1 611 MiB |
| `snapshots` | 4.0 s / 53 MiB | 5.7 s / 93 MiB | 20.9 s / 219 MiB | 66.9 s / 594 MiB |
| `segments` | 3.5 s / 25 MiB | 6.1 s / 55 MiB | 15.8 s / 114 MiB | 48.4 s / 281 MiB |
| `segments-z` | 4.8 s / 10 MiB | 8.2 s / 19 MiB | 22.9 s / 45 MiB | 58.7 s / 116 MiB |

**Incremental build after it: elapsed / written.**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 1.1 s / 90 MiB | 16.0 s / 555 MiB | 51.6 s / 1 390 MiB | – |
| `sql-compact` | 0.6 s / 27 MiB | 4.6 s / 146 MiB | 23.0 s / 352 MiB | 60.6 s / 859 MiB |
| `sql-gen` | 0.6 s / 27 MiB | 6.1 s / 146 MiB | 34.2 s / 403 MiB | 55.0 s / 754 MiB |
| `snapshots` | 1.9 s / 1 MiB | 4.2 s / 8 MiB | 25.5 s / 31 MiB | 66.2 s / 53 MiB |
| `segments` | 0.1 s / 0 MiB | 2.2 s / 7 MiB | 11.0 s / 27 MiB | 29.6 s / 42 MiB |
| `segments-z` | 0.4 s / 0 MiB | 3.1 s / 8 MiB | 14.6 s / 28 MiB | 37.1 s / 44 MiB |

**Large churn: ingest of revision 2: elapsed / written.**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 35.0 s / 239 MiB | 140.1 s / 5 085 MiB | 153.4 s / 6 252 MiB | – |
| `sql-compact` | 9.6 s / 42 MiB | 32.8 s / 1 463 MiB | 50.7 s / 2 085 MiB | 101.0 s / 3 696 MiB |
| `sql-gen` | 9.3 s / 42 MiB | 35.0 s / 1 454 MiB | 80.7 s / 2 037 MiB | 82.3 s / 3 710 MiB |
| `snapshots` | 3.7 s / 53 MiB | 6.7 s / 87 MiB | 8.6 s / 100 MiB | 13.4 s / 165 MiB |
| `segments` | 4.1 s / 25 MiB | 5.5 s / 58 MiB | 6.0 s / 65 MiB | 9.9 s / 100 MiB |
| `segments-z` | 5.0 s / 9 MiB | 7.7 s / 23 MiB | 12.1 s / 27 MiB | 20.9 s / 46 MiB |

**Incremental build after the large churn: elapsed / written.**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 0.4 s / 37 MiB | 162.5 s / 2 603 MiB | 338.8 s / 4 770 MiB | – |
| `sql-compact` | 0.2 s / 10 MiB | 55.5 s / 225 MiB | 115.2 s / 520 MiB | 322.1 s / 1 178 MiB |
| `sql-gen` | 0.2 s / 10 MiB | 55.7 s / 210 MiB | 133.8 s / 535 MiB | 184.2 s / 1 124 MiB |
| `snapshots` | 1.9 s / 1 MiB | 6.1 s / 11 MiB | 19.8 s / 30 MiB | 52.1 s / 50 MiB |
| `segments` | 0.1 s / 0 MiB | 5.0 s / 10 MiB | 15.6 s / 28 MiB | 37.3 s / 47 MiB |
| `segments-z` | 0.3 s / 0 MiB | 5.3 s / 8 MiB | 18.8 s / 28 MiB | 49.0 s / 47 MiB |

**Full rebuild of the first bundle: elapsed / written.**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 126.6 s / 12 829 MiB | 158.7 s / 19 209 MiB | 502.0 s / 37 706 MiB | – |
| `sql-compact` | 18.8 s / 82 MiB | 32.5 s / 182 MiB | 147.1 s / 878 MiB | 275.3 s / 4 833 MiB |
| `sql-gen` | 14.1 s / 141 MiB | 21.1 s / 199 MiB | 86.4 s / 840 MiB | 216.4 s / 4 622 MiB |
| `snapshots` | 3.2 s / 26 MiB | 4.3 s / 30 MiB | 16.1 s / 67 MiB | 54.8 s / 171 MiB |
| `segments` | 3.5 s / 26 MiB | 4.0 s / 30 MiB | 14.8 s / 66 MiB | 38.9 s / 167 MiB |
| `segments-z` | 3.7 s / 21 MiB | 4.7 s / 24 MiB | 15.3 s / 54 MiB | 45.5 s / 137 MiB |

**Whole run, queries included (s).**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 424 | 1 188 | 2 671 | – |
| `sql-compact` | 79 | 281 | 869 | 2 127 |
| `sql-gen` | 70 | 252 | 931 | 1 731 |
| `snapshots` | 32 | 57 | 206 | 543 |
| `segments` | 31 | 50 | 159 | 416 |
| `segments-z` | 37 | 63 | 204 | 491 |

**Noise: the whole run's fastest and slowest repeat (s).** The machine was shared with other builds;
the spread of the repeats is the error bar of every time in this file.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 343–441 | 1 094–1 283 | one run | – |
| `sql-compact` | 64–93 | 263–342 | 801–936 | one run |
| `sql-gen` | 57–70 | 207–319 | 779–1 082 | one run |
| `snapshots` | 30–37 | 46–58 | 188–223 | one run |
| `segments` | 29–33 | 50–52 | 159–160 | one run |
| `segments-z` | 34–42 | 63–66 | 189–218 | one run |

At 50 and 150 feeds most of an incremental build's time in the file layouts is the pattern,
address and rich-rule compile that every layout repeats on every build with the same code
(`results/<workload>.md` prints build times without it).

### Memory

**Peak resident memory: feed runs / builds (MiB).** The process's high-water mark, reset before
every phase. The builds include the special-rule compile and the shard writer of `picket-bundle`,
which are the same code in every layout: at 150 feeds that compile, of 345 000 address rules held in
memory, is what every layout's builds peak at. A feed run's figure includes heap the allocator kept
from the build before it.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 80 / 90 | 65 / 97 | 151 / 153 | 72 / 668 † |
| `sql-compact` | 52 / 75 | 67 / 94 | 131 / 188 | 126 / 662 |
| `sql-gen` | 73 / 106 | 78 / 122 | 131 / 209 | 164 / 685 |
| `snapshots` | 81 / 88 | 102 / 104 | 124 / 173 | 139 / 670 |
| `segments` | 81 / 88 | 95 / 102 | 125 / 171 | 133 / 669 |
| `segments-z` | 84 / 88 | 101 / 107 | 109 / 175 | 157 / 666 |

Two things in that table are not the store's.

The builds of the 150-feed workload peak at 660 to 685 MiB in every layout, SQL and files
alike; an incremental build of 39 000 keys still peaks at 621 MiB. A trace of the first build
in `segments-z`
(`BENCH_TRACE=1`) puts the peak in the two steps that are the benchmark's own and the same in
every layout: holding the bundle's non-name rules in memory, 345 000 address rules among them
(364 MiB), and `picket-bundle`'s reference compile of them (614 MiB). The key pass and the
shard bases between the two add nothing. The 50-feed workload has 24 000 address rules and the
large-feed workload 18 000, and their builds stay under 211 MiB. Core does neither step in one
piece: it compiles address rules a page at a time (`compiler/ipfold.rs`) and caps the pattern
rules it holds.

And a feed run's figure includes heap the allocator kept from the build before it. At 150
feeds the import, the first phase of the run, peaks at 95 MiB in `segments-z`; the runs that
follow builds show up to 157 MiB, and the retention phase, which holds nothing, shows 146 MiB.

### Other writers

**Longest write transaction / second writer's p99 / its worst commit (ms), largest of any phase.**
On the layout's durable database: `core.db` for the SQL layouts, the control store for the file
layouts. These are the matrix runs; side runs of `segments-z` that shared the machine with other
runs of the benchmark saw worst commits of 1.0 to 2.5 s on the control store, for a reason not
established.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 5 003 / 5 015 / 25 508 | 7 057 / 7 110 / 21 443 | 22 316 / 4 577 / 23 746 | 21 519 / 4 238 / 18 170 † |
| `sql-compact` | 870 / 252 / 1 234 | 1 804 / 849 / 5 216 | 6 084 / 1 108 / 6 091 | 11 831 / 1 134 / 11 324 |
| `sql-gen` | 296 / 1 639 / 2 456 | 959 / 1 636 / 5 255 | 2 148 / 1 705 / 10 552 | 2 918 / 1 350 / 13 158 |
| `snapshots` | 3 / 36 / 56 | 27 / 64 / 96 | 55 / 60 / 466 | 48 / 69 / 308 |
| `segments` | 4 / 27 / 45 | 12 / 68 / 84 | 31 / 62 / 182 | 134 / 40 / 387 |
| `segments-z` | 12 / 33 / 44 | 27 / 64 / 97 | 16 / 35 / 478 | 32 / 36 / 274 |

These are the matrix runs. The side runs of `segments-z`, which shared the machine with other
runs of the benchmark, saw worst commits of 1.0 to 2.5 s on the control store (large feed:
2.5 and 1.5 s; registry runs at 150 feeds: 2.2 and 2.1 s) with a p99 of at most 190 ms. Whether
that is the other run's `fsync` traffic on the same disk or something in the layout was not
established; the build measures it on an idle machine.

### Reads

**Explain a name at the newest version: median / p99 (ms).** All reads are warm (the files had just
been written) and run over at most four segments per feed: three revisions, no merge.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 0.01 / 0.04 | 0.03 / 0.08 | 0.05 / 0.74 | – |
| `sql-compact` | 0.02 / 0.06 | 0.07 / 0.10 | 0.21 / 2.32 | 0.49 / 1.42 |
| `sql-gen` | 0.02 / 0.07 | 0.07 / 0.14 | 0.21 / 0.36 | 0.62 / 4.80 |
| `snapshots` | 0.04 / 0.09 | 0.09 / 0.21 | 0.48 / 1.05 | 1.10 / 5.25 |
| `segments` | 0.05 / 0.13 | 0.10 / 0.95 | 0.52 / 1.21 | 1.17 / 2.02 |
| `segments-z` | 0.11 / 0.25 | 0.17 / 0.55 | 0.75 / 1.86 | 1.84 / 6.77 |

**Explain a name at the first version: median / p99 (ms).**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 0.01 / 0.04 | 0.03 / 0.10 | 0.05 / 0.09 | – |
| `sql-compact` | 0.02 / 0.05 | 0.07 / 0.12 | 0.21 / 2.37 | 0.63 / 1.14 |
| `sql-gen` | 0.02 / 0.73 | 0.07 / 0.14 | 0.19 / 0.63 | 0.48 / 4.63 |
| `snapshots` | 0.04 / 0.08 | 0.10 / 0.22 | 0.35 / 0.75 | 1.04 / 5.69 |
| `segments` | 0.05 / 0.11 | 0.10 / 0.20 | 0.42 / 2.77 | 1.17 / 1.96 |
| `segments-z` | 0.10 / 0.23 | 0.18 / 0.61 | 0.75 / 1.76 | 1.75 / 6.21 |

**Explain an address: median / p99 (ms).** `hagezi` has no address rules: its figure is one query
for an address in no feed. The other workloads ask 14, 66 and 82 queries.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 0.04 / 0.04 | 0.09 / 0.12 | 0.08 / 0.58 | – |
| `sql-compact` | 0.04 / 0.04 | 0.09 / 0.13 | 0.24 / 2.30 | 0.52 / 1.16 |
| `sql-gen` | 0.05 / 0.05 | 0.10 / 0.16 | 0.24 / 1.47 | 0.63 / 0.71 |
| `snapshots` | 0.02 / 0.02 | 0.18 / 0.28 | 1.25 / 2.07 | 3.72 / 9.15 |
| `segments` | 0.03 / 0.03 | 0.22 / 0.33 | 1.52 / 2.66 | 3.60 / 6.37 |
| `segments-z` | 0.04 / 0.04 | 0.26 / 0.39 | 1.93 / 3.45 | 4.42 / 7.49 |

**Browse a page of 100 entries: median / slowest (ms).** Thirty pages: ten each of the largest, a
middle and the smallest feed.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 670.55 / 1 122.94 | 0.58 / 6 572.63 | 0.73 / 10 537.17 | – |
| `sql-compact` | 0.13 / 0.34 | 0.11 / 0.31 | 0.13 / 0.34 | 0.16 / 0.32 |
| `sql-gen` | 0.14 / 0.52 | 0.13 / 0.32 | 0.12 / 0.34 | 0.12 / 0.42 |
| `snapshots` | 1.24 / 1.53 | 1.03 / 2.12 | 1.37 / 2.13 | 1.02 / 5.77 |
| `segments` | 1.36 / 4.12 | 1.41 / 4.03 | 1.21 / 1.98 | 1.05 / 1.78 |
| `segments-z` | 5.57 / 7.62 | 6.25 / 7.83 | 5.79 / 7.26 | 6.25 / 9.74 |

The `sql-current` browse figures are not a property of the schema: the replica never runs
`ANALYZE`, and without statistics SQLite answers core's entry-list statement on a large feed by
collecting the feed's rows and sorting them. With statistics it walks the primary key (0.1 ms
median on HaGeZi, checked by hand). Core gathers statistics once a day, so a fresh instance has
the slow plan until then; that is reported to the stream that owns the indexes and plays no
part in this choice.

**Search: slowest of nine (ms).** Three terms in three feeds; the slowest is a term the largest feed
does not contain.

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 907 | 4 949 | 10 585 | – |
| `sql-compact` | 385 | 642 | 958 | 719 |
| `sql-gen` | 438 | 710 | 873 | 681 |
| `snapshots` | 667 | 509 | 489 | 725 |
| `segments` | 729 | 560 | 663 | 652 |
| `segments-z` | 903 | 861 | 838 | 799 |

**Export the largest feed (ms).**

| layout | `hagezi` | `scale-10` | `scale-50` | `scale-150` |
|---|---|---|---|---|
| `sql-current` | 1 468 | 6 232 | 9 946 | – |
| `sql-compact` | 1 558 | 6 893 | 10 323 | 7 986 |
| `sql-gen` | 2 226 | 5 911 | 8 224 | 9 653 |
| `snapshots` | 946 | 1 040 | 1 253 | 1 247 |
| `segments` | 869 | 1 182 | 1 257 | 1 595 |
| `segments-z` | 933 | 1 475 | 1 511 | 1 548 |

The explanation figures above are the prototype's, and the prototype answers an explanation the
expensive way: it asks the control store for the version and for every member feed's segment
list, and probes every segment's key filter with a read of the file. Core holds all three in
memory (target layout, "Views and readers"). Measured:

**Reads with core's registry modelled.** `segments-z` twice, back to back: as in the matrix, where
every explanation asks the control store for the version and for each member feed's segment list and
reads one filter block per segment from its file; and with `BENCH_REGISTRY=1`, where versions,
opened segment lists and key filters are held in memory, as core's registry of open segments holds
them. Both give the heads, entries and query answers of the matrix's runs. Median / p99 in ms
(browse: median / slowest).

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

With the registry modelled an explanation of a name takes what it takes in the compacted SQL
schema (0.20 and 0.41 ms at 50 and 150 feeds, against 0.21 and 0.49 ms). An address still
costs more (0.9 and 2.6 ms against 0.24 and 0.52 ms): every segment that has address rules is
probed once per prefix length. The registry held 14 MiB of key filters at 150 feeds.

### Interruption

**Interruption.** Per layout and workload, over the four abort points: was unfinished work invisible
to a reader before recovery, was the last published state restored, and the longest recovery. The
abort is `abort()`: the page cache survives it, so the order of sync and rename is not tested, and
no abort point lies in a fold, a merge, retention or a deletion.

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

Every layout came back to the last published state at every abort point. The abort is
`abort()`: the page cache survives it, so this shows that publication is atomic for a process
that dies, not that the `fsync` and rename order survives a power cut, and no abort point lies
in a fold, a merge, retention or a deletion. In `sql-current` a
reader of the unrecovered store saw the unfinished run at both ingest points: its open-entry
reads (`removed_run IS NULL`) see the chunks a run has committed so far. Core hides that after a
crash by undoing before it serves, but not while a run is in progress.

### Sensitivity: rows per transaction in the SQL layouts

The compacted SQL layouts commit every 50 000 rows, as core does. With 500 000 rows
(`results/chunk-500k.md`, `scale-10`) the import of `sql-compact` writes 514 MiB instead of
2 076 MiB, the longest transaction grows from 1.8 s to 3.5 s, and the store is the same size
(225.3 MiB). Over the whole run it writes 2.7 GiB instead of 5.2 GiB, which is still twelve
times what `segments-z` writes there. Fewer, larger transactions buy write volume with writer
blocking; they do not change the size.

### One large feed

**One large feed.** `segments-z` on 5 feeds of 8 122 618 entries, the largest of 10 000 000 lines
(203.2 MiB of sources): five times the largest feed of the matrix. Per phase: elapsed / written /
peak resident memory / extra disk over the state before the phase. Both runs shared the machine with
SQL runs of the matrix (load average at the start: 3.38 and 8.29), so their times are not a
comparison of the two; memory, disk and written bytes are.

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

Memory does not grow with the feed: a run on the 10 000 000-line feed peaks where a run on a
2 000 000-line feed does. Writing the sort runs compressed takes a fifth off the import's
transient disk use and about half off an update's, and about a third to a half off the bytes an
update writes, so the target layout writes them compressed.

## Decision

Feed entries and the compiler's key sets move out of SQLite into immutable segment files, as
measured by `segments-z`. `core.db` keeps the small transactional tables and becomes the
control store for the files: which segments make up each feed, which run is its head, which
files make up each bundle's head. Raw downloads stay blobs, are stored gzip-compressed, and
fewer of them are kept.

Why this option:

* **Disk.** The two lists of the issue take 26 MiB instead of 537 MiB (1.1× their text instead
  of 22.6×). The ratio does not move with the number of feeds: 18 to 20 bytes per entry from 2
  to 150 feeds, against 77 to 84 for the compacted SQL schema and 289 to 355 for the current
  one.
* **Writes.** A B-tree keyed by name is rewritten page by page by every chunk of an import; a
  sorted file is written once. Over the whole run `segments-z` wrote 110 MiB on HaGeZi where
  `sql-compact` wrote 688 MiB and the current schema 27 GiB; at 50 feeds 573 MiB against
  18 GiB and 159 GiB; at 150 feeds 1.3 GiB against 76 GiB, where the current schema wrote
  246 GiB for the import and the first build alone. The SQL figures are upper bounds (rows in
  file order, 50 000 per commit): with ten times the rows per commit `sql-compact` wrote half
  as much over the 10-feed run, still twelve times the segment files.
* **Time.** Import, first build, a small update and a full rebuild are each two to ten times
  faster than in the compacted SQL schema as loaded here. At 150 feeds the import takes 55 s
  against 425 s, the first build 85 s against 439 s, a 0.5 % update of every feed 59 s against
  212 s, and the full rebuild of the largest bundle 46 s against 275 s.
* **Other writers are not held up.** The control store's longest transaction is tens of
  milliseconds. In the matrix a second writer's worst commit stayed under half a second; in
  side runs that shared the machine with other runs it reached 1.0 to 2.5 s, for a reason not
  established. In the SQL layouts feed and build transactions hold the single writer for
  seconds: the second writer's worst commit was 1.2 to 11 s in `sql-compact` and 18 to 26 s in
  the current schema.
* **Requirement 5 by construction.** A run or a build writes new files and becomes visible in
  one small transaction. There is no undo journal and nothing to roll back: recovery after an
  aborted process was a directory listing, 16 to 36 ms.
* **History without copies.** Every retained version is answered from the same files; an
  explanation at the first version costs what it costs at the newest.
* **Cleanup is unlinking files.** Nothing accumulates that a vacuum must later reclaim, and
  the only rewriting job, the fold, is bounded by one feed.

Why not the others:

* **`sql-current`** (the maintenance fixes alone) keeps the size: 289 to 355 bytes per entry
  are the table and its eleven indexes, and a first build of the issue's two lists writes
  12.6 GiB. Bounding the log and finishing the vacuum, which the fixes do, change neither.
* **`sql-compact`** is what SQLite can give in size: four to five times smaller than today,
  every requirement met, no undo journal. It is still 4.3 to 5.7 times the text. As loaded
  here it writes 6 to 58 times what the segment files write (the ratio grows with the number
  of feeds) and its transactions are seconds long. A loader that sorts by key and commits less
  often would narrow both, at the price of longer transactions; it would not close them: every
  row still goes through the log and into two B-trees.
* **`sql-gen`** publishes a full build faster than `sql-compact` (86 s against 147 s at 50
  feeds) by writing a second copy of the key set. Size, import and incremental cost are those
  of `sql-compact`.
* **`snapshots`** is the simplest file layout and as small as `segments` while one snapshot per
  feed is kept. But every run rewrites the whole feed (a 0.5 % update of 50 feeds writes
  219 MiB where `segments` writes 114 MiB), every older run a retained version still needs is
  another full copy (213 MiB against 170 MiB at the end of the 50-feed run, growing with the
  versions kept), and an incremental build has to compare two snapshots to find what changed
  (25 s against 11 s at 50 feeds).
* **`segments` without compression** reads faster: a browse page takes 1 to 1.4 ms instead of
  about 6 ms and an explanation at 150 feeds 1.2 ms instead of 1.8 ms (both without the
  registry); imports take a fifth to a third less time. Compressing the blocks makes the store
  a third smaller, 284 MiB against 438 MiB after the first build at 150 feeds and 289 MiB
  against 445 MiB at the end of the run (156 MiB), and writes a third less. Gzip of the kept
  downloads is a separate saving that either layout can have (255 MiB to 87 MiB there);
  `segments-z` was measured with both, and the "everything" figures mix them. Interactive
  reads stay within milliseconds either way and runs are background work, so the choice goes
  to the smaller store. The block format carries a codec tag per block, so both kinds of block
  are readable by the same reader.

An embedded key-value engine (an LSM such as RocksDB, or another B-tree store such as LMDB or
redb) was considered and not built. An LSM adds a memtable, a log and background compaction to
what is measured here as sorted immutable files, none of which this workload uses: there are no
point writes, a run is one sorted batch, and publication is already atomic through `core.db`.
Another B-tree store keeps its pages uncompressed and, updated in place, pays the page rewrites
measured for SQLite's B-trees. Either would be a new dependency of core; the segment format
needs none (DEFLATE, CRC-32 and BLAKE3 are already in the workspace).

Segment blocks as BLOB rows in a second SQLite file were considered too: the same blocks, one
row each, so the same size, with publication inside a transaction and no file names to manage.
It was not built. Every block would be written twice, to the log and to the database; the
pages of a replaced segment would go to the free list and wait for a vacuum, which is the
maintenance this design removes; a reader would hold a read transaction for as long as it
reads, and a long one holds back the checkpoint; and the format code (blocks, indexes,
filters, merge, fold) is the same either way. Immutable files give the same atomic publication
through one small transaction in `core.db` without those costs.

## Target layout

What the build implements. The benchmark's `src/segstore.rs`, `src/kvseg.rs` and `src/files.rs`
are the measured prototype of the format. Core's implementation is written to the workspace's
lints (no lossy casts, no `unwrap`) and differs from the prototype where this section says so.
Most of those differences come from the independent review; they are part of the design, not
options.

### Files

```text
<data>/core.db                       control store, and every table that is not entries or keys
<data>/feeds/<dir>/<seq>-b.seg       base segment (first run, fold, rebuild)
<data>/feeds/<dir>/<seq>-d.seg       delta of one run
<data>/feeds/<dir>/<seq>-m.seg       merged deltas
<data>/bundles/<dir>/<seq>-b.kv      compiled key set of the bundle's head, base
<data>/bundles/<dir>/<seq>-d.kv      compiled key set, delta
<data>/bundles/<dir>/<seq>-i.kv      address runs of the bundle's head
<data>/blobs/<aa>/<blake3>           as today
<data>/blobs/<aa>/<blake3>.gz        a `download` or `manual_file` blob, stored gzip
<data>/staging/                      files being written, sort runs and spools; emptied at start-up, as today
```

* `<dir>` and `<seq>` are numbers the control store allocates and never reuses. Every file has
  its own `<seq>`, so a second fold or merge at the same head run cannot produce the name of a
  file that exists or is still being read. The letter is for people; nothing parses it.
* A file is written in `staging/`, synced, renamed into place, and its directory synced.
  Creating a feed's or a bundle's directory syncs its parent. No file is modified after that.
* `core.db` is opened with `synchronous = FULL`, as today, so a publishing commit is on disk
  before any file it replaced is unlinked.
* How a blob is stored is in its file name (`.gz`); the name before it stays the BLAKE3 of the
  content, and no column records the encoding. A blob the edge API also serves under another
  kind is stored plain.
* The store reaches the file system through one small trait (create, write, sync, rename, sync
  directory, unlink, open, read at). Its test implementation keeps unsynced data apart and can
  drop it at any call; the crash tests run on it.

### Segment file (`PKSEG001`)

Integers are little-endian or LEB128.

```text
magic
run table            the time of every run the file's records name
plain-name section   blocks of the plain blocking name rules, in (key, identity, id) order
other-DNS section    blocks of every other DNS rule (exceptions, rules with a value, host
                     mappings, patterns, `$badfilter`), in the same order
address section      blocks of the address rules, in (family, first address, last address, id) order
browser section      blocks of the browser rules (the list files read only these)
id index             chunks of 1024 (id → section, block), sorted by id, delta-coded
key filter           64-byte Bloom blocks, about 10 bits per distinct key, 6 probes in one block
index block          per section the first key or address, offset and length of every block; the id chunks
footer               counts, id range, newest adding and closing run, section offsets
BLAKE3               of everything before it
```

* **Block**: about 8 KiB of records, stored as a codec tag, the bytes (raw DEFLATE, level 3),
  and a CRC-32 of both. Every read checks the CRC.
* **Every other part is framed the same way.** The run table, the id chunks, the key filter,
  the index block and the footer each carry a CRC-32 that is verified when the part is loaded.
  Nothing is read from a segment without a checksum check. The file's BLAKE3 is also recorded
  in the control store and checked by the scrub.
* **Record**: the key front-coded against the previous record, rule type and kind, flags, the
  entry id, the line number, the run that added it, and only when present: the run that closed
  it, the last run that listed it where that is not implied (an aggregate-mode entry every run
  still lists was last seen by the run asked about; a replace-mode entry, as today, by the run
  that added it), a first-seen time that differs from its run's, the dropped time of an
  aggregate-mode entry, and the raw text and value. Raw text and value are stored as a template
  number when the text is exactly what the template renders from the key (`||name^`,
  `0.0.0.0 name`, a bare name, …) and verbatim otherwise, so the raw text read back is always
  byte-for-byte the line.
  A hosts line with several names is the exception: each of its entries has the line's address
  and its own name, as written, for its raw text (`0.0.0.0 name`), not the whole line. The whole
  line in every entry would take space growing with the square of the line (about 1 GiB for one
  of 64 KiB), and an export, which writes each entry's raw text, would repeat the line per name
  and list names the feed no longer has.
  A Suricata rule whose header lists several addresses is the same: each of its entries has a
  rule for its own address alone as its raw text, the address written as the entry's key, with
  the rule's action, direction, `gid`, `sid` and `rev` and no other option
  (`alert ip any any -> 192.0.2.1 any (sid:1; rev:2;)`). The entries share the `sid`, so each
  still names the rule it came from; `/lists/<bundle>.rules`
  serves the rules as downloaded, not this text.
* **Newest wins**: a feed is its base plus its deltas, oldest first. A delta holds the complete
  new state of every record a run touched (added, closed, re-listed, no longer listed, earlier
  first-seen). The state of an entry is its record in the newest segment that has one. An entry
  was live at run `r` when `first_run ≤ r` and it was not closed at or before `r`; that answers
  every retained version from the current files, with no per-version copies.
* **Addressing**: an entry is (feed, id). Every reader that yields an entry yields its raw text
  and line with it, so the id-only lookup of today (`compiler::source::raw_of`) is not needed
  by its callers; for an id with no feed at hand, the id range each run reserved is recorded
  with the run, and id → run → feed is one indexed lookup. The same range answers "the entries
  a run added" for retroactive attribution: they are the ids of its range, found through the id
  index.
* **Address rules** have their own section in address order. Its block index is the address
  index: an explanation probes it once per prefix length, as core probes `ip_first` today, and
  a bundle's address rules in address order are a merge of its members' sections.
* **Differences from the prototype's format.** The prototype has two sections (rules of kind
  `name`, everything else) and a separate fixed-size address index that it reads without a
  checksum; the target has the four sections above. Its first section holds every rule of kind
  `name`; the target's holds only the plain blocks (no exception level, no value), so that
  everything today's partial indexes select (`feed_entries_special`, `_rewrite`, `_entity`,
  `_allow`) is in the small section and found by one pass over it. Only its blocks carry a
  CRC; the target checks every part. It computes a run's time from its number; core's runs
  have wall-clock times and `feed_runs` rows are retained for a limited time, so a segment
  carries the time of each run its records name (twelve bytes per distinct run). And it does
  not store last-seen, which the entries API and the export expose; the benchmark's digests
  will compare it once a layout drives core's store.

### Compiled key set (`PKKV0001`)

What `bundle_keys` holds today, and like it only for the bundle's head: the compiled value of
every key, sorted by key, in 8 KiB blocks (the same framing and checksums), with a block index
and a key filter. An incremental build writes a delta file of changed and deleted keys; a view
is base plus deltas, newest wins. More than eight deltas are merged into one, which keeps their
deletions, as the base may have the names. Deltas that reach a quarter of the base are merged into a
new base; a build that changes at least half of the keys writes the new base directly. A build publishes the head's new list of files, and
the files it replaced are unlinked: retained older versions are explained from the feeds'
segments, not from key sets. (The prototype keeps key-set files per retained version.)

A record is the key, its compiled value, and the placement core keeps beside the value today:
part (hot or cold), tier and rank time. The shard is not stored: it follows from the key's hash
and the shard directory in `bundle_shards`.

It serves the incremental build (old value, ancestors' flags), tiering, and the DNS oracle of
`lists/`, which asks many point lookups and range probes with a flag mask. Point reads go
through the key filter and a small cache of decoded blocks, and a caller with many keys probes
them in sorted order. Reads that are index ranges today and are not in key order (the keys with
rich rules, the auto keys of a re-rank) become a pass over the view with a
filter. The bases of a full build are written from one external sort of the key set by (shard,
key); the prototype makes one pass over the key set per four shards. A hit's key is looked up
by the key `bundle_key_hits` records with the hash.

### Address runs

What `bundle_ip_ranges` holds today, the folded runs of each IP shard of the bundle's head,
follows the key set into a file of the same format, `<seq>-i.kv`. The address pass visits every
run in (shard, first address) order whenever address rules may have changed, writes them, and
compares each shard with the previous file as it goes, the set checksum first, as today. Its
input, the bundle's address rules in address order, is a merge of the members' address
sections, in place of the `bundle_build_ip_rules` table. This part is designed, not measured:
every layout of the benchmark compiled address rules in memory. (As built, the rules go through the
store's sorter instead: record 0060 §8.)

### Raw downloads

Core today keeps every download a retained `feed_runs` row names, for `retention.raw_downloads`
(72 hours). With the history in the segments a download is no longer needed to answer for an
older run, so fewer are kept, and all of them gzip:

* the download of the feed's head run, always: a damaged feed is rebuilt from it;
* what holds a download today whatever its age: a held run still waiting, a pending import, a
  `manual_files` row;
* earlier downloads only while their run is inside `retention.raw_downloads` or a retained
  bundle version records it, and never more than `retention.raw_downloads_previous` of them per
  feed (a new setting, default 2), the newest first.

Downloads are content-addressed, so a check that fetched the same bytes again adds nothing.

### Control store

In `core.db`, edited in place in `db/schema.rs` (no existing installs):

```sql
-- The next directory or file number. Never reused.
CREATE TABLE store_seq (next INTEGER NOT NULL) STRICT;

-- One row per feed store: a live feed's, or a deleted feed's until retention removes it.
CREATE TABLE feed_store (
    dir INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL UNIQUE,     -- the feed; its tombstone id once it is deleted
    origin_id TEXT NOT NULL,          -- the id it had while it lived: what versions recorded
    first_run INTEGER NOT NULL DEFAULT 0,
    head_run INTEGER NOT NULL DEFAULT 0,
    open_by_type TEXT NOT NULL DEFAULT '{}',
    floor_run INTEGER NOT NULL DEFAULT 0,   -- a version that recorded an older run is unavailable
    closed_run INTEGER                -- set when the feed is deleted: nothing is live from it on
) STRICT;
CREATE INDEX feed_store_origin ON feed_store(origin_id, first_run);

-- One row per segment of a store, oldest first.
CREATE TABLE feed_segments (
    dir INTEGER NOT NULL,
    position INTEGER NOT NULL,
    file TEXT NOT NULL,
    kind TEXT NOT NULL,               -- base | delta | merged
    run INTEGER NOT NULL,             -- the newest run whose changes the file holds
    records INTEGER NOT NULL,
    open INTEGER NOT NULL,
    closed INTEGER NOT NULL,
    min_id INTEGER NOT NULL,
    max_id INTEGER NOT NULL,
    max_first_run INTEGER NOT NULL,
    max_removed_run INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    blake3 BLOB NOT NULL,
    PRIMARY KEY (dir, position)
) STRICT, WITHOUT ROWID;

-- The next entry id. A run reserves a range in one short transaction and records it.
CREATE TABLE entry_ids (next INTEGER NOT NULL) STRICT;
ALTER TABLE feed_runs ADD COLUMN first_id INTEGER;
ALTER TABLE feed_runs ADD COLUMN id_count INTEGER;
CREATE INDEX feed_runs_first_id ON feed_runs(first_id) WHERE first_id IS NOT NULL;

-- Per bundle: its directory and the files of its head (key set, address runs), oldest first.
CREATE TABLE bundle_store (
    bundle_id TEXT PRIMARY KEY,
    dir INTEGER NOT NULL UNIQUE,
    files_json TEXT NOT NULL DEFAULT '[]'
) STRICT;
```

(The `ALTER` statements show the delta; in `schema.rs` the columns go into the `CREATE TABLE`
statements. `feed_runs` also gains the run kind `rebuild`.)

Removed: `feed_entries` and its eleven indexes, `feed_entry_undo`, `bundle_keys` and its five
indexes, `bundle_ip_ranges`, and the per-key and per-rule work tables of a build:
`bundle_build_keys`, `bundle_build_ops`, `bundle_build_fresh`, `bundle_build_ip_rules`,
`bundle_build_ip_runs` and `bundle_build_rank`, whose contents become sort files and spools
under `staging/`. The run register (`feed_runs`, `feed_run_ids`, `feed_runs_open`), the
version, shard and blob tables, `bundle_builds`, `bundle_build_blobs`, `bundle_key_hits` and
`bundle_psl_hits` stay: they are small, or written a row at a time.

### Views and readers

Core is one process. Each feed has one immutable view in memory: its opened segments, its head
run, floor run and closed run, and its open-entry counts. A publication builds the next view
and swaps it in after its transaction has committed. A reader clones the `Arc` once and takes
everything from it, so the segment list and the counts never come from two moments, it can
never see a half-written run, and it does not block a writer or a checkpoint. A replaced
segment is unlinked when the last view that names it is dropped.

A reader asked about a run below the view's floor, or about a run older than a rebuild of the
store, answers "unavailable", which every caller keeps apart from "no match".

The registry of views also holds, per open segment, its block index and, while memory allows,
its key filter: at most 64 MiB of filters. A filter that doesn't fit is not loaded, and its
segment is searched through its block index; there is no direct probe of the file. Filters
that went unused for 65,536 reads make room for another, the least recently used first, and so do
larger ones for a smaller one: only the few largest segments go without. Dropping one that is still
in use for another of its size would have a build, which asks every segment for each key, read
whole filters again for every key. The registry caches bundle versions by head, as
`logs/replay.rs` does today, so an explanation touches the control store for nothing and a
file only where a filter says the key may be there, or where the filter didn't fit.

The registry's gate also keeps a cache, shared by every reader, of the data blocks it has
inflated and the id chunks it has decoded: at most 32 MiB in all (`BLOCK_CACHE_BYTES`). A
build looking up neighbouring ids, and log attribution reading the raw text of each match, find
them there instead of reading and inflating the file again. Entries leave the cache only to make
room for new ones, so a cache filled once stays filled while core is idle.

File handles: core raises its soft limit on open files to the hard limit at start. A job holds
the handles it is using for as long as it uses them, whatever their number; the registry
closes idle handles beyond 512, least recently used first, and reopens them on demand.

| read | how |
|---|---|
| explanation of a name at a version | for the name and each parent: the key filter of each segment of each member feed, a block read where the filter says maybe or didn't fit, records live at the run that version read |
| explanation of an address | the address section's block index of each segment that has address rules, one probe per prefix length |
| entries added by a run (retroactive attribution) | the run's id range, through the id index |
| browse a feed | by id, as today: the id indexes give the next ids, each read from the newest segment holding it. Key order would read one or two blocks per page instead of up to a hundred; it replaces id order only if it measures better after the build |
| search a feed | a pass in key order that stops when a page of matches is full; the cursor is the last match's position. A term with fewer matches than a page reads to the end of the feed (0.8 to 0.9 s for 2 000 000 entries), and so does an exact count of matches |
| export a feed | one sequential pass, sorted externally by (first seen, line, id) |
| the browser rules of a feed | the browser section |
| key lookups of the DNS oracle | the bundle's key-set view, through its filter and block cache |

### Publication

Everything that changes what readers see goes through one function, for runs, merges, folds,
rebuilds, deletions and builds alike:

1. the new files are durable (synced, renamed, directory synced);
2. one transaction on `core.db` checks that what the job read is still current, and writes the
   rows;
3. the view is swapped;
4. subscribers are told (edges, list files, warnings), as a build's commit tells them today;
5. replaced files are unlinked once no view names them.

A failure before the commit of step 2 leaves files no row names, which the start-up sweep
removes. After it the publication is complete on disk; start-up builds the views from the rows
and removes what they no longer name.

### A feed run

1. Register the run (`feed_run_ids`, `feed_runs_open`), as today. The download is a blob, as
   today, written gzip as it arrives.
2. Parse the blob with `picket-rules` and sort the parsed entries by identity in an external
   sort with a 32 MiB buffer; runs spill to `staging/` as DEFLATE streams. Duplicate lines
   collapse, the first occurrence's line number and the earliest first-seen time win.
3. Merge-join the sorted run with the feed's current view (one forward pass over both). The
   outcome per identity: unchanged, new, closed (replace mode), no longer listed, dropped or
   re-listed (aggregate mode), earlier first-seen. Only changed records go to a spool file; the
   per-type counts are complete when the pass ends.
4. Gates (parse errors, entry counts, change ratio) judge those counts. A run that is held or
   rejected ends here: it has written temporary files and its blob, nothing else. The ratio
   against a held run is the same join against the held blob's sorted parse. A held blob that
   cannot be read, or whose text fails its hash check, gives no comparison: the candidate holds
   afresh and supersedes the old run, with its own confirmation time.
5. Reserve the id range for the new entries in one short transaction, now that their number is
   known. Ids are assigned in (rule type, first occurrence) order, as core assigns them today; a
   bitmap of one bit per parsed line gives each new entry its rank. A run that fails later
   leaves a gap in the ids, which is harmless.
6. Write the delta segment from the spool.
7. **Publish.** The transaction first checks that the feed's store is still the directory the
   run read, is not closed, and has the head run the run joined against; a feed deleted, or
   deleted and created again, while the run worked fails the run. It then appends the delta to
   `feed_segments`, sets `head_run` and the open-entry counts in `feed_store`, completes the
   run in `feed_runs` with its counts, its blob and its id range, deletes the `feed_runs_open`
   row, and writes whatever else the final transaction of a run writes today (policy drops, the
   provider's `last`, alerts).
8. Afterwards, as jobs of their own: a merge or a fold if the thresholds say so (below).

A run that changes nothing writes no segment; the transaction of step 7 only records the run.
A run that fails at any step, a full disk included, removes its temporary files; it has
published nothing, so there is nothing to undo.
The variants of a run (an import, the confirmation of a held run, a format edit that replaces
in every mode, `drop` types, rule-policy drops) change what the join decides for an identity,
not the protocol.

A run is a sequence of bounded steps, as a build is, and so are a merge, a fold and a scrub:
the job yields between steps, keeps its sorter, spools and cursors while it waits, and does
not survive a restart.

### Deleting a feed

In the deleting transaction the feed's `feed_store` row gets `closed_run`, the run id allocated
for the deletion, and its `feed_id` becomes the tombstone id core uses today (`<id>#<run>`). No
entry is rewritten: every entry of a closed store is closed at `closed_run`. The id is free at
once; a feed created under it gets a new directory and a new row.

A bundle version records feed id → run id. The run is resolved to a store by the run id, never
by the feed id alone: it is the row whose `origin_id` is the recorded id and whose runs, from
`first_run` up to `closed_run`, include the recorded run. So a version built before the
deletion still replays the deleted feed after a feed of the same id exists again. Retention
removes a closed store's rows and directory when nothing in its floor set (below) records one
of its runs. The chunked job that closes a deleted feed's rows today has nothing left to do.

### A build

A build takes the view of every member feed at its start and works on those files; a feed run
that publishes meanwhile does not disturb it, and the version records the runs it actually
read. The runs it has taken hold the members' floors until it ends.

* **Full** (first build, or after the compiler's inputs other than feed entries changed): a
  k-way merge with a heap over the member feeds' two DNS sections, both in key order, gives
  every key in order with its rules; the key pass writes a new key-set base, and the shard
  bases through `picket-bundle` from one sort of it by shard.
* **Incremental**: the changed keys are the keys of records added or closed after the run the
  previous version read, taken from the segments whose footer says they hold such records
  (normally the newest deltas), sorted and de-duplicated externally. The key pass walks them in
  order, seeking forward in each member feed, and looks up old values and ancestors in the
  head's key set. It writes a key-set delta and one shard delta per changed shard.
* **Publish**: after the blobs and key-set files are synced, one transaction inserts the
  `bundle_versions` row with its `feed_runs_json`, as today with the blob references, and sets
  the bundle's `files_json`.

A build stays a sequence of bounded steps: a cursor resumes after the last key it handled, as
today's paged statements do, and the sorters and spools stay under `staging/` between steps.
Like today's work tables they do not survive a restart, which starts the build again.

The compiler's readers of `feed_entries` (`compiler/source.rs`) map onto the files like this:

| read | index today | after |
|---|---|---|
| the rules at one key, the keys below a key, a feed's entries in key order (`key_rules`, `below`, `descendants_page`, `keys_page`, `keyed_blocks_page`, `numeric_keys`) | `feed_entries_key`, `feed_entries_lookup` | a seek or a range in the member's two DNS sections, merged: both are in key order. IP literal rules are keyed by their address text, as today, and found at a numeric key by a second lookup, as `key_rules` does |
| patterns, rewrites, entity rules, exceptions and `$badfilter` (`patterns`, `rewrites`, `entity_rules`, `cancellers`) | the partial indexes `feed_entries_special`, `_rewrite`, `_entity`, `_allow` | one pass over the member's other-DNS section, filtered on kind, flags and value; held in memory up to today's caps |
| address rules (`ip_rules`, `ip_page`) | `feed_entries_special` | the member's address section, already in address order |
| entries added or closed by a range of runs (`changed_page`) | `feed_entries_first_run`, `feed_entries_removed` | the segments whose footer names runs after the one the previous version read |
| a feed's rules in line order (`order_page`) | none: SQLite sorts the feed | one pass, sorted externally by line |
| raw text and line of an entry (`raw_of`) | primary key | they come with the entry (Addressing) |

### Merging, folding, retention

* More than eight deltas: they are merged into one (`-m.seg`); cost proportional to the deltas.
* Deltas at a quarter of the base's bytes, or closed records at a quarter of the base's records:
  the feed is **folded** into a new base, a sequential rewrite of one feed. A fold drops a
  closed record when no retained reader can ask about a run at which it was live: its closing
  run is at or below the store's floor.
* **The floor** of a store is the oldest of: the runs retained bundle versions record; the runs
  each bundle's last build records (`bundle_builds.feed_runs_json`, which the next incremental
  build replays from); the runs builds in progress have taken; and the first run inside
  `retention.feed_entries`.
* A merge or a fold reads the segments of the view it started from and publishes by
  compare-and-swap on exactly those: its transaction replaces those rows, and only if every
  one of them is still there. A run that published a delta meanwhile is unaffected; its delta
  stays after the new file. If another job replaced any of them, the result is discarded.
  Interrupted, a merge or a fold leaves a file in `staging/` and nothing else. Both are
  restartable, bounded by one feed's size, run in bounded steps and hold no lock.
* Dropping a bundle version removes its row and the blobs no retained version names. Key-set
  and run files belong to the bundle's head and are replaced by builds.
* **Scrub**: the maintenance pass reads every segment through, in bounded steps, and compares
  its BLAKE3 with `feed_segments.blake3`. A segment that fails, or a part that fails its CRC
  on a read, marks the feed damaged.
* **Rebuild**: a damaged feed is repaired by a run of kind `rebuild`. The head run's download,
  which is always kept, is parsed again and joined with what the intact blocks of the damaged
  segments still give: an entry found there keeps its id and first-seen time, the others get
  new ones. The result is a new base. Gates and retroactive attribution skip a `rebuild` run,
  because its entries are not new, and the store's floor moves to it: a version that recorded
  an older run of that feed is answered "unavailable".

### Start-up

1. Runs still in `feed_runs_open` are marked failed.
2. Every file a row names is checked: it exists, has the recorded length, and its footer
   loads. A feed with a missing or unreadable segment is marked damaged and rebuilt; a bundle
   with a missing or unreadable key-set or run file gets a full build.
3. Every file under `feeds/` and `bundles/` that no row names is unlinked; `staging/` is
   emptied, as today.
4. Blobs no version names are collected, as today.

Nothing is replayed and nothing is undone: an interrupted run or build never changed a row a
reader uses.

## Budgets

From the measurements above; `segments-z` unless said otherwise. The build re-measures them on
core's implementation (last section).

Memory. The store's buffers are fixed sizes, whatever the feed:

| what | bound |
|---|---|
| sort of a run's parsed entries | 32 MiB of entries in memory, the rest in sorted runs under `staging/`; one 64 KiB reader per run when they are merged |
| segment writer | one 8 KiB block per section; 8 MiB each for the id-index sorter, the filter-hash sorter and the spill of the smaller sections; the key filter while it is filled, at most 16 MiB |
| per entry, while a run is written | one bit (the new-entry rank) and about 0.3 bytes (the block index: about 90 bytes per 8 KiB block) |
| a reader | one block per section of each segment it is positioned in |
| an open segment in the registry | its block index, about 0.3 bytes per entry (about 4 MiB for the 12 million entries of the 150-feed workload), and its key filter, 10 bits per distinct key (14 MiB there, measured); filters are capped at 64 MiB in all |
| the registry's block cache | inflated data blocks and decoded id chunks of any open segment, shared by every reader: at most 32 MiB in all, held while idle (#359: about 19 MiB after a restart in the workload's standard profile, filled by log attribution) |
| key-set reads | the block index and filter of each key-set file, and a cache of decoded blocks of at most 8 MiB per bundle being read |
| a build | a 32 MiB sorter for the changed keys, one block per section of each member segment, one block per key-set file; and what the compiler holds on its own (the shard being encoded, the pattern rules up to their cap, the address fold's page), which this record does not change |

The budget of the whole is the registry plus the buffers of every job that has started. The
heavy lane runs one job at a time, but a started job that a more urgent one preempts keeps its
buffers while it waits, so a preempted rebuild, a delta build and a feed run can hold theirs
together. Since #2127 up to two small builds or saved lists may also run beside a build that
takes long, and a build that finds that it is a large one gives back what it had read until its
turn comes, so large builds that wait hold no buffers.

Measured, whole process: imports peaked at 77 to 101 MiB with feeds of up to 2 000 000 lines,
whatever the number of feeds (95 MiB at 50 and at 150), and at 76 to 80 MiB with a feed of
10 000 000 lines; updates at 84 to 111 MiB up to 50 feeds and at 82 to 94 MiB on the large
feed. Builds peaked at 88 to 175 MiB up to 50 feeds and at 171 to 211 MiB with three bundles
of 7 000 000 keys each from the 10 000 000-line feed. The 620 to 685 MiB of the 150-feed
builds are the benchmark's in-memory compile of 345 000 address rules (Results, Memory), which
core does in pages. The SQL layouts were in the same range throughout. Every one of these is
one job at a time on a prototype without preemption.

Disk:

| what | measured | budget |
|---|---|---|
| segment files | 18 to 20 bytes per entry after a fold, without last-seen | up to 1.5× that between folds: deltas up to a quarter of the base, closed records up to a quarter |
| compiled key set (head only) | 4 to 6 bytes per key of each bundle, key and value only | plus the placement: about a byte for part and tier, a rank time for auto keys; 1.25× between merges; twice that while a full build is being published |
| raw downloads | 0.30 to 0.35× their text each, gzip; the benchmark kept one per feed | the head run's and at most `retention.raw_downloads_previous` (2) earlier ones per feed: at most about 1.05× the feed's text when all three differ |
| control-store rows | 0.6 MiB at 150 feeds, plus a log of at most 4 MiB | – |
| a run in progress: `staging/`, the new segment and the new download | with compressed sort runs, the first import of a 10 000 000-line feed (203 MiB of text) took 625 MiB, its updates 233 to 281 MiB; uncompressed, 795 MiB and 496 to 543 MiB | free space of 3.5× the largest feed's text |
| a fold | one more copy of that feed's segments, for its duration | – |
| published artifacts | the same in every layout | not changed by this record |

Open files: the soft limit is raised to the hard limit at start; idle handles are capped at
512.

## Cutover

There are no existing installs, so there is no migration: the one baseline schema (decision
0008) is edited in place, the entry and key tables are removed in the changes that add the
segment store, and a fresh `core.db` imports its feeds through the new path.
`retention.feed_entries` keeps its meaning
(how long closed entries stay answerable) and so does `retention.bundle_versions`.
`retention.raw_downloads` becomes the window in which earlier downloads may be kept, and
`retention.raw_downloads_previous` (default 2) caps them per feed.
(Note: `retention.feed_entries`, `retention.feed_runs`, `retention.raw_downloads`, and
`retention.bundle_versions` were later unified under `retention.short_term` while
`retention.raw_downloads_previous` remains separate.)

## The build

### Order

The review replaced a single switch-over by five steps, each with its own oracle:

1. **Stream 1C lands first**, with its endpoint-level tests for feeds, builds and retention,
   and with the issue's maintenance fixes, which the rest of `core.db` still needs: `PRAGMA
   incremental_vacuum` stepped to completion (`retention.rs:286` runs it through
   `execute_batch`, which performs one step) and a size policy for the log.
2. **The seam of #161, as a refactor that changes no behaviour**: an entry-source trait (the
   view of `compiler/source.rs`, and the direct reads of `feed_entries` in `compiler/warn.rs`,
   `compiler/guard.rs`, `compiler/assemble.rs`, `logs/replay.rs`, `logs/retro.rs` and
   `lookups/scope.rs`) and a key-set trait, with today's SQL behind both.
3. **Merge A: feeds on segments**, the compiler unchanged above the entry-source trait.
   Oracle: head ids and artifacts identical to the previous code on the same inputs, and a
   differential test that drives both entry sources with the same runs and compares every
   read.
4. **Merge B: key sets, address runs and the work tables.** The small relational work
   `compiler/assemble.rs` does on a build's operations may stay in a disposable scratch SQLite
   file if that lowers the risk. Oracle: head ids identical to merge A.
5. **One `publish()`** that owns the durable files, the transaction, the view swap and the
   unlink (Publication, above), with edges, list files and warnings subscribed to it.

### Modules

New: a segment store module in core (`store/`: segment and key-set formats, block codec,
filter, external sorters, views and their registry, publication, merge, fold, scrub, rebuild,
the start-up check, the file-system trait).

Changed, by what they do today:

| module | today | after | step |
|---|---|---|---|
| `db/schema.rs` | entry, undo, key and build work tables | those removed; `store_seq`, `feed_store`, `feed_segments`, `entry_ids`, `bundle_store` and the new columns added | A, B |
| `blobs.rs` | blobs stored as their bytes | `download` and `manual_file` blobs stored gzip under a `.gz` name, read through one decompressing reader | A |
| `feeds/check.rs`, `feeds/manual.rs` | store the download or the saved file as a blob | the same, through the compressing writer | A |
| `feeds/ingest.rs` | staging table, chunked upserts, close pass | the run of "A feed run" above, in bounded steps | A |
| `feeds/undo.rs` | reverts a run from the undo journal | removed: nothing to revert | A |
| `feeds/store.rs` | run and state rows | plus the publishing transaction and the segment rows | A |
| `feeds/purge.rs` | closes a deleted feed's rows in chunks, then moves its runs to the tombstone | `closed_run` in the deleting transaction; nothing to close | A |
| `feeds/retention.rs` | batched deletes of closed rows; raw downloads by age | computes floors; schedules folds; removes closed stores; the new download policy | A |
| `feeds/api.rs` | entry list, search, counts from `feed_entries` | the browse and search readers; counts from the view | A |
| `feeds/transfer.rs` | export and import through `feed_entries` | the export reader; import as a run | A |
| `compiler/source.rs` | reads a bundle's rules from `feed_entries` at a snapshot | the entry-source trait; then the merged cursor over the member feeds' segments | 2, A |
| `compiler/build.rs`, `compiler/store.rs`, `compiler/commit.rs` | stepped key pass over work tables, commit into `bundle_keys` | the key-set trait; then the key pass over the changed-key stream, key-set delta, publication | 2, B |
| `compiler/assemble.rs`, `compiler/guard.rs`, `compiler/warn.rs`, `compiler/api.rs`, `compiler/mod.rs` | read `feed_entries`, `bundle_keys` and the work tables | read through the two traits; then the segment readers, the key-set view and the build's change stream | 2, A, B |
| `compiler/ipfold.rs` | stages address rules in `bundle_build_ip_rules`; runs in `bundle_ip_ranges` and `bundle_build_ip_runs` | the same sweep, fed from the merge of the address sections; runs written to and compared with the bundle's run file | B |
| `compiler/tier.rs` | re-rank and promotions through `bundle_keys` and `bundle_build_rank` | a pass over the key set, the rank order from the sorter; a promotion looks the hit's key up in the key set | B |
| `compiler/retention.rs` | drops versions, blobs, key hits | the same; whether a hit's key still exists is asked of the key set | B |
| `logs/attribution.rs`, `logs/replay.rs`, `logs/retro.rs` | key and address lookups in `feed_entries`, entries by `first_run` | the explanation readers; entries added by a run from its id range; `rebuild` runs skipped | 2, A |
| `lookups/scope.rs`, `lists/mod.rs` | `bundle_keys` lookups; a feed's browser rules | key-set view with its filter and block cache; the browser section | 2, A, B |
| `retention.rs`, `scheduler.rs` | hourly deletes and vacuum steps | plus merge, fold, scrub and rebuild jobs in bounded steps; far less to vacuum | A |
| `config/export.rs`, `metrics/export.rs`, `settings.rs` | name the removed tables and their retention | follow the renames; `retention.raw_downloads_previous`; disk metrics by component (segments, key sets, downloads) | A, B |
| start-up (`main.rs`, `state.rs`) | undoes open runs | the start-up check; the open-files limit | A |

### Tests

* A crash matrix on the fault-injecting file-system trait: at every sync, rename, directory
  sync, commit and unlink of a run, a merge, a fold, a key-set merge, a rebuild, retention, a
  feed deletion and a build, drop what was not synced, start again, and compare with the state
  before the step or after it, never between.
* Interleaving tests on the manual clock: a run publishing during a fold, a fold during a
  build, a deletion during a run, delete then create again then explain the old version, a P0
  delta build between the steps of a rebuild.
* Property tests of newest-wins, merge, fold and the floor against a model.
* A fuzz target for the segment and key-set readers: a damaged file gives an error, never a
  panic.
* The differential test of merge A and the head-id oracles of merges A and B.
* Stream 1C's endpoint-level tests pass unchanged. The tests that move with the store:
  `tests/feeds.rs`, `feed_runs.rs`, `feed_transfer.rs`, `bundles.rs`, `compiler.rs`,
  `retention.rs`, `config_export.rs`, `logs_round2.rs`, `logs_tier_query.rs`.

### Measured again after the build

`tools/storage-bench` gained a `core` layout that drives core's store module (#213). Its results
are in the [summary](../benchmarks/storage-bench.md#cores-shipped-storage); the harness was
retired afterwards (#448). The plan was to measure these on it, because the comparison could not
or did not. The summary covers only part of the list:

* bytes per entry and per key with the real record (last-seen, placement);
* peak memory under preemption, and with the address fold at its cap;
* the latency of acknowledging logs during a large run, on an idle machine (the second-writer
  question the side runs left open);
* a P0 incremental build at 150 feeds, also right after a fold;
* a soak of at least 30 revisions under 72-hour retention: disk use and read latency over
  time, with merges, folds and many segments per feed;
* cold reads;
* retroactive attribution, a tier re-rank, a shard compaction and a profile's list build;
* start-up time;
* the disk use of a whole instance with its retained downloads.

## Consequences

Better:

* The store is about the size of the text it came from, at every number of feeds measured, and
  its growth is per entry, not per index.
* A run or a build writes about what it adds. Nothing is written twice into a log and a
  database, and nothing waits to be vacuumed.
* `core.db` stays small: its checkpoints are short and its other writers are not queued behind
  feed and build transactions.
* A run in progress is invisible everywhere, without an undo journal. Start-up recovery does
  not depend on how much an interrupted run had done.
* Deleting a feed and dropping history are file removals.

Worse, and what is done about it:

* **Point reads cost more than a B-tree lookup.** An explanation probes one key filter per
  segment of every member feed. With the filters in memory a name takes 0.20 ms at 50 feeds and
  0.41 ms at 150, which is what the compacted SQL schema takes and four times the current
  schema's 0.05 ms at 50 feeds; an address takes 0.9 and 2.6 ms. These are warm reads over at
  most four segments per feed. Attribution asks through the candidate cache `logs/replay.rs`
  already has, so the cost is paid once per distinct name and version.
* **A browse page costs 5 to 6 ms** instead of 0.1 ms: its hundred entries are in key order in
  the files, so a page inflates up to a hundred blocks.
* **Search results come in key order**, not id order, so that a search can stop at a full
  page; the cursor of a search page changes with it. A term with few matches reads the whole
  feed, as `LIKE` does today: 0.8 to 0.9 s on the largest feed, against 0.4 to 1.0 s in the
  compacted SQL schema.
* **Reads that are index ranges today become passes**: a bundle's exceptions, rewrites and
  patterns are a pass over the small section of each member feed, and a re-rank a pass over
  the bundle's key set. They are sequential and bounded by the feed or the bundle, and they
  run in builds, not in requests.
* **A second storage format to own.** Its files are versioned by their magic, every part is
  checked by CRC when it is read and the whole by BLAKE3 in the scrub, the readers are covered
  by property tests and a fuzz target, and a damaged feed is rebuilt from its head download.
  Entries are no longer visible to the `sqlite3` shell; the export endpoint reads them, and
  the store module ships a `dump` of a segment or key-set file as text.
* **A rebuilt feed loses its older history**: versions that recorded a run before the rebuild
  answer "unavailable" for that feed, and entries whose blocks were lost get new ids.
* **Publication spans files and a database.** The order (files durable, then one commit, then
  the view, then unlink) is in one function, `synchronous = FULL` makes the commit the single
  point of truth, and the crash matrix exercises every step of it on a file system that drops
  unsynced data.
* **A backup is the data directory**, as it already is with the blob store: `core.db` and the
  files it names. Files are immutable, so copying them while core runs is safe; a copy of
  `core.db` taken later than the files may name a file the copy missed, which the start-up
  check reports and a rebuild repairs.
* **Memory is bounded, not constant.** The registry's block indexes grow with the entries
  stored (0.3 bytes each), started jobs keep their buffers while preempted, and a run needs
  free disk for its sort runs.
