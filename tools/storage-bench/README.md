# storage-bench

The benchmark behind [decision record 0003](../../docs/decisions/0003-feed-storage.md) (issue
#149): how core should store feed entries, their history and the compiler's key set.

One driver runs the same workload against several storage layouts behind one trait
(`src/store.rs`). Every layout parses with `picket-rules`, compiles with `picket-bundle`, and must
produce the same bundle head ids, the same entry ids, first-seen times and raw text, and the same
answers to every query. `storage-bench compare` checks that before it prints a number, and fails
if two results disagree.

It is a measuring tool, not product code: it is its own Cargo workspace, is not built by the
repository's workspace, and nothing depends on it.

## Layouts

| name | what it is |
|---|---|
| `sql-current` | Core's schema at commit 4b93300: `feed_entries` with its eleven indexes, `bundle_keys` with five, the staging table, the undo journal, the work tables inside `core.db`, the same chunked statements (`src/sql_current.rs`). With the maintenance fixes only: `incremental_vacuum` stepped to completion and a bounded write-ahead log. |
| `sql-compact` | SQLite with a compacted schema: interned feed and bundle ids, packed type columns, raw text and value stored only when they cannot be rendered from the key, integer timestamps stored only when they differ from the run's, one key index, id ranges per run instead of per-feed indexes, `bundle_keys` as a `WITHOUT ROWID` table. Staging and every build work table live in a scratch database that is deleted after each run and build. A run is invisible until the feed's head moves; there is no undo journal. |
| `sql-gen` | `sql-compact`, with fresh and full builds written under a new generation number and published by switching the bundle's generation; the old generation is deleted in batches afterwards. |
| `snapshots` | Files: every run writes one immutable sorted segment holding the feed's open entries and keeps the run's source file. History is the retained snapshots. SQLite holds only the control tables (`src/control.rs`). |
| `segments` | Files: per feed one base segment plus delta segments. A run writes only what it changed; each record carries the runs it was added and closed in, so the current files answer any retained version. Deltas are merged at eight and folded into a new base at a quarter of the base. The compiled key set of a bundle is a sorted key → value file plus deltas. SQLite holds only the control tables. |
| `segments-z` | `segments` with DEFLATE-compressed blocks and the kept source gzip-compressed. |
| `core` | `picket-core`'s shipped storage directly (`src/core.rs`, depending on `apps/picket-core`): real `core.db` schema, segment feed store (`store::run`, `store::control`, `store::publish`, `store::maintain`), `entries::Entries` / `EntrySource`, `feeds::browse`, key-set files (`compiler::keyset::Keys` + `WorkDb` under `staging/`), gzip download blobs under `blobs/<aa>/<b3>.gz`, and `feeds::retention`. |

The file format of the segment layouts is described at the top of `src/segstore.rs` and
`src/kvseg.rs`, the publication and recovery protocol at the top of `src/files.rs`.

### What every layout does the same way

* Run numbers come from one counter; a run's time is a fixed epoch plus one hour per run, so
  results do not depend on the clock.
* Entry ids: the previous maximum plus one plus the entry's rank among the run's new entries in
  (rule type, first occurrence) order. Layouts that sort differently internally still assign
  these ids.
* Replace-mode feeds close entries missing from a run; aggregate-mode feeds mark them dropped
  and bring them back when listed again. The earlier first-seen time wins.
* A fresh or full build computes every key in sorted order; an incremental build computes the
  keys whose entries changed since the previous build plus the subtree under any key whose kept
  flags changed. Pattern, address and rich rules are compiled again on every build with the same
  code (`compile::special`); `compare` prints build times with and without that shared part.
* Retention keeps the two newest versions of every bundle and drops what only older versions
  could see.
* Each benchmark layout keeps the newest applied download per feed (gzip in `segments-z`,
  plain elsewhere). Core gzip-compresses downloads and keeps the head download plus up to
  `retention.raw_downloads_previous` (default 2) eligible earlier downloads. Core also keeps
  the newest download and downloads from held runs.

### Where `core` differs from the benchmark layouts

`core` drives `picket-core`'s shipped store code as-is rather than bending core to match the
benchmark prototypes:

* **Scratch directory.** A fresh `core` run accepts an empty directory or one created by this
  benchmark. Each run and recovery step holds Core’s exclusive directory lock.
* **Raw-download retention.** `core` runs core's download retention policy (`feeds::retention`,
  default `retention.raw_downloads_previous = 2` and 72 h window) and stores gzipped downloads in
  `blobs/<b3[0:2]>/<blake3>.gz` (classified as `sources` in disk breakdowns). On a three-revision
  workload this keeps up to three gzipped downloads per feed instead of one.
* **Closed-entry retention.** Core also preserves entries closed within `retention.feed_entries`.
  This can retain more history on disk after a fold than the retained bundle versions alone require.
* **Substring search order.** `core` answers a substring search with `feeds::browse::filtered`,
  which walks the feed in store order (section, then key) and stops as soon as `limit` (100)
  matches are found, instead of scanning the entire feed for the 100 smallest entry ids. The driver
  still verifies every returned row matches `q` with no duplicates, and `storage-bench compare`
  verifies that hit counts and all complete (< 100-hit) searches agree alongside all compiled heads,
  entry digests, explanations, unfiltered browse pages, exports, and per-run/per-build counts.
* **In-memory registry & key-set work file.** Core always keeps open segment views, a 64 MiB
  filter/512-handle gate, and key-set views in memory (like `segments-z` with `BENCH_REGISTRY=1`).
  Builds stage keys/ops in core's disposable `WorkDb` SQLite file under `staging/` (removed on
  build completion). Fresh builds assign staged keys to planned shards before writing bases.
  Incremental builds page changed keys through the same work file. Both persist compiled key sets (`-b.kv`, `-d.kv`, `-i.kv`) through
  `compiler::keyset::Keys` and `store::publish`. `maintain` scrubs both feed segments and bundle
  key-set files.

### Fidelity of `sql-current`

`sql-current` is a replica, not the application. The tables, columns, types and indexes are
copied from `apps/picket-core/src/db/schema.rs`; the ingest, close, build and undo statements follow
`feeds/` and `compiler/` at 4b93300, with the same 50 000-row chunks and 10 000-key steps. The
differences, each of which favours the replica or is neutral:

* Core's `TEMP` staging table becomes an attached file (`tmp/stage.db`) so its size can be
  measured; like the temp file, it keeps its high-water size while the connection is open and is
  reported as `scratch`.
* Fresh and full key passes decide ancestor pruning with the shared in-memory pruner rather
  than core's per-key ancestor queries (fewer statements than core runs).
* Incremental builds do not split shards and never reclaim rich sets.
* The write-ahead log is bounded (below); core at 4b93300 leaves it to SQLite's automatic
  checkpoints.

Three things core does are modelled by no layout, the replica included: tiering (every key is
hot), shard splits in incremental builds, and the stepped passes over pattern and address rules.
Every layout hands a bundle's pattern, address and rich rules to `picket-bundle`'s reference
compile in memory, where core compiles address rules a page at a time through work tables
(`compiler/ipfold.rs`) and keeps the runs in `bundle_ip_ranges`. So no layout carries those
tables, and every layout's build memory includes that compile: at 150 feeds, with 345 000 address
rules in the largest bundle, it is what the builds peak at (a trace of the first build of
`segments-z` there: 364 MiB while the bundle's non-name rules are held, 614 MiB in the reference
compile, nothing added by the key pass and the shard bases between them).

One difference does not favour it: the replica never runs `ANALYZE`, which core runs once a
day. Without statistics SQLite answers the entry-list statement (the browse query) on a large
feed by collecting the feed's rows and sorting them, hundreds of milliseconds to seconds per
page; with statistics it walks the primary key (0.1 ms median on HaGeZi, checked by hand on a
store kept after the import). The `sql-current` browse figures therefore describe a fresh
instance before its first `ANALYZE`, and the decision record does not use them. The other
statements are index lookups and writes that statistics do not change.

All three SQL layouts open the database the way core does (WAL, `synchronous = FULL`, 32 MiB
page cache, `auto_vacuum = INCREMENTAL`) and run under the same log policy: a `RESTART`
checkpoint between transactions once the log passes 64 MiB, and a truncating checkpoint after
every feed run and every build. Without it the second writer (below) keeps the automatic
checkpoints from ever restarting the log: an earlier run of `sql-current` on the 10-feed
workload ended with a 3.4 GiB log.

## Workloads

* `hagezi`: the two lists of the issue, `adblock/tif.txt` and `adblock/ultimate.txt` of
  `hagezi/dns-blocklists`, at commit `ab2e0f49…` (revision 0) and `fa79f66d…` (revision 1);
  revision 2 removes about 500 lines from and adds 500 lines to each list. One bundle over both.
  `fetch-hagezi.sh` downloads them into a cache outside the repository and checks the SHA-256s in
  `hagezi.sha256`.
* `scale-10`, `scale-50`, `scale-150`: generated (`storage-bench gen --feeds N`, seed 149,
  deterministic). Feed sizes run from 1 000 to 2 000 000 lines, most feeds small
  (`1000 × 2000^(u⁴)`). Half of every feed's names come from a shared universe a third the size
  of all feeds together, skewed so popular names are in many feeds; 18 % of entries are hosts
  under a listed name. Syntaxes rotate between adblock, hosts and plain lists; adblock feeds
  carry about 6 % exceptions, modifiers, rewrites, client rules, patterns, regular expressions,
  cosmetic lines and `$badfilter`; every seventh small feed is an address list (addresses, /24,
  /16, IPv6 /64); one feed in ten is aggregate-mode. Four bundles: all feeds, every second
  feed, the three largest, the smallest 60 %. Revisions: 0.5 % of every feed replaced; 10 % of
  every fifth feed replaced; 0.2 % of every second feed replaced.

* `large-feed`: `storage-bench gen --feeds 5 --largest 10000000`, the same generator with one
  feed of 10 000 000 lines (and four of 1 000 to 18 000). It is run on `segments-z` only, twice:
  as in the matrix, and with `BENCH_SORT_PACK=1`, which writes the sort runs of a feed run as
  DEFLATE streams. It answers two questions the matrix cannot: whether memory stays bounded at
  five times the matrix's largest feed, and what the sort runs cost in scratch space and
  written bytes.

On `scale-150` the baseline, `sql-current`, runs the import and the first build only
(`run --stop-after settle`, written to `results/first-build-only/`). Its whole run wrote
159 GiB in 45 minutes on `scale-50`; at 150 feeds the import and the first build alone wrote
246 GiB in 37 minutes, and the whole run would have written about 380 GiB on a disk shared with
other work, for a trend the three smaller workloads already show. The recorded run was watched
by a guard that would have stopped it with less than 8 GiB of disk free; the lowest was 13 GiB.
`summary.py`
checks such a run against the complete runs of its workload (entry digests after the import,
per-run counts, head ids and key counts of the first builds) before it prints its figures, marked
†, and leaves the measures that need later phases empty.

| workload | feeds | lines (revision 0) | source bytes |
|---|---|---|---|
| `hagezi` | 2 | 1 154 212 | 23.75 MiB |
| `scale-10` | 10 | 2 143 189 | 52.3 MiB |
| `scale-50` | 50 | 4 793 322 | 104.7 MiB |
| `scale-150` | 150 | 12 255 887 | 254.5 MiB |
| `large-feed` | 5 | 10 022 249 | 203.2 MiB |

## What a run does and measures

`storage-bench run` executes these phases in one process, each measured separately:

| phase | what happens |
|---|---|
| `import` | every feed's revision 0 is ingested into an empty store |
| `build-fresh` | every bundle is built for the first time |
| `settle` | the layout's maintenance (vacuum and checkpoint, or fold and scrub); the disk figure after it is the steady state |
| `update-N`, `build-N` | the feeds that changed in revision N are ingested, then the bundles containing them are built incrementally |
| (queries) | explanations, browsing, search and export, below |
| `build-full` | the first bundle is rebuilt in full over the existing version |
| `retain` | versions beyond the newest two are dropped with what only they could see |
| `maintain` | maintenance again |

Per phase:

* **Disk** by component (database, log, feed files, compiled-set files, kept sources, published
  artifacts, scratch), counted as allocated blocks, at the end of the phase and at the largest
  total seen by a sampler that walks the store directory every 100 ms. SQLite's unlinked
  temporary files (statement journals, sorter spill) are not visible to it.
* **Bytes written**: `write_bytes` of `/proc/self/io` (what reached the block layer).
* **Elapsed** wall time and **peak resident memory** (`VmHWM`, reset before the phase).
* **Longest write transaction** on the layout's durable database, and the commit latency of a
  **second writer**: another connection inserts one row into that database every 20 ms for the
  whole phase. It stands for core's other writers (query-log acknowledgements, settings saves)
  waiting behind feed and compiler transactions. In the file layouts the durable database is the
  small control store.

Queries, after the last revision, each answer hashed into the result:

* **Explanations**: about 240 names sampled from the feeds (each also with a `www.` label in
  front) and five names in no feed, and up to 41 addresses, asked against the first two bundles
  at their newest version and again at their first version (history); each pass is run twice.
  The answer is every member-feed entry at the name or one of its parents that was live at that
  version, with the entry's id, line, first-seen time and raw text.
* **Browse**: ten pages of a hundred entries in id order for the largest, a middle and the
  smallest feed. **Search**: three substring searches per feed (a frequent term, a term in no
  entry, a name). **Export**: each of the three feeds in full.

**The registry runs.** In the matrix the file layouts answer every explanation the expensive
way: the version's record and each member feed's segment list come from the control store (a
query and a JSON parse per member feed), and each segment's key filter is probed with a read of
its file. Core will hold all three in memory, in its registry of open segments. `BENCH_REGISTRY=1`
makes the file layouts do the same (forgotten whenever the store is written), and the `registry`
part of the matrix runs `segments-z` without and with it, back to back, on `scale-50` and
`scale-150`. `summary.py` checks that both give the heads, entries and query answers of the
matrix's runs.

`storage-bench crash` aborts the process (`abort()`, no cleanup) at four points — in the middle
of an update's ingest, just before its publication, in the middle of the following incremental
build, just before its publication — and then checks two things in new processes: that a reader
of the store exactly as the abort left it sees every feed and bundle head as they were before
the interrupted step, and that recovery restores that state. It records recovery time and disk
before, after the abort and after recovery. `abort()` kills the process and leaves the page
cache: the test shows that publication is atomic for a process that dies, not that the order of
`fsync`, rename and directory sync survives a power cut.

## What the results do not cover

An independent review of the method set these limits; the decision record repeats them and
lists what is measured again on core's implementation.

* **The SQL layouts' write and time figures are upper bounds.** `sql-compact` and `sql-gen`
  insert rows in file order into an index keyed by (key, feed), 50 000 rows per commit. The
  `chunk-500k` runs write a quarter as much in the import and half as much over the run, and
  inserting in key order would cut it further. Their sizes are what SQLite can give; their
  writes and times are what this loader gives.
* **The baseline's write figure is not the issue's.** The issue's SQL mock of the current layout
  wrote 5.07 GiB for the HaGeZi import, builds, one update and a full rebuild; the replica wrote
  26.6 GiB for the same phases. The mock's harness is not in the repository, so the difference
  was not bisected. Known contributors: the replica's builds (12.3 and 12.5 GiB) follow core's
  10 000-key steps, each its own transaction with `synchronous = FULL`, and the log policy
  checkpoints at 64 MiB, which writes a page into the database again in every cycle of the log
  that dirties it.
* **Three revisions, no soak.** Reads run over at most four segments per feed; the merge of more
  than eight deltas never runs; a fold runs outside `maintain` only where the 10 % update takes a
  feed's deltas past a quarter of its base. Retention is by count, not by time.
* **Reads are warm.** Every file has just been written when it is read.
* **Interruption is `abort()` at four points**, none of them in a fold, a merge, a key-set merge,
  retention or a feed deletion.
* **The compiler is not modelled** (Fidelity, above): tiering, shard splits, the stepped address
  fold, warnings and the guard, the DNS oracle of `lists/`, retroactive attribution. The
  benchmark validates the storage format, not a rewrite of the compiler on it.
* **`hagezi` has no address rules**: its address explanation is one query for an address in no
  feed.
* **The second writer's latency on the control store** stayed under half a second in the
  matrix. In five of the six side runs of `segments-z`, which overlapped other runs of the
  benchmark, its worst commit was 1.0 to 2.5 s (p99 up to 190 ms); the cause was not established.

## Running it

```sh
tools/storage-bench/build.sh                      # release build into <repository>/target
tools/storage-bench/matrix.sh                     # everything under results/ (hours)
tools/storage-bench/matrix.sh workloads hagezi    # or only some parts

# one workload, chosen layouts, three repeats:
tools/storage-bench/run.sh target/bench/workloads/hagezi /tmp/out 3 sql-gen segments

# the tables of one workload (fails if the results disagree):
target/release/storage-bench compare tools/storage-bench/results/hagezi/*.json

# every results/*.md, the cross-workload summary included:
tools/storage-bench/report.sh
```

Stores and generated workloads live under `target/bench/` (ignored by git); every store is
deleted when its run ends. `BENCH_BIN` points the scripts at a copy of the binary, so a rebuild
does not change it under a running matrix. `BENCH_TRACE=1` prints where a build of the file
layouts spends its time, with the resident memory after each step and the peak so far. `BENCH_SQL_CHUNK=N` changes the SQL layouts' rows per
transaction (the `chunk-500k` results). `BENCH_SORT_PACK=1` compresses the file layouts' sort
runs (the `large-feed-packed` results). `BENCH_REGISTRY=1` holds versions, segment lists and
key filters in memory (the `registry` results). The three switches are off by default, so every
result of the matrix proper comes from one code path.

## Results

[`docs/benchmarks/storage-bench.md`](../../docs/benchmarks/storage-bench.md) has the conclusions.
The raw runs and generated tables behind it are in git history at
`15fde24e4ca3fa240399a6d4ca4b426e0e4cbd16`. `results/` is ignored by git: record a new campaign's
conclusions in `docs/benchmarks/` and attach its raw output to the issue or CI run.

The scripts write:

`results/<workload>/<layout>-<n>.json` is one run; `results/crash/` the interruption tests;
`results/chunk-500k/` the two compacted SQL layouts on `scale-10` with 500 000 rows per
transaction instead of 50 000; `results/large-feed/` and `results/large-feed-packed/` the
one-large-feed runs; `results/registry/` the registry runs; `results/first-build-only/` the
baseline's bounded run on `scale-150`. `results/<name>.md` is the output of `compare` for each
workload, with the
range of the repeats in every cell; `results/summary.md` (written by `summary.py`) has one table
per measure with the workloads side by side, and is what the decision record
(`docs/decisions/0003-feed-storage.md`) quotes.

The recorded results were measured on a 4-CPU, 15 GiB virtual machine (Linux 6.18, ext4 on a
virtual disk) shared with other builds; the load average at the start of every run is in its
result file and was between 2 and 18. Repeats are there to show the noise: where a table gives
`a (b–c)`, `a` is the median and `b–c` the range. Disk figures do not depend on the load;
elapsed times and the second writer's latencies do. Written bytes depend on it a little: a
temporary file deleted before the kernel wrote it back is never counted, and how many are
depends on timing.

Which code measured what, by the subject of the commit (hashes change when the branch is
rebased): the SQL layouts on `hagezi` and `scale-10`, the interruption tests and the chunk-size
runs were measured at "Document the storage benchmark's method"; the file layouts on every
workload and every layout on `scale-50` and `scale-150` at "storage-bench: key-set lookups stay
in the held block", which differs only in the key-set reader (`src/kvseg.rs`) that the SQL
layouts do not use; the `large-feed` and `registry` runs with the generator option and the two
switches of "storage-bench: large-feed workload, packed sort runs, registry-modelled reads", all
off by default (the generated `scale-10` workload was compared byte for byte before and after;
the binary of the `registry` runs was built five minutes before that commit's last change, which
gave the segment reader a test hook and changed no behaviour). The memory trace quoted above was
taken afterwards, with the trace as it is now.

Which runs shared the machine with which: the matrix ran one layout at a time. The two
`large-feed` runs overlapped with `sql-current` on `scale-50` and with the first twelve minutes
of `sql-compact` on `scale-150`; a 40-second check of the registry switch overlapped with
`sql-compact` there too; the `registry` runs overlapped with the bounded run of `sql-current` on
`scale-150`. No file layout's matrix run shared the machine with another run of the benchmark.
