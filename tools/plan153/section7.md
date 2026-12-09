# Plan 153 §7: what the hosted-runner campaign measured, and what it couldn't

Issue #29. The raw output of each run is under `results/`, with its machine metadata, and
[`results/summary.md`](results/summary.md) holds the hosted figures for both runs, generated from
those files by `summarise.py`. The tables here are trimmed from it, and a prose figure is either in
it or worked out from figures that are, as the text says; one that disagrees with `summary.md` is
an error in this file. Items 1, 2 and 4–7 quote the x86_64 run unless they say otherwise. Times are
median [min–max] over the repeats stated; counts are as the run wrote them.

## Where each decision stands

| §7 item | Rule | Where it stands |
|---|---|---|
| 4. IP range deltas | JSON lines against binary | **Settled**: codec 2 (#69) wins on wire, decode time and allocations. |
| 2. Writes and compaction | how much more exact overlays compact; front-coded against legacy writes | **Whole-base replacement by default and retiring overlays: rejected** on writes. **Fixed partitions: rejected** on physical writes, journal included (#118): 3.2–4.4× split/merge's device writes at 16 partitions, 10.6–14.9× at 64. Legacy pages write 1.29–1.78× front-coded; exact overlays 1.26–1.29× slot-only at 4 MiB. |
| 5. Rich-rule cost | binary pays past ~5% of activation CPU or 2× charged RAM | **RAM past 2× on every modifier-heavy fixture**, and, by estimate, CPU past 5% for lists with PSL entities: #67. The no-entity CPU shares are inflated by their test's small denominator. |
| 6. Overrides, batches, revert | sizes, batches, peaks, revert time | **Sizes recorded; batches settled (#119).** Every real, unpadded config plans as one batch at 64, 128 and 384 MiB, so `BATCH_RESERVE` never binds there. The revert from a cold store: closed without a measurement. |
| 7. `status.activations` | the counts §9 item 3 reads | **Plumbing covered; narrowing closed**: the counters that fired work, and tests cover the plumbing of the ones that didn't, so the scripted boot isn't needed. Which taints to narrow would need deployed edges, and Picket won't have any: closed without a measurement. |
| 1. The update window | RSS, CPU, DNS p99 against `d309166`; does `BATCH_RESERVE` cover RSS | **Accepted on absolute cost** (no uncontended machine is available): median 44–69 ms of CPU for a delta and 149 ms for a base replacement, a median RSS rise of 0.6–0.9 MiB and 1.9 MiB (2.2 MiB at most), no query timed out or got the wrong response code (answers weren't compared). The comparison with `d309166` is closed unmeasured, as is a real in-window p99 (a window holds too few queries for one). `BATCH_RESERVE`: it doesn't cover RSS and isn't meant to; the budget counts accounted memory (#88). |
| 3. ARM cold probe CPU | cold-probe CPU on a UniFi-class gateway | **Settled on the supported Cortex-A73 gateway.** Front coding adds about 5 µs of CPU per end-to-end cold hit. |

Every item is now settled or closed; decision record 0190 records the outcomes.

## The runs

| | x86_64 | arm64 |
|---|---|---|
| runner | GitHub-hosted `ubuntu-latest` | GitHub-hosted `ubuntu-24.04-arm` |
| CPU, from the run's metadata | AMD EPYC 7763, 4 cores | not recorded (aarch64 `/proc/cpuinfo` has no model name; the harness now records `lscpu`) |
| measured | `06179bb` | `a3c177a` |
| product | `main` at `aa1b531`; the commits on top touch only `tools/plan153/` | the same |
| production `picket-edge` | built apart, with no `testkit` in any compiled artifact's features (Cargo's own record), SHA-256 in `machine.txt` | the same |

Both runners are shared with other tenants: every time is an upper bound, and most live-window
rows say so themselves (`contended reps` below). Builds differ slightly between the two
architectures, because a pattern's cost is a regex's in-memory size, which the build records and
which depends on the target: the AdGuard filter's `pattern_cost` is 2,653,906 B on x86_64 and
2,653,866 B on arm64, so the two runs' `overrides.bin` files differ too. A loader compares the
cost a file carries with the cost its head carries, both written by the same build, so this is a
difference between two builds, never a refusal at load.

The live load is five query classes, 20% each: hits, blocked subdomains, misses, exact-only
subdomain misses, and a name the activation layer's `@@` exception allows. The harness asserts
that no query times out or gets the wrong response code; a violation would have failed the run. It
compares response codes only, not the addresses in an answer.

## Item 1 — the update window

Five repeats of each variant, x86_64. Each update variant has a control with the same budget and
no update, and the same companion bundles except for `base_layered_tight` (below). `net activation
CPU` is the window's scheduler CPU less what the control spends serving the same load for the same
time.

| variant | peak RSS KiB | RSS over window start KiB | window ms | window samples | window p99 µs | whole-run p99 µs | net activation CPU ms | contended reps |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `no_update_384` | 29328 [29152–29576] | 452 [256–992] | 502 | 502 | 413 [376–1796] | 403 [396–548] | — | 5 |
| `delta_fast_384` | 29828 [29304–30012] | 940 [752–1240] | 67 [66–70] | 67 | 1849 [806–5240] | 424 [397–455] | 43.5 [42.7–47.2] | 3 |
| `no_update_tight` | 52044 [51532–52788] | 0 [0–0] | 501 | 501 | 403 [387–432] | 422 [402–450] | — | 4 |
| `delta_layered_tight` | 52420 [52188–52628] | 604 [356–648] | 83 [83–85] | 84 | 1078 [1025–3325] | 414 [407–421] | 52.6 [51.7–54.1] | 4 |
| `base_layered_tight` | 52532 [52004–52776] | 1968 [1880–2188] | 202 [198–282] | 202 | 894 [692–4176] | 417 [408–452] | 149.1 [146.3–158.1] | 5 |
| `no_update_128_companions` | 158172 [157980–158552] | 744 [0–792] | 502 | 502 | 447 [413–467] | 423 [414–530] | — | 5 |
| `delta_layered_128_companions` | 157640 [156792–158000] | 632 [196–980] | 84 [83–86] | 85 | 1299 [899–4639] | 446 [431–469] | 55.3 [53.1–56.5] | 5 |
| `no_update_384_companions` | 415748 [415192–417600] | 0 [0–620] | 502 | 502 | 455 [424–490] | 454 [447–473] | — | 3 |
| `delta_layered_384_companions` | 416796 [415528–417716] | 584 [328–640] | 102 [100–107] | 102 | 1326 [834–6313] | 460 [456–506] | 68.8 [63.6–70.7] | 5 |

**What it shows.** A delta update costs 44–69 ms of CPU on top of serving the load, and a base
replacement 149 ms — 2.8 times a layered delta on the same 24 MiB budget, while the edge writes
4,882,432 B against the delta's 286,720 B (17×). Over the whole run, p99 moves from 403–454 µs in
the controls to 414–460 µs with an update in it.

**What it can't show.**
- *CPU to the millisecond.* The scheduler CPU sums the edge's threads at the window's start and
  end, so a thread that exits inside the window takes its CPU with it and the figure reads low.
  A thread whose `sched` file can't be read is left out of that sweep without a word: left out of
  the start, the figure reads high; out of the end, low. Nothing in the run says whether either
  happened. The same holds for item 5's activations.
- *Regression.* The rule compares against `d309166`. No baseline ran — not `d309166` on its own
  format, and not another delta codec on this build — so the window's cost is measured against an
  idle window, which says what an update costs, not whether the format change made it cost more.
- *The window's p99.* An update window holds 66–107 queries, or 198–282 for the base replacement.
  The harness takes the sample at rank ⌈0.99 n⌉, so an update's "p99" is one of its three slowest
  queries, its slowest below 100; a control's 502 make a real p99. The two columns aren't comparable, and the update rows' tail
  (up to 6.3 ms) is a maximum on a contended runner, sender lag p99 running 1.1–2.0 ms throughout.
- *RSS against the control.* The load sends 1,000 queries a second, and one in five is a name the
  cache hasn't seen, so RSS grows
  without any update: an idle control rose by up to 992 KiB in its 500 ms. And `base_layered_tight`
  is set against a control with other companion bundles (its activation starts at 50,344 KiB
  against the control's 52,044, 1.7 MiB lower), so its 2 MiB
  rise within the window is the cleaner figure for a base replacement.

**`BATCH_RESERVE` against RSS** — the rule's second half — gave a mixed picture here; #88 settled
it (below).
In the live window, `base_layered_tight` overshoots the reserve in all five repeats (503,316 B
reserve; 773,841–1,089,233 B of RSS over the plan's peak) and every delta variant stays inside it.
In the in-process check (`heap_verify`, no query traffic) it is the other way round for HaGeZi:

| case | reserve B | RSS over plan peak B | covers RSS | live heap over plan peak B | covers live heap |
|---|---:|---:|---|---:|---|
| `hagezi_delta_layered_tight` | 503,316 | 866,382 | no | 477,636 | yes |
| `hagezi_delta_layered_128mib` | 2,684,354 | 321,614 | yes | 465,595 | yes |
| `hagezi_delta_layered_384mib` | 8,053,063 | 14,414 | yes | 517,990 | yes |
| `hagezi_base_layered_tight` | 503,316 | −282,721 | yes | 52,395 | yes |
| `adguard_delta_tight` | 4,026,531 | −888,840 | yes | −745,879 | yes |
| `adguard_base_tight` | 503,316 | 641,131 | no | 143,338 | yes |

On both runners the live heap stayed inside the reserve in every case. One caveat: `heap_verify` plans each case with the standalone planner and default inputs
(nothing outside the bundles, no verdict sets), not the inputs the runtime used, and checks only
that the batch counts agree, so its plan peak could differ from the runtime's; and its sampler
can miss the last publication's observation, so its own peak could read low. What overshoots is RSS — allocator retention — on a delta in one case and a base in
another, and in the live window that RSS also carries the cache growth above. arm64 agrees in
kind (4 of 25 live rows short: three base replacements and one tight delta). The reserve was never
meant to model allocator retention; whether it should was #88's question, and the figure it would
have to cover is not calibrated by these runs.

**#88's follow-up.** The same check, run 13 times (12 completed) on an 8-core desktop (AMD Ryzen 7
9700X, glibc 2.43; glibc's defaults, lower trim and mmap thresholds, two arenas, four arenas as the
edge unit sets, the thread cache off, and once pinned to four cores), read the live heap higher than
the runners did: 0.47–1.08 MB over the plan's peak for the HaGeZi deltas at every budget, against
0.47–0.52 MB. Here and in the table above, "over the plan's peak" is growth from the activation's
start less the plan's peak above its start, so it leaves out whatever sat above the accounted memory
before the activation. On the tight budget that is over the 503,316 B reserve. Why isn't settled:
the plan's inputs matched the runners' to the byte, no activation code changed since `aa1b531`, and
pinning to four cores didn't move it. The runners' 500 µs polling sampler missing brief
mid-activation spikes fits but wasn't shown. Per joining batch, where the planner applies the
reserve, the excess stayed inside it but once (670,474 B, `hagezi_base_layered_tight`; per-batch
peaks can race a batch boundary, below). RSS rose up to 1.43 MB over the plan's peak with glibc's
defaults. Lower trim and mmap thresholds raised it in every HaGeZi case (up to 1.76 MB); two arenas
lowered it for base replacements and raised it for HaGeZi deltas; the thread cache off moved it both
ways. The unit's four arenas kept it within 0.21 MB in their one full run, which isn't a bound: the
harness runs its six cases in one process, so memory freed by earlier builds and cases carries over.
These local runs aren't archived under `results/`. #88 closes on what the budget counts
(`docs/edge-activation.md`, "What the budget counts"): accounted memory, with the transient heap and
allocator retention left to the room between the budget and the device's limit.

## Item 2 — writes and how often compaction runs

**Compaction** over 69 pinned HaGeZi revisions, 27.2 days, simulated per revision (x86_64; the
simulation is deterministic, so arm64's table is identical):

| mode | overlay MiB, shared | bundles | compactions | hot rebuilds | cold rebuilds | split/merge | peak overlay B |
|---|---:|---:|---:|---:|---:|---:|---:|
| exact | 16 | 1 | 0 | 0 | 0 | 0 | 16,416,454 |
| slot-only | 16 | 1 | 0 | 0 | 0 | 0 | 9,848,088 |
| exact | 16 | 4 | 27 | 17 | 26 | 0 | 24,098,632 |
| slot-only | 16 | 4 | 13 | 7 | 14 | 0 | 21,660,672 |
| exact | 4 | 1 | 27 | 17 | 26 | 0 | 6,024,658 |
| slot-only | 4 | 1 | 13 | 7 | 14 | 0 | 5,415,168 |
| exact | 2 | 1 | 34 | 46 | 47 | 0 | 4,188,819 |
| slot-only | 2 | 1 | 29 | 23 | 32 | 0 | 3,256,560 |
| exact | 1 | 1 | 47 | 93 | 76 | 0 | 3,377,874 |
| slot-only | 1 | 1 | 36 | 56 | 54 | 0 | 2,263,272 |
| exact | 4 | 4 | 47 | 93 | 76 | 0 | 13,511,496 |
| slot-only | 4 | 4 | 36 | 56 | 54 | 0 | 9,053,088 |
| exact | none | 1 | 68 | 1088 | 272 | 0 | 2,430,651 |
| slot-only | none | 1 | 68 | 1088 | 272 | 0 | 1,446,096 |

Exact entries peak at 1.1–1.7× the overlay bytes of slot-only ones. Where the budget compacts at
all, exact overlays compact 1.2–2.1× as often: twice as often at 4 MiB a bundle, 1.2–1.3× at 1 and
2 MiB. The budget is shared: four bundles sharing 16 MiB compact exactly as one bundle with 4 MiB,
and four sharing 4 MiB as one with 1 MiB, so the budget each bundle gets is what matters. At 16 MiB
for one bundle neither scheme compacts within the 27.2 days, but the exact overlay peaks at
15.66 MiB, 97.9% of the budget (it ends at 15.39 MiB), 2.8 days short of the 30-day age backstop:
the trace is too short to say it never compacts.

**Writes**, one run each. `logical B` is what the files hold; `write_bytes` is what `/proc/self/io`
counted, rounded to pages. The four-bundle run shares 4 MiB, so it is the 1 MiB run four times over:

| run | codec | base logical B | delta logical B | logical B | write_bytes | files |
|---|---|---:|---:|---:|---:|---:|
| 16 MiB, 1 bundle | codec 2 | 0 | 2,833,531 | 2,833,531 | 3,428,352 | 272 |
| 16 MiB, 1 bundle | legacy | 0 | 2,944,770 | 2,944,770 | 3,522,560 | 272 |
| 1 MiB, 1 bundle | codec 2 | 42,613,662 | 987,775 | 43,601,437 | 44,720,128 | 500 |
| 1 MiB, 1 bundle | legacy | 69,504,064 | 1,458,298 | 70,962,362 | 71,802,880 | 380 |
| 4 MiB shared, 4 bundles | codec 2 | 170,454,648 | 3,951,100 | 174,405,748 | 178,880,512 | 2000 |
| 4 MiB shared, 4 bundles | legacy | 278,016,256 | 5,833,192 | 283,849,448 | 287,211,520 | 1520 |
| whole base every revision | codec 2 | 153,331,291 | 0 | 153,331,291 | 155,639,808 | 1088 |

A cold base replaced by an identical one, three repeats: legacy writes 41,251,081 B in 3 files
(32.4 [32.1–32.9] ms), front-coded 14,287,450 B in 4 files (15.2 [14.7–20.3] ms) — **0.35× the
bytes**. Where compaction runs, front-coded writes 0.61× the logical bytes legacy does (0.62× by
`write_bytes`; the 1 MiB run and its four-bundle copy), because every rebuilt base is a third the
size; at 16 MiB, with no compaction, the deltas alone differ little (0.96×, 0.97×).

**Replacing the whole base at every revision** writes 153 MB of cold files (156 MB by
`write_bytes`): 54× the 16 MiB run's logical bytes and 45× its `write_bytes`, where the overlay
never compacted, and 3.5× the 1 MiB run, which compacted 47 times. The 16 MiB figure is the one
that carries the decision, because 16 MiB is the budget the edge ships with, and item 1's edge
writes point the same way (17× for one update). The 1 MiB margin is the less certain: under
production's shard caps a compaction rewrites more of the cold base than here, so that gap could
be narrower. Either way it settles whole-base replacement as the default, and settles retiring
overlays with it, since a retired overlay is a base rewrite at every revision.

**Limits.** `/proc/self/io` counts the process's file data, rounded to pages: the filesystem's
journal writes, which two `fsync`s a file make real, happen in kernel threads and aren't in it,
and front-coded writes a third more files. Only cold shards are written — no hot shards, heads or
`overrides.bin`. The simulation caps shards at 16,384 hot and 65,536 cold keys with even hash
tiering, where production allows a million and tiers by policy; it never split or merged a shard,
which, under those caps, says nothing about fixed partitions. So front-coded against legacy on the
device, and exact against slot-only at 4 MiB a bundle where exact overlays compact twice as often,
were left to the next run, below.

### Physical writes, journal included (#118)

`run_physical_writes.sh` on a GitHub-hosted `ubuntu-26.04` runner (4 × AMD EPYC 9V74, kernel 7.0),
harness at `6f46af9`, product code identical to `main` at `74b420c`; results and machine metadata
in [`results/2026-12-09-physical-writes/`](results/2026-12-09-physical-writes/summary.md). The
`physical-writes` subcommand of `bundle_measure.rs` replays 152 HaGeZi Ultimate revisions over
68.6 days (2026-10-01 to 2026-12-08, [`hagezi_history.json`](hagezi_history.json); 287,640 keys
compiled at the first, 272,134 at the last) through core's compiler with production's
1M-key shard cap, the feed's whole tier hot (the default) or cold, and core's compaction rules. It
writes every file the edge keeps for the bundle as the edge writes it (tmp, `fsync`, rename,
directory `fsync`; named by content; deleted once neither the active nor the previous head uses
it): heads, hot and cold bases and deltas, segments, `overrides.bin`, and `active.json` once a
revision. Each run has a fresh ext4 image (`data=ordered`, `commit=5`, tables initialised by
`mkfs`) on its own loop device, whose sectors-written counter is read before the run and after
unmounting, so journal commits and checkpoints are counted. Two repeats each agree within 0.2%;
an idle mount, 30 s and unmount writes 12 kB.

Device MB after the first revision (the first download, 4.1–24.5 MB, is left out):

| tier, overlay budget | split/merge | 16 fixed partitions | 64 fixed partitions |
|---|---:|---:|---:|
| cold, 16 MiB | 47.5 | 205.2 (4.32×) | 703.3 (14.81×) |
| cold, 4 MiB | 69.7 | 220.3 (3.16×) | 740.4 (10.62×) |
| hot, 16 MiB | 46.2 | 201.4 (4.36×) | 690.7 (14.94×) |
| hot, 4 MiB | 64.8 | 213.0 (3.29×) | 717.0 (11.06×) |

- **Fixed partitions: rejected.** At 1M keys a shard the list is one shard, and each revision
  writes one delta and one head. A fixed partition writes a delta for every partition a revision
  touches (nearly all of them, here), and every head lists every partition's chain: 2,832–3,003 files and
  5.5–9.5 MB of heads at 16 partitions, 10,372–11,023 files and 22.0–37.2 MB at 64, against 465–489
  files and 0.3–0.7 MB. Each file costs its `fsync`s' journal commits, so the device writes
  5.7–12.9× the file bytes, against 1.3–2.5× for split/merge. Smaller rebuilds don't make up for it:
  at 4 MiB in the cold tier 16 partitions wrote fewer file bytes (40.5 MB against 43.1) and still
  3.2× the device bytes.
- **Front-coded against legacy pages** (cold tier): legacy writes 1.29× the device bytes at 16 MiB
  (61.4 MB against 47.5) and 1.78× at 4 MiB (124.2 against 69.7), and 11.5 MB against 4.8 for the
  first download. Legacy here is codec 1 as the runs above wrote it, pages and JSON-lines deltas
  both; its deltas are 6–7% larger, 0.5–0.6 MB of file bytes against gaps of 13.9 and 54.5 MB, so
  the pages make the difference.
- **Exact against slot-only at 4 MiB a bundle:** exact overlays compact twice as often (8 budget
  compactions against 4) and write 1.29× the device bytes in the cold tier (69.7 MB against 54.0) and 1.26× in the hot
  (64.8 against 51.5). Exact membership stays, for correctness; this is its write cost.
- **The 16 MiB budget and the 30-day backstop:** at 16 MiB the overlay reached the budget once in
  68.6 days, and the age backstop rebuilt the base once.

**Limits.** One bundle on one filesystem configuration. The counter is what ext4 sent to the block
layer, not what reaches flash. The edge's other activation state (its journal and further
`active.json` steps) is modelled as one `active.json` write a revision, the same in every
configuration. The fixed layouts partition the hot part in the cold tier too, though it is empty:
32–128 small rebuilds by age over the run.

## Item 3 — cold-probe CPU on the supported gateway

The UniFi gateway has four Cortex-A73 cores and an internal NVMe SSD. On this device,
front coding added about 5 µs of thread CPU to an end-to-end cold hit in all three layouts.
End-to-end misses cost less than 2 µs of CPU at the median with either format because the
resident filter can answer a miss without reading a page.

Each cell gives the median [min–max] of round means, in **µs per probe**. Warm decode used
15 rounds over preselected in-memory pages. Each cold case used eight accepted rounds.
The forced-read path bypassed the filter. The end-to-end path included hashing, shard selection,
the overlay and filter, and (for front-coded positives) the production separator directory and
page reader. Legacy positives used the reconstructed hash-page reader. CPU uses the thread clock.
Wall time includes storage waits.

| Keys / shards | Measurement | Legacy hit | Front-coded hit | Legacy miss | Front-coded miss |
|---|---|---:|---:|---:|---:|
| 1.09M / 1 | Warm decode CPU | 1.66 [1.64–2.14] | 5.11 [5.08–5.77] | 1.68 [1.67–1.71] | 4.96 [4.95–5.03] |
| 1.09M / 1 | Forced-read CPU | 15.38 [15.11–15.76] | 20.14 [19.83–21.17] | 15.29 [15.04–15.99] | 20.04 [19.94–21.37] |
| 1.09M / 1 | End-to-end CPU | 15.59 [15.49–15.91] | 20.59 [20.34–21.42] | 1.44 [1.36–1.54] | 1.53 [1.48–1.58] |
| 1.09M / 1 | End-to-end wall | 75.77 [75.26–77.22] | 80.99 [80.45–84.43] | 2.52 [2.46–2.65] | 2.60 [2.55–2.72] |
| 1.09M / 16 | Warm decode CPU | 1.69 [1.68–1.72] | 4.90 [4.88–5.02] | 1.72 [1.71–1.79] | 4.86 [4.84–4.95] |
| 1.09M / 16 | Forced-read CPU | 15.62 [15.38–17.15] | 20.22 [19.83–20.91] | 15.63 [15.21–16.12] | 20.16 [19.82–20.98] |
| 1.09M / 16 | End-to-end CPU | 16.14 [15.82–19.88] | 21.46 [20.17–23.98] | 0.74 [0.70–0.86] | 0.74 [0.67–0.77] |
| 1.09M / 16 | End-to-end wall | 77.46 [76.17–82.43] | 82.73 [81.82–86.52] | 0.71 [0.67–0.84] | 0.71 [0.64–0.74] |
| 282k / 1 | Warm decode CPU | 1.63 [1.62–1.64] | 4.85 [4.81–4.89] | 1.64 [1.63–1.67] | 4.75 [4.73–4.77] |
| 282k / 1 | Forced-read CPU | 16.16 [15.76–17.10] | 21.42 [20.44–22.48] | 16.54 [16.01–17.37] | 20.97 [20.64–22.32] |
| 282k / 1 | End-to-end CPU | 18.68 [16.62–19.56] | 23.79 [21.25–24.69] | 0.94 [0.86–1.13] | 0.92 [0.79–1.05] |
| 282k / 1 | End-to-end wall | 80.96 [77.76–90.10] | 85.95 [82.87–87.68] | 0.82 [0.73–0.99] | 0.78 [0.69–0.91] |

The cold rounds used 72 hits / 72 misses per round for the large single shard, 91 / 91 for
sixteen shards, and 22 / 20 for the small shard. The probe evicted its own synced files before
each round and required zero resident pages. Target pages within each file were at least
33 × 4 KiB apart, beyond the filesystem device's 128 KiB readahead. Each layout accepted
64 cold rounds and rejected zero across both formats, paths and query classes. These measurements
control the OS page cache. The SSD controller's internal cache state is unknown.

To reproduce, run only `arm-cold-probe keys_scale1.txt keys_old.txt <fresh NVMe directory>
--inpage-rounds 15 --cold-rounds 8` with util-linux `fincore` on PATH. Build and input hashes,
storage, frequency, memory and load are in the [gateway metadata](results/2026-12-06-unifi/machine_arm.txt).
The [raw samples](results/2026-12-06-unifi/arm_cold_probe.json) also include forced-read wall time.
The earlier hosted arm64 run remains in the [hosted summary](results/summary.md).

## Item 4 — IP range deltas, JSON lines against binary

Fifteen rounds, the first decoder rotating each round. The JSON side is the retired codec in
`delta::candidate`; the binary side is codec 2 as #69 shipped it. Both go through the production
path, `read_range_input` with a `DeltaRef` listing and an `Allowance`.

| case | ops | shards | wire, JSON → binary | allocations, JSON → binary | decode ms, JSON → binary | speed-up |
|---|---:|---:|---|---|---|---:|
| control v4 | 4100 | 1 | 36,242 → 22,792 (0.63×) | 16,412 → 8 | 2.396 [2.387–2.479] → 0.196 [0.194–0.216] | 12.2× |
| control v6 | 4100 | 1 | 34,233 → 22,989 (0.67×) | 16,412 → 8 | 2.691 [2.684–2.722] → 0.297 [0.294–0.307] | 9.1× |
| HaGeZi TIF v4 | 8001 | 200 | 101,205 → 51,555 (0.51×) | 34,006 → 1,202 | 6.315 [6.285–6.402] → 1.869 [1.851–1.889] | 3.4× |
| RIR US v4 | 531 | 64 | 15,230 → 8,457 (0.56×) | 2,766 → 386 | 0.790 [0.767–0.809] → 0.430 [0.429–0.442] | 1.8× |
| RIR US v6 | 198 | 1 | 1,507 → 1,224 (0.81×) | 804 → 8 | 0.135 [0.134–0.149] → 0.020 [0.019–0.021] | 6.9× |

Codec 2 takes 0.51–0.81× the wire, decodes 1.8–12.2× faster (2.0–14.4× on arm64), and makes 6–8
allocations a shard where JSON made 4.0–5.2 an operation. The two listed paths peak at about the
same live bytes, because the `DeltaRef` sizes both op tables up front; read without one, JSON
peaked at about 642 KB on the controls. **Settled**, as #69 had it.

## Item 5 — rich-rule cost

Fifteen rounds. `charged` is what `RichSegment` charges against the budget, which is what the edge
checks.

| fixture | rich rules | rich.json B | charged B | ratio | parse wall ms | peak live alloc B | allocations |
|---|---:|---:|---:|---:|---|---:|---:|
| `adguard_dns_filter` | 0 | 47 | 0 | — | — | 0 | 0 |
| 10k custom, shared, PSL entities | 1,285 | 2,191,675 | 13,165,376 | 6.01× | 22.23 [21.72–22.52] | 10,977,815 | 188,367 |
| 10k custom, shared, no entities | 1,285 | 143,488 | 668,992 | 4.66× | 1.00 [0.98–1.01] | 1,325,477 | 4,476 |
| 10k custom, unique, PSL entities | 3,037 | 2,426,514 | 14,679,104 | 6.05× | 24.64 [23.87–24.86] | 12,974,950 | 208,517 |
| 10k custom, unique, no entities | 3,037 | 325,767 | 1,930,432 | 5.93× | 2.87 [2.83–2.90] | 3,105,364 | 21,122 |

Parse as a share of an activation's scheduler CPU, five repeats. It is an estimate set from two
measurements, not a breakdown of one activation: the numerator parses and drops the segment in a
loop of its own, and the denominator is an activation of that bundle alone:

| fixture | delta update | base replacement |
|---|---:|---:|
| AdGuard filter + 1 rich rule | 0.019% | 0.008% |
| 10k custom, shared, no entities | 14.7% | 11.2% |
| 10k custom, unique, no entities | 30.2% | 25.1% |
| 10k custom, shared, PSL entities | **60.6%** | **58.4%** |
| 10k custom, unique, PSL entities | **62.2%** | **58.5%** |

**The RAM half fails, everywhere it can.** Every modifier-heavy fixture charges 4.7–6.1× its
`rich.json` bytes against the rule's 2×. Even one rich rule charges 5.39× (496 B for 92 B), which
is the per-rule structure, not anything the wire could fix; the parse also peaks at 1.6–2.0× what
it ends up charging on the no-entity fixtures.

**The CPU half fails for lists with PSL entities, as an estimate.** The rule is on the parse's
CPU, which no run measured inside an activation. The parse alone takes 22–25 ms of wall time in
the parse-only harness above, on fixtures two rules smaller than the activation's, and its
tick-based CPU reads 20 and 30 ms. Either is far past 5% of any activation measured here: 44–51 ms
of scheduler CPU for the bundle alone, 44–149 ms of net CPU in item 1. The table's 58–62% (55–62% on arm64) is parse
plus drop, 26–30 ms of scheduler CPU, against the bundle-alone activation; this campaign can't
separate the drop from the parse.

**For the lists without entities it is near the line.** The table's 11–30% (10–34% on arm64) sets
parse plus drop against a standalone 10k-rule bundle whose whole activation is 7–12 ms. Against
item 1's 44–149 ms, the parse alone (1.0 ms with shared rules, 2.9 ms with unique ones) is
0.7–2.3% and 1.9–6.6%: around the 5% line rather than far past it. The unique rules' 2.9 ms is
past it beside the three deltas of 44–55 ms (6.6%, 5.5%, 5.2%) and under it beside the 69 ms delta
and the 149 ms base replacement; the shared rules' 1.0 ms is under it beside all of them. Those set wall time from one harness against CPU from another, so they place
these lists near the line, not on one side of it.

**Where the cost lies is a hypothesis.** The RAM half is the in-memory structure by construction:
one rule charges 5.39× its JSON. The CPU figures time JSON deserialization together with building
rules and entity tries, and the PSL-entity fixtures carry 7–15 times the JSON of the others, so
they don't separate the wire's cost from the structure's. The working hypothesis is that
`RichRule`'s layout and the entity tries dominate, which is #67; a binary `rich` format waits until
#67 shows whether the in-memory fix alone brings these under the rule.

## Item 6 — `overrides.bin`, batches and the revert

| bundle | keys | `overrides.bin` B | layer RAM B | override keys | pattern cost B |
|---|---:|---:|---:|---:|---:|
| `adguard_dns_filter` | 198,863 | 663,974 | 747,256 | 11 | 2,653,906 |
| HaGeZi + AdGuard exceptions | 282,361 | 663,974 | 747,256 | 11 | 2,653,906 |
| HaGeZi + 10k custom | 292,351 | 72,125 | 77,968 | 2,000 | 0 |
| 10k custom (each shape) | 10,000 | 72,125 | 77,968 | 2,000 | 0 |

A realistic block bundle's layer is 78 KB to 747 KB resident; every measured transition held
1,494,554 B of layer with both heads' parts attached.

| case | mode | budget MiB | batches | reverting ms | attempt + revert ms |
|---|---|---:|---:|---|---|
| AdGuard | delta | 192 | 19 | 99 [97–105] | 151 [151–169] |
| AdGuard | delta | 384 | 19 | 102 [100–121] | 153 [152–187] |
| AdGuard | base | 24 | 4 | 80 [79–91] | 254 [237–304] |
| AdGuard | base | 384 | 5 | 70 [70–72] | 237 [234–288] |
| HaGeZi + AdGuard exc | delta | 192 | 36 | 85 [83–95] | 187 [185–220] |
| HaGeZi + AdGuard exc | delta | 384 | 36 | 87 [84–91] | 187 [185–237] |
| HaGeZi + AdGuard exc | base | 64 | 7 | 58 [56–63] | 269 [253–291] |
| HaGeZi + AdGuard exc | base | 384 | 35 | 87 [81–107] | 305 [300–341] |

**The revert** — from the failure to O published again — takes 58–102 ms (medians; 45–84 ms on
arm64), from a store the attempt had just written, so warm in the page cache: a best case, not a
cold disk. The whole attempt, its failure and its revert take 151–305 ms (134–286 ms on arm64).
The in-process check, a separate run, confirms each revert republished its batches and fetched no
old blob in all eight cases. Its padding differs, though: its HaGeZi base replacement at 384 MiB
planned 7 batches, not the 35 above.

**Per-batch peaks.** The largest batch peaks 2,920,456 B above the plan's start in seven cases and
3,020,680 B in the AdGuard base replacement at 24 MiB, whatever the bundle, mode or budget. A step
the padded cases share sets it, not the update, so it doesn't say what a batch costs on a real
config.

**The batch counts don't describe the planner on a real config.** Every case fills its budget
with companion bundles to force several batches, and `BATCH_RESERVE` is 2% of the budget: 8 MB at
384 MiB against 0.5–4.0 MB on the others. So the 384 MiB cases have *less* room to join a
step into a batch, and the 35 batches against 7 for the HaGeZi base replacement are that padding.
No unpadded large-budget case ran, so how many batches a real config takes there isn't measured.

### Real configs (#119)

`unpadded_batch_counts` in `edge_heap_measure.rs` plans real configs with the edge's own planner
(`plan_object`), with no padding, at 64, 128 and 384 MiB. Bundles use production's defaults
(`max_shard_keys` 1,000,000, no hot/cold tiering): HaGeZi Ultimate (282,351 keys, 3.5 MB
accounted), the AdGuard DNS filter (198,863 keys, 8.2 MB) and HaGeZi TIF (879,749 keys, 10.5 MB).
The planner's output is deterministic; the figures are from a hosted `ubuntu-26.04` run of harness
commit `f0f5d661` in [`results/2026-12-09-119`](results/2026-12-09-119/) (its log, and the records
extracted from it), identical to a local run.

| config | update | batches | planned peak B | largest rise B |
|---|---|---:|---:|---:|
| HaGeZi Ultimate | delta | 1 | 4,111,789 | 629,192 |
| HaGeZi Ultimate | base | 1 | 7,294,121 | 3,811,524 |
| AdGuard | delta | 1 | 8,506,393 | 289,237 |
| AdGuard | base | 1 | 11,339,166 | 3,122,010 |
| HaGeZi changes; AdGuard, TIF unchanged | delta | 1 | 22,797,952 | 629,192 |
| HaGeZi changes; AdGuard, TIF unchanged | base | 1 | 25,980,284 | 3,811,524 |
| HaGeZi and AdGuard change; TIF unchanged | delta | 1 | 22,853,340 | 684,580 |
| HaGeZi and AdGuard change; TIF unchanged | base | 1 | 28,868,445 | 6,699,685 |

Every case is the same at all three budgets: everything fits at once (one batch, no layer or
union), the outcome is normal, and no step is taken without revert headroom. Re-cutting the steps
with no reserve gives the same single batch. The tightest case, both lists replaced at 64 MiB,
leaves 38,240,419 B free at its peak against a 1,342,177 B reserve. So on a real config the batch
plan and `BATCH_RESERVE` change nothing, and nothing here asks the planner to change. These are
the planner's accounted peaks, not measured heap; how accounted memory relates to RSS is #88's.

**The revert from a cold store: closed without a measurement.** What matters for correctness,
that a revert republishes from the store and fetches no old object from core (old companion heads
included, #117), is already checked. A cold page cache adds only disk reads, so it changes the
revert's time and nothing else, and that time only means something on the gateway's flash, where
no run is planned.

## Item 7 — the `status.activations` counts

| | routine boot | injected-fault boot |
|---|---|---|
| modes | `one_batch` 4, `several` 3 | `one_batch` 1, `several` 1, `degraded` 1, `refused` 1 |
| batches per activation | 1: 4, 3–4: 2, 17+: 1 | 1: 1, 2: 1 |
| taints | `global_field` 2, `upstream` 2, `bundle_class` 1, `profile_field` 1 | `profile_field` 2, `global_field` 1, `upstream` 1 |
| reverts | none | 1 completed, 145 ms `reverting` |
| resumes, `recovery_unavailable` | 0, 0 | 0, 0 |
| `activation_unstaged` | none | `headroom` 1 |

The counters that fired report, and `by_mode.several` is populated — the counter #69 made
reachable. `by_mode.staged`, the `answer_rule`, `pattern_budget` and `closure` taints, failed
reverts, resumes, `recovery_unavailable` and `activation_unstaged` other than `headroom` never
fired in these boots. Tests cover their plumbing instead, so the scripted boot that would fire
them isn't needed:

- the edge suite (`apps/picket-edge/tests/activation.rs`) counts a staged plan, failed reverts,
  resumes, `recovery_unavailable`, and the `revert_headroom`, `after_degraded` and
  `start_from_disk` reasons where they happen;
- the planner's tests (`apps/picket-edge/src/bundles/plan/object/tests.rs`) plan the
  `answer_rule`, `pattern_budget` and `closure` taints from heads and count them as an attempt
  does. Writing them turned up a double count: a profile the closure tainted staged the bundle
  back, which tainted the profile that staged it with `closure` too. A profile tainted through one
  bundle alone no longer does; #114 has the general case (several shared bundles, a cycle through
  a third profile, the provider-unit path);
- a unit test (`apps/picket-edge/src/bundles/counts.rs`) counts every taint and unstaged reason
  under its own key, as `picket-edge status` prints them.

Both boots are scripts that set off one taint of each kind they show, so the counts say the plumbing
works, not which taints a real fleet hits. §9 item 3's question — which to narrow — would need
deployed edges, and Picket won't have any, so it is closed. (The script's step meant for
`answer_rule` lands as `bundle_class`: an answer rule needs an allow change beside it.)

## What would settle the rest

**Closed without a measurement.** Item 1: no uncontended machine is available, so it was decided
on the figures above. `d309166` never ran, so what it would have cost is unknown, but the current
build's whole cost is small against the budget and the update rate (about 2.5 HaGeZi revisions a
day): splitting out `d309166`'s share wouldn't change a decision. Those figures have limits of their
own. They come from shared x86_64 runners, not the gateway; scheduler CPU can read low (item 1,
*CPU to the millisecond*); and no update window held enough queries for a real p99: the table's
window p99 is one of its slowest few queries, not comparable with a control's (item 1, *The
window's p99*). The whole run's p99 stayed at 414–460 µs against 403–454 µs. Item 7's counts from deployed edges: Picket won't have any.

For #29, the measurements the method above couldn't make (item 5 was settled by #67 / #99, which
measured rich-rule CPU in context with paired A/B realistic activations; see decision record 0190):

- **Physical writes** were measured by #118 (item 2, *Physical writes, journal included*).

**Harness defects (fixed for the next campaign; #117).** The gateway run above fixed the hosted cold
probe's tick clock and residency checks (#108). Every remaining harness defect found in the hosted
campaign and #88's local runs has now been fixed (the archived `2026-12-05` results quoted above
predate these fixes):

- **Whole-process CPU clock.** `edge_live_measure.rs` now reads the kernel's nanosecond process CPU
  clock via `tools/plan153/proc-cpu` (`clock_getcpuclockid(pid)` + `clock_gettime`) instead of
  sweeping `/proc/<pid>/task/*/sched` at window endpoints. That captures all live threads **and**
  any worker threads born and retired strictly inside the window, works on Linux kernels without
  `CONFIG_SCHED_DEBUG` (`/proc/<pid>/task/*/sched`), rejects PIDs that overflow Linux's signed
  dynamic CPU clock encoding (`pid > (i32::MAX as u32 >> 3)`, preventing clock/PID aliasing),
  verifies child liveness **after** the final CPU reads (catching a child that exited into an
  unreaped zombie on the final boundary), and fails closed on syscall errors or non-monotonic
  deltas. It still measures whole-process CPU rather than per-thread attribution or
  contention-adjusted CPU (which remains reported alongside `foreign_cpu_cores` and
  `steal_cpu_cores`).
- **`heap_verify` publication count.** `WitnessObserver` now arms against the target object ID
  (holding config fetches while arming), binds captured plans, publication snapshots, and the
  execution record to one activation `attempt_id` via `BundleManager::executed_attempt_len` and
  `attempt_window` (`testkit`), and ignores background version refreshes such as the storage
  follower's.
- **`heap_verify` and `live_window` plan inputs, out-of-process mock core, live-heap tracking, and
  RSS observations.** `edge_heap_measure.rs` isolates `MockCore` in a dedicated child OS process
  (`IsolatedMockCore`, communicating over a private Unix control socket) so serving multi-MiB
  bundle blobs and TLS/HTTP/WS buffers induces zero mock-server tracked heap (`PeakAlloc`) or OS
  RSS (`VmRSS`/`VmHWM`) in the measured `picket-edge` process. It captures the runtime's own
  `ObjectPlan` via `PublicationObserver::planned` (`testkit`) strictly inside
  `GLOBAL.without_tracking`, returning `true` so `BundleManager` skips its testkit-only
  `self.last_plan` clone on the tracked heap while real product `plan_object` construction remains
  tracked; `verify_revert_publications` resolves `fail_batch_index` from that captured runtime plan
  so it stays consistent with `planned_batches`. By contrast, `live_window` in
  `edge_live_measure.rs` drives an uninstrumented production `picket-edge` binary and reports a
  standalone `ObjectPlan` estimated from its tuning inputs; its status check confirms only that a
  multi-batch activation ran and does not match the runtime's batches or peak estimates to that
  standalone plan, so `live_window` RSS-to-plan comparisons are not runtime-aligned evidence. Live
  heap tracking replaces 500 µs polling with
  `tools/plan153/peak-alloc` (`PeakAlloc`, a linearizable spinlock-serialized global allocator
  wrapper over `std::alloc::System`, explicitly excluded from root workspace membership alongside
  `tools/plan153/proc-cpu`; its exact-byte unit tests run on isolated `PeakAlloc` instances and its
  `#[global_allocator]` exact-byte suite runs in a dedicated single-test integration binary so
  ordinary parallel `cargo test` with default output capture has zero libtest worker noise),
  capturing exact Rust-owned live heap bytes, whole-window high-water mark, and causal per-batch
  `max_{t1 <= t2} (H[t2] - H[t1])` rise on every allocation (out-of-place system `realloc` copies
  remain allocator-internal and are observed via OS RSS). Inside `WitnessObserver` (`planned` and
  `published`) and `SharedRss` (including the 500 µs background `RssSampler` thread), all observer
  and `/proc` sampling bookkeeping runs inside per-thread `PeakAlloc::without_tracking` scopes
  (const-initialized TLS, panic-safe, leaving concurrent edge worker threads tracked normally).
  `PeakAlloc` stores an inline ownership tag immediately before every user pointer (O(1), zero
  auxiliary ownership map or recursive allocations) so allocations created inside `without_tracking`
  remain untracked even if resized or freed in another scope or thread, while real product
  allocations remain tracked even if resized or freed during observer bookkeeping; witness lookups
  read cold page files via a read-only `FilePages` wrapper so they never mutate `edge.metrics.cold`.
  Target config staging (`prepare_activation`, held in the child `IsolatedMockCore` process, whose
  spawned subprocess is guarded immediately by an RAII `ChildGuard` through handshake, EOF/timeout
  errors, panic unwinds, and normal drop) and `RssSampler` startup/warm-up (stopped and joined by
  both `Drop` and explicit `finish` inside `GLOBAL.without_tracking`) run strictly before BOTH
  `rss.start_window()` and `GLOBAL.start_window()`, and `publish_and_notify` triggers the child
  swap with zero parent heap allocations or deallocations. The tracked heap peaks exclude the mock
  server and observer bookkeeping. `GLOBAL.take_batch_and_reset()` transitions between batches
  atomically. The operating system measures RSS for the entire Edge process. The plan copy,
  callback scratch space and sampler can therefore increase its observed RSS even while heap
  tracking is suppressed. The mock server's own resident pages belong to its separate process.
  For RSS, `SharedRss` serializes reads under its mutex, reads every baseline strictly **before**
  calling `/proc/self/clear_refs` (`5`) (so a pre-baseline RSS drop cannot manufacture a phantom
  causal rise), folds intervening `VmHWM` into activation-window `global_peak_rss_kib` before
  resetting once per batch boundary (so spikes during observer bookkeeping are not dropped), and
  checks every `clear_refs` reset (permanently degrading the remainder of the window to
  sampled-only without importing stale `VmHWM` and recording the error on failure). Even when every
  `clear_refs` reset succeeds (`rss_vm_hwm_window_backed: true`, indicating reset success rather
  than gapless HWM coverage), a spike that begins and ends between reading `VmHWM` and calling
  `clear_refs` cannot be recovered. Because Linux's per-thread
  lazy `rss_stat` counter batching, read/reset and polling gaps, query-cache growth, and allocator
  retention leave
  sampled `/proc/<pid>/status` `VmRSS`/`VmHWM` deltas with unquantified endpoint error that can
  both **overstate** and **understate** true activation RSS growth, neither `edge_heap_measure.rs`
  nor `edge_live_measure.rs` emits a definitive RSS coverage verdict (`true` or `false`): both
  report observed RSS values and observational relations (`observed_within_reserve` /
  `observed_above_reserve`) with `null` in all `reserve_covers_*_rss_*` fields (rendered as `-` by
  `summarise.py`), keeping exact linearized `PeakAlloc` Rust live-heap verdicts (`true`/`false`)
  clearly distinct.
- **`heap_verify` last callback.** `verify_layers_batches_and_reserve` waits until `WitnessObserver`
  has finished the final target commit callback (which freezes the activation's final peaks and
  stops capture) before stopping the RSS sampler and reading peaks; `verify_revert_publications`
  similarly waits until every publication in `executed.ran` is captured.
- **Revert check old companion heads.** Both `edge_heap_measure.rs` (`verify_revert_publications`)
  and `edge_live_measure.rs` (`overrides_batches_and_revert`) now include every old companion head
  (`bundles/<companion>/heads/<id>.json`) alongside old blobs and the old target head, and assert
  every checked key is present in the mock core before triggering the attempt.
- **Rich-rule wall-time fallback.** `edge_live_measure.rs` no longer substitutes wall time in
  `parse_pct_of_activation_sched_cpu` when process CPU is absent (`None`), and `summarise.py`
  renders missing fields as `-`.
- **Fixed directory, page-file names, and `arm-cold-probe` BDI read-ahead lookup.**
  `bundle_measure.rs` (`compaction-ssd` and `arm-cold-probe`) creates an exclusively owned `0700`
  per-run scratch subdirectory (`RunScratchDir`, anchored to opened parent/child directory file
  descriptors and cleaned up via `openat`/`unlinkat` on drop, leaving any swapped replacement
  directory untouched with a warning if identity verification fails) inside the directory it is
  given, never deleting or overwriting pre-existing sibling files when run standalone; it also
  verifies every layout directory (`arm-cold-probe`) and compaction scratch/target subdirectory
  (`compaction-ssd`, including each per-schedule nested target directory) against the opened
  scratch root's device and mount ID before writes and after writes before removing or publishing
  results. `edge_live_measure.rs` similarly uses exclusive `TempDir`
  subdirectories under `PLAN153_SSD_DIR`.
  `arm-cold-probe` resolves kernel BDI `read_ahead_kb` by opening the probe scratch directory
  once (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`) and resolving its `st_dev` (`fstat`), live kernel
  path (`/proc/self/fd/<fd>`), live mount ID (`/proc/self/fdinfo/<fd>` `mnt_id`), and (for Btrfs)
  live `BTRFS_IOC_FS_INFO` FSID directly on that opened file descriptor, binding that exact
  `mount_id` directly inside byte-level `/proc/self/mountinfo` (tolerating unrelated non-UTF-8
  mount paths and valid visible mounts whose parent lies outside a chroot or when no `/` record is
  present, distinguishing visible vs older hidden nested external-parent mounts in no-root chroots,
  and rejecting absent, child-shadowed, overmount-hidden, or non-block mounts), then verifying
  `st_dev` against that mount across whole disks and stacked block devices
  (`/sys/class/bdi/<maj>:<min>` or `/sys/dev/block/<maj>:<min>/bdi`), partitioned block devices
  (verifying `/sys/dev/block/<maj>:<min>/partition` and resolving the parent whole-disk BDI), and
  Btrfs mounts/subvolumes (using only the opened-fd FSID at `/sys/fs/btrfs/<fsid>/bdi/read_ahead_kb`
  and `dev_t`-bound `/sys/class/bdi/0:<minor>`, never mount-source aliases or lone unbound
  `/sys/class/bdi/btrfs-*` entries), redacting FSIDs, private paths, and raw invalid values from
  all errors while failing closed on missing or conflicting BDI evidence.
- **Bounded libtest-independent child handshakes, CPU-clock worker controls, and isolated exact-heap
  controls.** Retired-thread child-process tests in `tools/plan153/proc-cpu` and
  `tools/plan153/edge_live_measure.rs` coordinate over a private Unix domain socket with bounded
  accept/read/write timeouts, bounded post-`BYE` child exit waits (`wait_exit_bounded`) that retain
  guard ownership on timeout so `Drop` kills and reaps stalled children, and worker burn loops
  driven by `CLOCK_THREAD_CPUTIME_ID` (`plan153_proc_cpu::thread_cpu_ns`, bounded by a wall-clock
  safety cap) instead of wall time so controls stay reliable under CPU contention. In
  `tools/plan153/edge_heap_measure.rs`, the five exact-`GLOBAL` `PeakAlloc` control tests isolate
  themselves into bounded single-test child processes (`PLAN153_EXACT_HEAP_TEST_CHILD=1`) so
  concurrent `libtest` execution (`RUST_TEST_THREADS=1/2/4`) never perturbs exact-byte assertions.
- **Campaign runners (`run_campaign.sh` and `run_unifi_arm.sh`) and strict publication gate.**
  `run_unifi_arm.sh` is at parity with `run_campaign.sh`: validates `aarch64` architecture,
  `PLAN153_REPEATS`, and a recognized physical whole-disk block device (`nvme*n*`, `mmcblk*`,
  `sd*`, `hd*`, rejecting virtual/memory-backed devices such as `nullb0`) with a readable
  `/sys/block/<block_dev>/stat` counter up front before claiming the work lock, and verifies
  workload-filesystem -> single physical backing-disk lineage (`verify_campaign.py check-storage`,
  requiring all five system evidence roots together — `/sys/block`, `/dev`, `/sys/fs/btrfs`,
  `/proc/self/mountinfo`, and `/sys/dev/block` — in production live mode while forbidding mixed
  system/fixture roots even under explicit `--allow-fixture-roots` /
  `PLAN153_OFFLINE_FIXTURE_MODE=1` offline fixture testing; binding the opened target directory's
  live kernel object via `--target-path`, `/proc/self/fd/<fd>`, `/proc/self/fdinfo/<fd>` `mnt_id`
  directly in byte-level `/proc/self/mountinfo` so hidden chroot submounts and overmounts can never
  shadow the visible mount, `/sys/dev/block/<maj>:<min>` + superblock `st_rdev` checks for
  `ext2`/`ext3`/`ext4`, and live `BTRFS_IOC_FS_INFO` ioctl identity + device count for `btrfs`
  subvolumes so reused source aliases such as `/dev/mapper/...` or `/dev/disk/by-uuid/...` cannot
  override the mounted kernel object; requiring positive nearest-endpoint hardware-bus and
  single-physical controller evidence — non-virtual `/sys/block/<block_dev>` with valid
  `/sys/block/<block_dev>/device/subsystem` bus recorded as `storage_block_bus` and positively
  allowlisted bound endpoint controller ancestry recorded as host-identifier-free
  `storage_block_controller` (`nvme:pcie:pci`, `mmc:*`, `scsi:ata:*`, `ide:*`, `ata:*`), rejecting
  USB mass-storage / file-backed USB gadgets, cloud/virtual/emulated PCIe NVMe and SCSI/MMC disks
  (including AWS Elastic Block Store / Nitro, GCE Persistent Disk, QEMU, VMware, VirtualBox,
  Hyper-V, Xen, virtual PCI vendors, and PCI RAID classes), unbound endpoints under upstream-only
  `pcieport` bridges, hardware RAID/SAN or indeterminate SCSI HBAs such as `megaraid_sas` and
  `mpt3sas`, and virtual/paravirtual/simulated/network transports such as `virtio_scsi`,
  `scsi_debug`, `hv_storvsc`, `vmw_pvscsi`, `tcm_loop`, `iscsi_tcp`, `vhci_hcd`, `dummy_hcd`,
  `xen_scsifront`, and NVMe-oF non-`pcie` transports; zero slaves (with unreadable or non-UTF-8
  sysfs files/directories handled as redacted `ValidationError`s with zero private-path
  tracebacks); non-empty mount options with no `sb=` alternate ext superblock; complete
  filesystem-specific physical-write evidence — `ext2`/`ext3`/`ext4` superblock verification at
  offset 1024 proving an internal or absent journal with no
  `journal_path=`/`journal_dev=`/`logdev=`/`rtdev=` mount options, or healthy same-disk `btrfs`
  with full `/sys/fs/btrfs/<fsid>/devices` AND mandatory count-matched `devinfo/*/missing == 0`
  evidence — while conservatively refusing `f2fs`, `xfs`, `zfs`, `bcachefs`, degraded/missing-
  `devinfo` Btrfs, external-journal ext4, `tmpfs`, `nullb0`/virtual devices, multi-disk
  `dm`/`md`/Btrfs arrays, and unrelated disks; and emitting strictly allowlisted, value-validated
  `machine.txt` lines — filtering `lscpu` to non-BIOS CPU architecture fields, omitting
  `device/model` (`storage_nvme_model`) and raw `nvme smart-log`, validating both keys and values
  of staged `machine.txt` via `verify_campaign.py machine` before running benchmarks or publishing
  in both runners and offline verification, redacting malformed build-host binary digests, writing
  staged `machine.txt` directly without teeing untrusted values to stdout, and never echoing
  untrusted device names, volume UUIDs, disk serials, subvol names, mapper/VG names, private paths,
  or raw Btrfs `<fsid>` paths in `machine.txt` or diagnostics)
  before claiming the output directory; verifies and runs all four binaries (adding
  `plan153_edge_heap` for `heap_verify` and `revert_verify`); requires `fincore` and `python3`;
  stages exact `summarise.py` filenames; and publishes them atomically with `machine.txt` last.
  `run_campaign.sh` similarly validates `x86_64` or `aarch64` architecture (without echoing raw
  untrusted `uname` strings) and `PLAN153_REPEATS` up
  front. Both runners unconditionally export `PLAN153_SKIP_COMPANIONS=0` (so an inherited
  `PLAN153_SKIP_COMPANIONS=1` cannot drop the four companion variants), verify production
  `picket-edge` has no `testkit`, `PublicationObserver`, `plan153_peak_alloc`, or
  `plan153_proc_cpu` symbols, and run `tools/plan153/verify_campaign.py` in strict
  `--schema current` mode after every step and across the whole staging directory before publishing
  `machine.txt`. The `--schema current` gate (kept separate from explicit `--schema legacy-archive`
  used only for historical `2026-12-05` runs) parses JSON strictly, rejects `libtest`
  zero-match/wrong-test/ignored outputs, allowlists public `storage_*` keys (rejecting
  `storage_nvme_model`, unknown `storage_*` keys, duplicate `storage_*` and required `machine.txt`
  fields, and any `storage_*` keys on non-UniFi runners), enforces strict JSON-type-aware stream-to-summary
  equivalence (`LIVE_ROW` vs `LIVE_SUMMARY.rows` and `OVERRIDES_REVERT_CASE` vs
  `OVERRIDES_REVERT_SUMMARY.cases`, rejecting `false` vs numeric `0`), enforces every
  producer/consumer field (`window_p99_us`, typed integer indices rejecting boolean `batch_index`,
  non-empty `planned_batches` entries and plan aggregates, leading and inter-batch continuity and
  activation-vs-batch peak reconciliation in `heap_verify.log`, per-repeat sample arrays,
  per-variant budgets and paired companion counts, `clock_getcpuclockid`, runtime `ObjectPlan`
  provenance, recomputed per-batch and joining-batch exact live-heap reserve verdicts, and `null`
  sampled RSS verdicts), checks `edge_prod_sha256` parity between `machine.txt` and all four
  live-edge logs, validates runner architecture across `machine.txt` and every artifact (requiring
  `arm_cold_probe.json` on `aarch64` and rejecting it on `x86_64`), and requires a recognized
  physical whole-disk `block_dev` + consistent `storage_block_bus` + `storage_block_controller`, sanitized canonical
  source/parent/member single-disk storage lineage and filesystem evidence (`storage_mount_source ==
  storage_mount_resolved`, `storage_mount_source_kind`, `storage_fs_evidence`, plus
  `storage_fs_members` and `btrfs_members:` chains for `btrfs`; refusing `nullb0`/virtual devices,
  virtual SCSI/NVMe-oF controllers,
  leaked alias paths such as `/dev/disk/by-uuid/...`, missing/external-journal ext4 evidence,
  unenumerated or missing-`devinfo` Btrfs, `f2fs`/`xfs`/`zfs`/`bcachefs`, multi-disk
  `dm`/`md`/Btrfs arrays, mismatched direct sources such as `/dev/sda1` claimed as an NVMe
  partition, and `tmpfs`), and sector-aligned positive `block_dev_host_write_bytes` counters
  (`% 512 == 0` and `% storage_logical_block_size == 0`) on every active write window of
  `compaction_ssd_x86.json` for `unifi-arm64`. Storage-lineage verification is bounded to
  preflight and post-run `check-storage` checks plus before/after per-subcommand mount-identity
  verification in `bundle_measure.rs`, and `/sys/block/<block_dev>/stat` counts whole-disk writes
  (including any unrelated host traffic); operators running the UniFi hardware campaign must keep
  mount topology and unrelated host disk activity stable throughout the measurement window.

The harness change #118 needs (block-device physical writes under production shard caps and 60+
days of history) remains separate work for that issue.
