# Plan 153 §7: what the hosted-runner campaign measured, and what it couldn't

Issue #29. The raw output of each run is under `results/`, with its machine metadata, and
[`results/summary.md`](results/summary.md) holds every figure below for both runs, generated from
those files by `summarise.py`. The tables here are trimmed from it, and a prose figure is either in
it or worked out from figures that are, as the text says; one that disagrees with `summary.md` is
an error in this file. Items 1, 2 and 4–7 quote the x86_64 run unless they say otherwise. Times are
median [min–max] over the repeats stated; counts are as the run wrote them.

## Where each decision stands

| §7 item | Rule | Where it stands |
|---|---|---|
| 4. IP range deltas | JSON lines against binary | **Settled**: codec 2 (#69) wins on wire, decode time and allocations. |
| 2. Writes and compaction | how much more exact overlays compact; front-coded against legacy writes | **Whole-base replacement by default and retiring overlays: rejected** on writes. Physical writes, journal included, and fixed partitions: open. |
| 5. Rich-rule cost | binary pays past ~5% of activation CPU or 2× charged RAM | **RAM past 2× on every modifier-heavy fixture**, and, by estimate, CPU past 5% for lists with PSL entities: #67. The no-entity CPU shares are inflated by their test's small denominator. |
| 6. Overrides, batches, revert | sizes, batches, peaks, revert time | **Sizes recorded.** Batch counts and per-batch peaks come from padded configs, and the revert from a warm store: real configs and a cold store are open. |
| 7. `status.activations` | the counts §9 item 3 reads | **The counters that fired work**; several never fired. Which taints to narrow needs real deployments. |
| 1. The update window | RSS, CPU, DNS p99 against `d309166`; does `BATCH_RESERVE` cover RSS | **Not settled.** No baseline ran, and the window p99 of an update isn't comparable with its control's. `BATCH_RESERVE`: #88. |
| 3. ARM cold probe CPU | cold-probe CPU on a UniFi-class gateway | **Not settled.** The cold rounds timed reads, not CPU, on a runner that isn't a gateway. |

#29 stays open for items 1 and 3, item 2's physical writes and fixed partitions, item 6 on real
configs, and item 7 from deployed edges; "What would settle the rest", at the end, lists the method
each needs. Decision record 0190 records the settled outcomes.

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
that no query times out or answers wrongly; a violation would have failed the run.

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

**`BATCH_RESERVE` against RSS** — the rule's second half — gives a mixed picture, and #88 has it.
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

The live heap stays inside the reserve in every case, so the memory the plan accounts for is
right. One caveat: `heap_verify` plans each case with the standalone planner and default inputs
(nothing outside the bundles, no verdict sets), not the inputs the runtime used, and checks only
that the batch counts agree, so its plan peak could differ from the runtime's; and its sampler
can miss the last publication's observation, so its own peak could read low. What overshoots is RSS — allocator retention — on a delta in one case and a base in
another, and in the live window that RSS also carries the cache growth above. arm64 agrees in
kind (4 of 25 live rows short: three base replacements and one tight delta). The reserve was never
meant to model allocator retention; whether it should is #88's question, and the figure it would
have to cover is not calibrated by these runs.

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
are open.

## Item 3 — the cold probe, on arm64

A 1.09M-key layout (the HaGeZi and TIF lists together) in one shard and in sixteen, and the
282k-key old revision, each as legacy pages and as front-coded pages with 16-row restarts. The
warm rounds decode every query fifteen times; the cold rounds probe eight times, after
`POSIX_FADV_DONTNEED`, with `mincore` showing no page resident before a round and, after it, none
beyond the round's own probe pages. That doesn't prove every probe was cold: a page read ahead for
one probe that a later probe of the same round wanted counts as expected, and that probe found it
warm. The drive's own cache can't be flushed from userspace.

| layout | pages B, legacy → front-coded | 4 KiB pages | warm ns/probe, legacy → front-coded (hit / miss) | cold µs/probe, legacy → front-coded (hit / miss) | probes a round |
|---|---|---|---|---|---|
| 1.09M keys, 1 shard | 40,022,016 → 13,012,992 | 9770 → 3176 | 824 → 2068 / 803 → 1973 | 118.8 → 116.9 / 118.5 → 117.7 | 250 + 250 |
| 1.09M keys, 16 shards | 39,858,176 → 15,007,744 | 9715 → 3648 | 817 → 1972 / 834 → 1935 | 118.6 → 115.5 / 118.3 → 112.3 | 250 + 250 |
| 282k keys, 1 shard | 10,358,784 → 3,719,168 | 2528 → 907 | 561 → 1698 / 562 → 1616 | 107.9 → 108.1 / 108.8 → 108.3 | 89 + 87 |

(Ranges for every cell are in `summary.md`.)

**What it shows.** Front-coded files hold about a third as many pages. Warm, a front-coded page
decodes 2.3–3.0× slower — about 2 µs a probe against 0.6–0.8 µs — because a probe walks up to
sixteen restart rows. Cold, a probe takes 108–119 µs of wall time on either layout, and the two
differ by less than the spread between rounds. The 8-bit filter, which both layouts carry, kept
99.6% of the misses (33,458 of 33,606 in one shard) from reading the disk at all.

**What it can't show.** The rule asks for cold-probe *CPU*, and the cold rounds took CPU from
`/proc/self/stat`, whose 10 ms ticks are coarser than a round's whole CPU: 10 of the 12 cold
CPU medians read zero. The wall times are mostly the runner's virtual disk. And the runner isn't
a UniFi-class Cortex-A53 with its own NVMe, which is the machine the item is about.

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
fired, so their plumbing isn't tested here. Both boots are scripts that set off one taint of each kind they show, so the counts say the
plumbing works, not which taints a real fleet hits. §9 item 3's question — which to narrow — needs
deployed edges. (The script's step meant for `answer_rule` lands as `bundle_class`: an answer rule
needs an allow change beside it.)

## What would settle the rest

For #29, the measurements the method above couldn't make:

- **Item 1 against a baseline, on a quiet machine.** On an uncontended machine, as #29 asks, run
  `d309166` on its own format with the same pinned feeds. (An A/B of the delta codec on this build
  would answer only the codec's share, not exact overlays', front-coded pages' or the layer's.)
  Give update and control the same fixed window with a
  thousand samples or more, so p99 means the same thing on both. Take CPU from thread or process
  CPU clocks rather than ticks, give the base replacement a control with its own companions, and
  ask names from a bounded, pre-warmed pool so the cache doesn't grow RSS under the measurement.
- **`BATCH_RESERVE` (#88).** Read the edge's peak from a cgroup v2 `memory.peak`, each case in a
  process of its own and with and without query load, and set it against the joining-step reserve
  the planner actually applies. (`heap_verify` ran its six cases in one process, so allocator
  retention carried over between them.)
- **Physical writes.** Count block-device writes, journal included (a loopback ext4 image and its
  `/sys/block` statistics on a runner, `nvme smart-log` on hardware); write hot shards, heads and
  `overrides.bin` too; use production's shard caps and tiering; replay at least 60 days so the
  16 MiB budget and the 30-day backstop both come into play. Compare front-coded with legacy, and
  exact with slot-only at 4 MiB a bundle. Fixed partitions get their answer from that run.
- **Item 3 on the hardware.** On a UniFi-class Cortex-A53 with its NVMe, time each cold round with
  `CLOCK_THREAD_CPUTIME_ID`, and add an end-to-end lookup through `cold.idx` and the filter.
- **Rich-rule CPU in context.** Change `rich.json` inside a realistic activation and compare it with
  the same activation unchanged on the same build, the segment's drop outside the timer.
- **The revert from a cold store**, and batch counts and per-batch peaks on unpadded configs at 64,
  128 and 384 MiB.
- **Item 7 from deployed edges**, once there are some, and a scripted boot that fires the counters
  that never did (an `answer_rule` taint needs an allow change beside it).

**Harness defects to fix before the next campaign.** A review of the harnesses found these. None
is fixed here, because the harnesses stay as the recorded runs used them, and each says whether
it could have touched a recorded figure:
- The cold probe keeps a round whose `mincore` check finds a resident page, rather than rejecting
  it, and indexes `mincore` by 4 KiB file page, which is wrong on a kernel with larger pages. Not
  here: no round found a resident page before it or an extra one after it, which a 64 KiB-page
  kernel would also have shown. The after-round check can't see readahead onto a page a later
  probe of the same round wanted (above), so check residency before each probe, or space probes
  beyond the readahead window.
- Scheduler CPU misses a thread that exits mid-window, and silently skips one whose `sched` file
  it can't read (item 1, *CPU to the millisecond*): a sweep should fail when its thread set
  changes or a read fails.
- `heap_verify` plans with default inputs (item 1, `BATCH_RESERVE`). Its per-batch peaks can also
  land in the next batch when a sample races a batch boundary; only whole-run peaks are quoted
  here.
- `heap_verify` can stop capturing before the publisher's last callback runs, and its sampler can
  return its peak before that callback's observation lands. A callback that never lands fails the
  run's count check, but one that lands late can pass the check and still be missing from the
  peak, so a passing run doesn't rule out a low in-process peak (item 1, `BATCH_RESERVE`).
  Synchronize the sampler with the callback.
- The revert check counts fetches of old blobs and of the old target head, not of old companion
  heads, so "no old blob fetched" covers blobs only.
- The rich-rule share falls back to wall time when a scheduler figure is missing. Not here: none
  was.
- `compaction-ssd` deletes and recreates two fixed directory names under the directory it is
  given, whatever they held, and `arm-cold-probe` overwrites fixed page-file names under its own. Both runners now hand it a directory inside their own per-run scratch,
  so that can't reach anything else; run on its own, it still can.

`run_campaign.sh` now runs the cold probe on aarch64 and records `lscpu`, and its binary check
fails closed. `run_unifi_arm.sh`, for the gateway run, predates those fixes: it skips the
companion variants and the in-process checks, names its files apart from what `summarise.py`
reads, and times cold rounds with the same ticks, so it needs the item 3 change before it can
settle anything. The harness changes the rest would need are new work, not fixes to this run.
