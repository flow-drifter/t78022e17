# Plan 153 §7: the measurements activation was waiting on

Issue #29. Every figure below comes from `results/`, which holds the raw output of
`run_campaign.sh` with the machine metadata of each run. Times are reported as median
[min–max] over the repeats stated; counts (bytes, allocations, batches, pages) are
deterministic and reported as they came out.

**Where the figures land.** Every item is measured. Item 3 has its first ARM figures, from a
runner rather than a gateway, and the rest of the campaign ran natively on arm64 as well as on
x86_64, so each figure below has a second architecture behind it (`results/2026-12-05-arm64/`). Two decision rules fail, each with an issue of its
own: the rich-rule cost of modifier-heavy bundles, on both of its thresholds (#67, filed from the
earlier run and confirmed here), and `BATCH_RESERVE`, which does not cover a cold base
replacement's RSS excess on a tight budget (#88). Everything else passes: the binary IP range
codec #69 shipped is cheaper than the JSON lines it replaced on every axis, exact overlay entries
cost more compaction than slot-only ones but within what the budget absorbs, and the update window
costs about a megabyte of RSS and one to two milliseconds of DNS p99 over an idle window of the
same shape.

## The runs

| | x86_64 | arm64 |
|---|---|---|
| machine | GitHub `ubuntu-latest`, AMD EPYC 7763, 4 cores, 16 GB | GitHub `ubuntu-24.04-arm`, Neoverse, 4 cores |
| measured | `06179bb` (`main` at `aa1b531` and the harnesses) | `a3c177a` (the same, and item 3's path fix) |
| production `picket-edge` | verified free of `testkit`, SHA-256 in `machine.txt` | the same |
| results | `results/2026-12-05-x86/` | `results/2026-12-05-arm64/` |

Both are hosted runners shared with other tenants, so every time below is an upper bound, as the
issue asks. The x86 harness file names are the campaign's own (`compaction_ssd_x86.json` keeps its
name on arm64 too). Counts — bytes, allocations, batches, pages — are deterministic and agree
between the two runs.

## How the campaign runs

`run_campaign.sh <out_dir> <work_dir>` does the whole thing from a clean checkout:

1. `fetch_feeds.sh` fetches the pinned feed revisions and checks every one against its SHA-256,
   so a run is reproducible from the feeds up (HaGeZi's `ultimate` and TIF lists, the AdGuard DNS
   filter, and `ipverse/rir-ip`'s US v4 and v6 aggregates at pinned commits).
2. It builds the production `picket-edge` in an isolated target directory, then **proves the
   binary is free of the `testkit` feature** — no `testkit` in any compiled artifact's feature
   list, and no `hash::testkit` symbol or string in the binary — before any harness is compiled.
   The measured binary's SHA-256 is recorded with the figures.
3. The harnesses are built in a second target directory and run against that binary.

The three harnesses live in `tools/plan153/` and are copied into a disposable `git worktree` at
run time, so the product's sources and `Cargo.lock` are never modified:

- `bundle_measure.rs` — bundle-level counts: IP range deltas (item 4), rich rules and
  `overrides.bin` (items 5 and 6a), compaction and physical SSD writes (item 2), the cold probe
  (item 3).
- `edge_live_measure.rs` — the live update window against a real edge process with offered load
  (items 1, 5b, 6 and 7).
- `edge_heap_measure.rs` — in-process plan, layer and per-batch boundary checks (items 1b, 6b, 6c).

## Item 1 — the live update window

**Rule** (plan §7 item 1): record edge peak RSS, CPU over the window and DNS p99, with sample
counts, three or more repeats and ranges, and whether `BATCH_RESERVE` covers accounted memory
against RSS. The format decision that waits on it (0190, "gzip binary domain deltas"): confirm
the window shows no regression in RSS, CPU or DNS p99; if it does, record whether JSON lines or
plain binary should return.

**Deviation from the plan, and why.** The plan asks for the comparison against the historical
revision `d309166`. That revision predates the current head, delta and page formats, so a build
of it cannot read the heads this campaign publishes, and a comparison against it would measure
two different products rather than the cost of the window. The campaign instead runs **matched
controls on the same build**: for each memory budget and companion-bundle set, a `no_update`
window with the same offered load and no activation, against the `delta_*` and `base_*` windows
that activate. The question the rule asks — does the update window cost RSS, CPU or DNS latency —
is what the control answers, and it answers it on the product as it ships.

Five repeats of each variant, each with a matched `no_update` control under the same offered load
(1000 queries a second, 25% hits, 25% blocked subdomains, 25% misses, 25% exact-only subdomain
misses). Not one query went unanswered or answered wrongly in any variant (`timeouts` and `wrong`
are zero in all 45 rows).

| variant | peak RSS KiB, median [range] | window CPU ms | DNS p99 µs in the window | window ms |
|---|---:|---:|---:|---:|
| `no_update_384` (control) | 29328 [29152–29576] | 110 [110–120] | 413 [376–1796] | 502 |
| `delta_fast_384` | 29828 [29304–30012] | 60 [50–70] | 1849 [806–5240] | 67 |
| `no_update_tight` (control) | 52044 [51532–52788] | 100 [100–120] | 403 [387–432] | 501 |
| `delta_layered_tight` | 52420 [52188–52628] | 70 [70–70] | 1078 [1025–3325] | 84 |
| `base_layered_tight` | 52532 [52004–52776] | 190 [180–200] | 894 [692–4176] | 202 |
| `no_update_128_companions` (control) | 158172 [157980–158552] | 110 [110–110] | 447 [413–467] | 502 |
| `delta_layered_128_companions` | 157640 [156792–158000] | 70 [60–80] | 1299 [899–4639] | 84 |
| `no_update_384_companions` (control) | 415748 [415192–417600] | 110 [100–120] | 455 [424–490] | 502 |
| `delta_layered_384_companions` | 416796 [415528–417716] | 90 [80–100] | 1326 [834–6313] | 102 |

**RSS.** An update window costs at most about a megabyte of peak RSS over its control, and the
128-companion delta came in slightly *below* its control, so the difference is inside the noise of
a 158 MB process. No regression.

**CPU.** The windows are not the same length — a control window is the full 500 ms of load, an
update window is as long as the update takes — so the absolute figures compare only within a row.
Per millisecond, a delta window costs about four times an idle one (0.9 against 0.22 ms of CPU a
millisecond) and a base replacement about four and a half, which is the work itself, not a
regression in it. A base replacement costs about three times a delta's CPU and three times its
wall time.

**DNS p99.** Inside the window p99 rises from about 0.4 ms to 1.0–1.9 ms, with single repeats as
high as 5.2 ms (`delta_fast_384`) and 6.3 ms (`delta_layered_384_companions`). That is the cost of
the window on a contended four-core runner; it is an upper bound, not a gateway's figure.

**`BATCH_RESERVE` (the rule's second half): it does not always cover the accounted memory against
RSS.** Of the 25 rows that report the comparison, 20 are covered and 5 are not — every repeat of
`base_layered_tight`. There the reserve is 2% of a 24 MiB budget, 503 KiB, while RSS runs
774 KiB–1.09 MiB over the plan's peak. On arm64 it falls short in 4 of 25 rows — three base
replacements and, once, a delta update on the same tight budget — so a tight budget can leave even
a delta short of it, and a base replacement is where it happens reliably. Filed as #88 with the
rows of both runs.

## Item 2 — physical SSD writes and compaction frequency

**Rule**: physical SSD writes for cold base replacement and compaction under real churn,
front-coded against legacy, and how much more often compaction runs with exact overlay entries.

**How much more often compaction runs with exact overlay entries**, over the 69 pinned HaGeZi
revisions of 27 days (301,065 cold and 299,376 hot operations, mean cold key 19.6 B):

| overlay budget | compactions, exact | compactions, slot-only | hot rebuilds, exact / slot-only | cold rebuilds, exact / slot-only | peak overlay B, exact / slot-only |
|---|---:|---:|---:|---:|---:|
| 16 MiB (the UniFi default) | 0 | 0 | 0 / 0 | 0 / 0 | 16,416,454 / 9,848,088 |
| 4 MiB | 27 | 13 | 17 / 7 | 26 / 14 | 6,024,658 / 5,415,168 |
| 2 MiB | 34 | 29 | 46 / 23 | 32 / 23 | 4,188,819 / 3,256,560 |
| 1 MiB | 47 | 36 | 93 / 56 | 76 / 54 | 3,377,874 / 2,263,272 |
| none | 68 | 68 | 1088 / 1088 | 272 / 272 | 2,430,651 / 1,446,096 |

Exact entries cost 1.6–2.1× the overlay bytes of slot-only ones, and below 4 MiB that turns into
roughly twice the compactions and rebuilds. At the 16 MiB budget the edge ships with, a month of
this feed's churn compacts **not once** under either scheme: the exact overlay peaks at 16.4 MB,
just over the budget, so the margin there is thin but it holds.

**Physical writes under churn**, from `/proc/self/io` (no `nvme smart-log` on the runner, so
host-level amplification is not measured):

| run | codec | logical B | write_bytes | files | ms |
|---|---|---:|---:|---:|---:|
| 16 MiB, 1 bundle (UniFi default) | codec 2 | 2,833,531 | 3,428,352 | 272 | 515 |
| 16 MiB, 1 bundle | legacy codec 1 | 2,944,770 | 3,522,560 | 272 | 848 |
| 1 MiB, 1 bundle | codec 2 | 987,775 | 44,720,128 | 500 | 6012 |
| 1 MiB, 1 bundle | legacy codec 1 | 1,458,298 | 71,802,880 | 380 | 5430 |
| 4 MiB, 4 bundles | codec 2 | 3,951,100 | 178,880,512 | 2000 | 7085 |
| 4 MiB, 4 bundles | legacy codec 1 | 5,833,192 | 287,211,520 | 1520 | 6349 |
| whole base by default, 1 bundle | codec 2 | 0 | 155,639,808 | 1088 | 17381 |

Front-coded codec 2 writes less than legacy everywhere: 3% fewer bytes at the default budget, 38%
fewer at 1 MiB, 38% fewer at 4 MiB across four bundles. Replacing the whole base by default
instead of keeping overlays writes 155 MB where the default scheme writes 3.4 MB, 45 times more,
which settles that option on writes alone.

## Item 3 — ARM (UniFi-class) cold probe CPU

**Rule**: in-page decode with 16-row restarts and an OS cold cache, against legacy pages.

**What this run is, and is not.** The campaign's arm64 job runs on a GitHub-hosted arm64 runner
(Neoverse), not on a UniFi-class Cortex-A53 gateway with its own NVMe. Its figures are therefore
a **floor** for real edge hardware, not the answer the plan asks for: the decode is CPU-bound, so
a slower core scales it up, and the runner's page cache and storage are not a gateway's. They do
settle the shape of the cost, and they are the first ARM figures the item has had.

Two layouts of the same 1.09M keys (the HaGeZi and TIF lists together) and one of the 282k-key
old revision, each as legacy pages (codec 1) and as front-coded pages with 16-row restarts
(codec 2). The in-page decode is fifteen warm rounds over every query; the cold probe is eight
rounds of 250 hits and 250 misses, with the OS page cache **verified empty before each round**
through `mincore` (no page resident before, no readahead after). The drive's own DRAM and SLC
cache cannot be flushed from userspace and are not controlled for.

| layout | pages B, legacy → front-coded | warm in-page decode ns/probe, legacy → front-coded | cold probe µs/probe, legacy → front-coded |
|---|---:|---:|---:|
| 1.09M keys, 1 shard | 40,022,016 → 13,012,992 (0.33×) | hit 824 → 2068, miss 803 → 1973 | hit 118.8 → 116.9, miss 118.5 → 117.7 |
| 1.09M keys, 16 shards | 39,858,176 → 15,007,744 (0.38×) | hit 817 → 1972, miss 834 → 1935 | hit 118.6 → 115.5, miss 118.3 → 112.3 |
| 282k keys, 1 shard | 10,358,784 → 3,719,168 (0.36×) | hit 561 → 1698, miss 562 → 1616 | hit 107.9 → 108.1, miss 108.8 → 108.3 |

The two codecs trade the same way in every layout:

- **Warm, the front-coded page decodes 2.4–3.0× slower** — about 2 µs a probe against 0.8 µs —
  because a probe walks up to sixteen restart rows instead of reading one fixed-width record.
- **Cold, the difference is gone.** Both cost about 110–119 µs a probe, and that is the read: the
  decode is under 2% of it on either codec. Front-coded is marginally *faster* cold in five of six
  comparisons, since its pages are a third the size.
- **Misses rarely read at all.** The front-coded layout's 8-bit filter (1.2 MB for 1.09M keys) sent
  33,458 of 33,606 misses away without touching the disk, a false-positive rate of 0.44%.

A cold probe is a page read, not a page decode, and that is the case that matters on a gateway:
cold pages are by definition the ones not in memory. A Cortex-A53 is in-order and several times
slower per clock than this Neoverse, so its ~2 µs decode may become 6–8 µs — still a small part
of a read that a gateway's storage will not make faster than this runner's. That is an inference
from these figures, not a measurement on the hardware, which is still the one to take (below).

## Item 4 — IP range deltas, JSON lines against binary

**Rule**: wire size, allocations and decode time, JSON lines against binary. 0190 kept JSON lines
"until a production codec has its own specification"; the decision to record is whether that
codec was worth specifying.

**Already decided, now confirmed.** #69 shipped the binary codec (`PKTD\x02\x03`, `FORMAT` 5 → 6)
and moved the JSON-lines codec it replaced to `delta::candidate` behind the `delta-bench` feature.
This campaign measures the **shipped** encoder and decoder against that retired codec at the same
replay boundary, through the production `read_range_input` path with its `DeltaRef` listing and
`Allowance` admission.

Fifteen rounds a case, the first decoder rotating each round, allocation tracking off for the
timed runs. `json_unlisted` is the retired codec through `read_range_delta`; `json listed` is the
same codec through the production path with its `DeltaRef` listing and `Allowance`;
`binary (shipped)` is codec 2 through that same path.

| case | ops | shards | wire JSON → binary | peak live B, JSON → binary | allocations, JSON → binary | decode ms, JSON → binary |
|---|---:|---:|---:|---:|---:|---:|
| control v4, 4100 ranges | 4100 | 1 | 36,242 → 22,792 (0.63×) | 249,284 → 248,621 | 16,412 → 8 | 2.396 → 0.196 (0.08×) |
| control v6, 4100 ranges | 4100 | 1 | 34,233 → 22,989 (0.67×) | 249,289 → 248,621 | 16,412 → 8 | 2.691 → 0.297 (0.11×) |
| real HaGeZi TIF v4 | 8001 | 200 | 101,205 → 51,555 (0.51×) | 494,844 → 494,176 | 34,006 → 1,202 | 6.315 → 1.869 (0.30×) |
| real RIR US v4 | 531 | 64 | 15,230 → 8,457 (0.56×) | 96,432 → 95,768 | 2,766 → 386 | 0.790 → 0.430 (0.54×) |
| real RIR US v6 | 198 | 1 | 1,507 → 1,224 (0.81×) | 62,012 → 61,325 | 804 → 8 | 0.135 → 0.020 (0.15×) |

The codec was worth specifying: half to two thirds of the wire, a decode 2–12 times faster, and
one op-table allocation a shard against one per operation. Peak live bytes are near enough equal,
because both decoders end up holding the same op table — the JSON path's cost was the 16,412
intermediate allocations it made getting there, which is what the unlisted column's 641 KB peak
shows when no `DeltaRef` bounds it.

## Item 5 — rich-rule cost

**Rule**: `rich.json` bytes, charged bytes, parse CPU and peak allocations, for the AdGuard DNS
filter and for a 10k-rule custom list with modifiers. Binary rich rules pay only if the parse
exceeds about 5% of activation CPU, or the charged RAM exceeds 2× the JSON bytes.

Fifteen rounds a case. The rule has two thresholds, and modifier-heavy bundles fail **both**.

| fixture | rich.json B | charged B | ratio | over 2×? | rich rules | parse CPU ms, median |
|---|---:|---:|---:|---|---:|---:|
| `adguard_dns_filter` | 47 | 0 | — | no | 0 | 0 |
| `custom_10k_shared_with_psl_entities` | 2,191,675 | 13,165,376 | **6.01×** | yes | 1,285 | 20 |
| `custom_10k_shared_no_entities` | 143,488 | 668,992 | **4.66×** | yes | 1,285 | 0 |
| `custom_10k_unique_da_with_psl_entities` | 2,426,514 | 14,679,104 | **6.05×** | yes | 3,037 | 30 |
| `custom_10k_unique_da_no_entities` | 325,767 | 1,930,432 | **5.93×** | yes | 3,037 | 0 |

Parse CPU as a share of an activation's, five repeats:

| fixture | delta update | base replacement |
|---|---:|---:|
| `adguard_dns_filter_plus_1_rich` | 0.019% | 0.008% |
| `custom_10k_shared_no_entities` | 14.7% | 11.2% |
| `custom_10k_unique_da_no_entities` | 30.2% | 25.1% |
| `custom_10k_shared_with_psl_entities` | **60.6%** | **58.4%** |
| `custom_10k_unique_da_with_psl_entities` | **62.2%** | **58.5%** |

A plain domain blocklist with one rich rule is nowhere near either threshold. A 10k-rule custom
list with modifiers charges 4.7–6.1× its `rich.json` bytes (the rule says 2×) and spends 11–62% of
the activation's CPU re-parsing the segment and rebuilding its entity tries (the rule says 5%).
Both halves of the rule are therefore met, and by a wide margin — which is #67, already open from
the earlier run and confirmed here on current `main`. #67's reading stands: fix the in-memory
representation and the entity tries first, then re-ask whether a binary wire format is still
wanted, since the wire is not what costs.

## Item 6 — `overrides.bin` and activation figures

**Rule**: `overrides.bin` size and the layer's RAM; for a delta update and a base replacement on a
UniFi-class budget, the number of batches and the peak per batch, and the time to revert from the
store.

`overrides.bin` and the layer's RAM, by bundle:

| bundle | compiled keys | `overrides.bin` B | layer RAM B | override keys | pattern cost B |
|---|---:|---:|---:|---:|---:|
| `adguard_dns_filter` | 198,863 | 663,974 | 747,256 | 11 | 2,653,906 |
| `hagezi_ultimate` + AdGuard exceptions | 282,361 | 663,974 | 747,256 | 11 | 2,653,906 |
| `hagezi_ultimate` + custom 10k | 292,351 | 72,125 | 77,968 | 2,000 | 0 |
| custom 10k (each of four shapes) | 10,000 | 72,125 | 77,968 | 2,000 | 0 |

So a realistic block bundle's layer costs well under a megabyte: 650 KB of `overrides.bin` and
747 KB resident for a 200k-key AdGuard filter, 72 KB and 78 KB for a 10k custom list. The pattern
cost is the budget's own figure, not resident bytes.

Batches, per-batch peaks and the time to revert from the store, five repeats a case:

| case | mode | budget MiB | batches | max batch peak B | max revert peak B | revert wall ms, median [range] |
|---|---|---:|---:|---:|---:|---:|
| `adguard_dns_filter` | delta update | 192 | 19 | 200,576,553 | 199,408,792 | 151 [151–169] |
| `adguard_dns_filter` | delta update | 384 | 19 | 399,904,149 | 398,736,388 | 153 [152–187] |
| `adguard_dns_filter` | base replacement | 24 | 4 | 24,639,340 | 24,639,340 | 254 [237–304] |
| `adguard_dns_filter` | base replacement | 384 | 5 | 395,120,492 | 394,574,251 | 237 [234–288] |
| `hagezi` + AdGuard exc | delta update | 192 | 36 | 200,501,029 | 199,539,977 | 187 [185–220] |
| `hagezi` + AdGuard exc | delta update | 384 | 36 | 399,801,398 | 398,840,346 | 187 [185–237] |
| `hagezi` + AdGuard exc | base replacement | 64 | 7 | 66,562,479 | 65,742,792 | 269 [253–291] |
| `hagezi` + AdGuard exc | base replacement | 384 | 35 | 395,989,439 | 394,898,981 | 305 [300–341] |

A revert from the store takes a quarter of a second at worst. A tight budget costs batches, not
failures: a base replacement of the AdGuard filter runs in 4 batches on 24 MiB where it runs in 5
on 384 MiB, and the per-batch peak tracks the budget it was planned against, which is the planner
holding each batch to the headroom it was given. The tight base replacement is also where
`BATCH_RESERVE` fell short (item 1, #88).

## Item 7 — the `status.activations` counts

**Rule**: from a realistic run, report the modes, batches per activation, taints by reason,
reverts and time spent `reverting`, resumes, `recovery_unavailable`, and `activation_unstaged` by
reason — the counts that show what to narrow (plan §9 item 3).

Two boots, one routine and one with an injected fault:

| | routine | injected fault |
|---|---|---|
| modes | `one_batch` 4, `several` 3 | `one_batch` 1, `several` 1, `degraded` 1, `refused` 1 |
| batches per activation | 1: 4, 3–4: 2, 17+: 1 | 1: 1, 2: 1 |
| taints by reason | `global_field` 2, `upstream` 2, `bundle_class` 1, `profile_field` 1 | `profile_field` 2, `global_field` 1, `upstream` 1 |
| reverts | none | 1 completed, 0 failed, 145 ms `reverting` |
| resumes | 0 | 0 |
| `recovery_unavailable` | 0 | 0 |
| `activation_unstaged` | none | `headroom` 1 |

The counts answer the question §9 item 3 asks them to: the taints that fire are `global_field`,
`upstream`, `profile_field` and `bundle_class`, so those are the four worth narrowing, and the
`answer rule`, `pattern budget` and `closure` reasons did not fire at all in either boot.
`by_mode.several` is populated here, which is the counter #69 made reachable — before that fix
every multi-batch plan counted as `staged`.

## What still has no figure

- **A UniFi-class gateway.** Item 3's figures come from an arm64 runner, which is Neoverse with a
  runner's storage. A Cortex-A53 gateway with its own NVMe is still the measurement the plan asks
  for, and the one that decides whether cold probe CPU is acceptable in the field.
- **The historical comparison against `d309166`.** Item 1 compares against matched controls on the
  same build instead, for the reason given under that item.
- **Real activations in the field.** Item 7's counts come from two scripted boots, not from edges
  serving real clients, so they show which counters work and which taints a realistic config
  reaches, not what the fleet does.
