# Plan 153: activation formats and costs

What the [Plan 153](../plans/153-activation-plan.md) measurements found about overlay, page and
delta formats, writes, activation cost and the revert (#29). Decision record
[0190](../decisions/0190-exact-membership-and-safe-activation.md) records the choices they support.

**Raw data.** The harnesses, verifiers, raw results and full write-ups are in git history at
`15fde24e4ca3fa240399a6d4ca4b426e0e4cbd16`, under `tools/plan153/` (`section7.md` has the complete
method and limits) and `crates/picket-bundle/examples/plan153_formats.rs`.

Times are median [min–max] unless stated. Section numbers (§7 item N) are the plan's.

## Outcomes

| question | outcome |
|---|---|
| Exact overlays (§2) | Adopted. 47.5 B an entry against 30.0 on the real feed diff. |
| Cold pages (§6.3) | Front coding with a restart every 16 rows: 11.92 B a key against 36.67 for the legacy hash pages. |
| Key deltas (§6.4) | Front-coded gzip binary: smaller on the wire than JSON lines, half its peak memory, 2.5× as fast to decode. |
| IP range deltas (§7 item 4) | Codec 2: 0.51–0.81× the wire, 1.8–12.2× as fast to decode. |
| Whole-base replacement (§7 item 2) | Rejected: 54× the writes of overlays at the shipped 16 MiB budget. |
| Fixed partitions (§7 item 2) | Rejected: 3.2–14.9× split/merge's device writes. |
| Update window (§7 item 1) | Accepted on absolute cost: 44–69 ms of CPU for a delta, 149 ms for a base replacement. |
| Cold probe on the gateway (§7 item 3) | Front coding adds about 5 µs of CPU to a cold hit. |
| Rich rules (§7 item 5) | Over the plan's RAM limit; fixed in memory by #67 (PR #99), with no binary format. |
| Batches (§7 item 6) | Every real config plans as one batch; the batch plan doesn't change. |
| Activation counts (§7 item 7) | Tests cover the counters the runs didn't fire. |

## Overlays

Memory of the overlay table on real HaGeZi keys:

| entries | legacy hash overlay B (slots only) | B/entry | exact overlay B (24 B slot + key arena) | B/entry | mean key B |
|---|---|---|---|---|---|
| 4100 | 123024 | 30.0 | 194554 | 47.5 | 17.4 |
| 50000 | 1500024 | 30.0 | 2451830 | 49.0 | 19.0 |
| 250000 | 7500024 | 30.0 | 12290087 | 49.2 | 19.2 |

## Cold pages

HaGeZi TIF ∪ Ultimate, 1,091,390 keys with a mean of 17.57 B. `rows/probe` is the number of in-page
comparisons after the one 4 KiB read every layout makes.

| shard keys | shards | layout | file bytes | B/key | record pages | RAM directory B | rows/probe hit | rows/probe miss |
|---|---|---|---|---|---|---|---|---|
| 65536 | 17 | legacy hash (16 B hash, u64 value) | 39112704 | 35.84 | 9532 | 0 | 57.8 | 57.0 |
| 65536 | 17 | hash + full key (control) | 70172672 | 64.30 | 17115 | 0 | NaN | NaN |
| 65536 | 17 | keyed hash pages (key, no hash) | 27676672 | 25.36 | 6740 | 0 | 82.2 | 83.2 |
| 65536 | 17 | front-coded, 200-row cap (prototype) | 22466560 | 20.59 | 5468 | 118312 (Box: 183928) | 99.6 | 101.9 |
| 65536 | 17 | front-coded, no row cap | 14405632 | 13.20 | 3500 | - | NaN | NaN |
| 65536 | 17 | front-coded, restart every 16 rows, no cap | 15036416 | 13.78 | 3654 | 87732 | 13.3 | 13.4 |
| 1100000 | 1 | legacy hash (16 B hash, u64 value) | 40022016 | 36.67 | 9770 | 0 | 56.4 | 55.5 |
| 1100000 | 1 | hash + full key (control) | 75440128 | 69.12 | 18417 | 0 | NaN | NaN |
| 1100000 | 1 | keyed hash pages (key, no hash) | 30126080 | 27.60 | 7354 | 0 | 75.2 | 76.0 |
| 1100000 | 1 | front-coded, 200-row cap (prototype) | 22380544 | 20.51 | 5463 | 118379 (Box: 183935) | 100.4 | 95.3 |
| 1100000 | 1 | front-coded, no row cap | 12234752 | 11.21 | 2986 | - | NaN | NaN |
| 1100000 | 1 | front-coded, restart every 16 rows, no cap | 13004800 | 11.92 | 3174 | 76316 | 13.5 | 13.5 |

The order holds on 282,351 keys in 1,024-key shards: 23.83 B a key front-coded against 38.81 legacy.

Production pages later replaced whole first names in the RAM directory with shortest separators.
[Record 0140](../decisions/0140-shortest-page-separators.md) has those measurements.

## Deltas

### Prototype

| case | ops | encoding | wire B | decoded B (uncompressed) | allocations | bytes allocated | decode ms median [min–max], 15 runs |
|---|---|---|---|---|---|---|---|
| real HaGeZi diff | 4100 | gzip JSON lines (today) | 35503 | 183924 | 8210 | 1467923 | 1.445 [1.406–1.742] |
| real HaGeZi diff | 4100 | gzip binary ops, keys front-coded (wire size only) | 34321 | 57886 | - | - | - |
| real HaGeZi diff | 4100 | gzip binary ops | 37533 | 80943 | 9 | 272885 | 0.521 [0.507–0.654] |
| 100k real-key ops | 100000 | gzip JSON lines (today) | 780946 | 4672792 | 200010 | 31718161 | 34.683 [27.230–39.908] |
| 100k real-key ops | 100000 | gzip binary ops, keys front-coded (wire size only) | 732447 | 1358460 | - | - | - |
| 100k real-key ops | 100000 | gzip binary ops | 830526 | 2072790 | 9 | 3773365 | 10.257 [9.418–12.777] |

### Decoder gate

Each decoder returns the same replay-ready delta from a gzip blob in memory. Peak bytes count live
allocations up to that point, the returned data included.

| case | encoding | wire B | peak live B | allocations | decode ms median [min–max], 15 runs |
|---|---|---:|---:|---:|---:|
| real HaGeZi diff | JSON lines | 35503 | 518771 | 8235 | 1.586 [1.459–2.385] |
| real HaGeZi diff | plain | 36547 | 254271 | 8 | 0.678 [0.638–0.877] |
| real HaGeZi diff | front-coded | 33223 | 254271 | 8 | 0.609 [0.590–0.782] |
| 100k real-key ops | JSON lines | 780946 | 7555705 | 200044 | 41.096 [38.314–75.916] |
| 100k real-key ops | plain | 815823 | 4323549 | 8 | 17.401 [15.710–29.575] |
| 100k real-key ops | front-coded | 713497 | 4323549 | 8 | 16.156 [14.679–25.626] |
| IPv4 ranges | JSON lines | 36231 | 674418 | 16422 | 2.516 [2.223–2.880] |
| IPv4 ranges | fixed-width binary control | 25796 | 281394 | 11 | 0.266 [0.236–0.357] |
| IPv6 ranges | JSON lines | 34225 | 674415 | 16422 | 2.926 [2.480–6.567] |
| IPv6 ranges | fixed-width binary control | 26281 | 281391 | 11 | 0.303 [0.270–0.999] |

Front coding matched plain binary's peak memory and used 51.0% and 42.8% less than JSON lines in the
two key cases. The prototype's 81–88% saving was in bytes allocated over the whole decode, not peak.

A live trial (three edge processes a variant, 6,000 queries each) had no timeouts or wrong response
codes. Its DNS p99 varied too much between runs to rank the encodings.

### IP range deltas (§7 item 4)

Fifteen rounds through the production read path, JSON lines against codec 2 (#69):

| case | ops | shards | wire, JSON → binary | allocations, JSON → binary | decode ms, JSON → binary | speed-up |
|---|---:|---:|---|---|---|---:|
| control v4 | 4100 | 1 | 36,242 → 22,792 (0.63×) | 16,412 → 8 | 2.396 [2.387–2.479] → 0.196 [0.194–0.216] | 12.2× |
| control v6 | 4100 | 1 | 34,233 → 22,989 (0.67×) | 16,412 → 8 | 2.691 [2.684–2.722] → 0.297 [0.294–0.307] | 9.1× |
| HaGeZi TIF v4 | 8001 | 200 | 101,205 → 51,555 (0.51×) | 34,006 → 1,202 | 6.315 [6.285–6.402] → 1.869 [1.851–1.889] | 3.4× |
| RIR US v4 | 531 | 64 | 15,230 → 8,457 (0.56×) | 2,766 → 386 | 0.790 [0.767–0.809] → 0.430 [0.429–0.442] | 1.8× |
| RIR US v6 | 198 | 1 | 1,507 → 1,224 (0.81×) | 804 → 8 | 0.135 [0.134–0.149] → 0.020 [0.019–0.021] | 6.9× |

## Writes and compaction (§7 item 2)

### Compaction rate

69 HaGeZi revisions over 27.2 days, simulated. The simulation is deterministic.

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

Where the budget compacts at all, exact overlays compact 1.2–2.1× as often as slot-only ones. What
counts is the budget each bundle gets: four bundles sharing 16 MiB compact like one with 4 MiB.

### File writes

Cold files only, one run each:

| run | codec | base logical B | delta logical B | logical B | write_bytes | files |
|---|---|---:|---:|---:|---:|---:|
| 16 MiB, 1 bundle | codec 2 | 0 | 2,833,531 | 2,833,531 | 3,428,352 | 272 |
| 16 MiB, 1 bundle | legacy | 0 | 2,944,770 | 2,944,770 | 3,522,560 | 272 |
| 1 MiB, 1 bundle | codec 2 | 42,613,662 | 987,775 | 43,601,437 | 44,720,128 | 500 |
| 1 MiB, 1 bundle | legacy | 69,504,064 | 1,458,298 | 70,962,362 | 71,802,880 | 380 |
| 4 MiB shared, 4 bundles | codec 2 | 170,454,648 | 3,951,100 | 174,405,748 | 178,880,512 | 2000 |
| 4 MiB shared, 4 bundles | legacy | 278,016,256 | 5,833,192 | 283,849,448 | 287,211,520 | 1520 |
| whole base every revision | codec 2 | 153,331,291 | 0 | 153,331,291 | 155,639,808 | 1088 |

- Replacing the whole base at every revision writes 54× the logical bytes of the 16 MiB overlay run
  and 3.5× the 1 MiB one. That also rules out retiring overlays, which rewrite the base as often.
- Rewriting one cold base takes 14,287,450 B front-coded against 41,251,081 B legacy (0.35×).

### Device writes, journal included (#118)

152 HaGeZi Ultimate revisions over 68.6 days, replayed through core's compiler at the production
shard cap onto a fresh ext4 image, counting sectors written. Two repeats agreed within 0.2%. MB (10⁶
bytes) after the first revision; ratios are to split/merge.

| tier, overlay budget | split/merge | 16 fixed partitions | 64 fixed partitions |
|---|---:|---:|---:|
| cold, 16 MiB | 47.5 | 205.2 (4.32×) | 703.3 (14.81×) |
| cold, 4 MiB | 69.7 | 220.3 (3.16×) | 740.4 (10.62×) |
| hot, 16 MiB | 46.2 | 201.4 (4.36×) | 690.7 (14.94×) |
| hot, 4 MiB | 64.8 | 213.0 (3.29×) | 717.0 (11.06×) |

- **Fixed partitions lose on file count.** A partition gets a delta at nearly every revision, and
  every head lists every chain: 2,832–3,003 files at 16 partitions and 10,372–11,023 at 64, against
  465–489. The device writes 5.7–12.9× the file bytes, against 1.3–2.5× for split/merge.
- **Legacy pages** write 1.29× front-coded at 16 MiB (61.4 MB against 47.5) and 1.78× at 4 MiB
  (124.2 against 69.7), in the cold tier.
- **Exact overlays** write 1.29× slot-only in the cold tier (69.7 MB against 54.0) and 1.26× in the
  hot (64.8 against 51.5) at 4 MiB a bundle, where they compact twice as often.

The counter is what ext4 sent to the block layer, not what reached flash. The run covers one bundle
on one filesystem configuration.

## The update window (§7 item 1)

Five repeats a variant on a shared x86_64 runner (AMD EPYC 7763), product `aa1b531`, 1,000 queries a
second. Each update has a control with the same budget and no update. Net CPU is the window's
scheduler CPU less the control's for the same time.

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

No query timed out or got the wrong response code; answers weren't compared. The limits:

- An update window holds 66–282 queries, so its "p99" is one of its slowest few. Whole-run p99 was
  414–460 µs with an update against 403–454 µs without.
- Scheduler CPU reads low when a thread exits inside the window.
- `d309166`, the build before the format change, never ran, so this is the cost of an update, not of
  the change.

**`BATCH_RESERVE`** covered the live heap in every case on both hosted runners, but not always RSS.
Later local runs read the live heap higher, past the reserve on the tight budget. #88 settled that
the budget counts accounted memory, not RSS or allocator retention
([edge activation](../edge-activation.md), "What the budget counts").

## Cold-probe CPU on the gateway (§7 item 3)

A UniFi gateway with four Cortex-A73 cores and an internal NVMe SSD (#108). Each cell is the median
[min–max] of round means, in µs a probe.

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

Front coding adds about 5 µs of thread CPU to an end-to-end cold hit. A miss costs under 2 µs with
either format, because the resident filter answers it without a read. The runs controlled the OS
page cache; the SSD controller's cache state is unknown.

## Rich rules (§7 item 5)

Before #67, over fifteen rounds. `charged` is what the segment counts against the budget.

| fixture | rich rules | rich.json B | charged B | ratio | parse wall ms | peak live alloc B | allocations |
|---|---:|---:|---:|---:|---|---:|---:|
| `adguard_dns_filter` | 0 | 47 | 0 | — | — | 0 | 0 |
| 10k custom, shared, PSL entities | 1,285 | 2,191,675 | 13,165,376 | 6.01× | 22.23 [21.72–22.52] | 10,977,815 | 188,367 |
| 10k custom, shared, no entities | 1,285 | 143,488 | 668,992 | 4.66× | 1.00 [0.98–1.01] | 1,325,477 | 4,476 |
| 10k custom, unique, PSL entities | 3,037 | 2,426,514 | 14,679,104 | 6.05× | 24.64 [23.87–24.86] | 12,974,950 | 208,517 |
| 10k custom, unique, no entities | 3,037 | 325,767 | 1,930,432 | 5.93× | 2.87 [2.83–2.90] | 3,105,364 | 21,122 |

Every modifier-heavy fixture charged more than the plan's limit of 2× its JSON. By estimate, parsing
also passed the limit of 5% of an activation's CPU for lists with PSL entities. #67 fixed both in
memory, and record 0190 has the figures after it.

## Overrides, batches and the revert (§7 item 6)

| bundle | keys | `overrides.bin` B | layer RAM B | override keys | pattern cost B |
|---|---:|---:|---:|---:|---:|
| `adguard_dns_filter` | 198,863 | 663,974 | 747,256 | 11 | 2,653,906 |
| HaGeZi + AdGuard exceptions | 282,361 | 663,974 | 747,256 | 11 | 2,653,906 |
| HaGeZi + 10k custom | 292,351 | 72,125 | 77,968 | 2,000 | 0 |
| 10k custom (each shape) | 10,000 | 72,125 | 77,968 | 2,000 | 0 |

**The revert** took 58–102 ms from the failure to the old object published again (medians; 45–84 ms
on arm64), from a store still warm in the page cache. Each in-process revert fetched no old blob from
core. The revert from a cold store was closed without a measurement: a cold cache changes only its
time.

**Batches on real configs (#119).** The edge's own planner, with no padding, gives the same result
at 64, 128 and 384 MiB:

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

The tightest case leaves 38,240,419 B free at its peak against a 1,342,177 B reserve, so
`BATCH_RESERVE` never binds. These are accounted peaks, not measured heap.

## Activation counts (§7 item 7)

The routine and injected-fault boots fired the `one_batch`, `several`, `degraded` and `refused`
modes, four taints and one completed revert. Tests cover the counters they didn't fire:
`apps/picket-edge/tests/activation.rs`, the planner's `plan/object/tests.rs` and `bundles/counts.rs`.
Which taints a real fleet hits would need deployed edges, so that question is closed.
