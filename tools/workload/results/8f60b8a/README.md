> **Provisional harness-v3 checkpoint — known delivery-attribution flaw.** V3 reads latest delivery status after all edges answer and can attribute an earlier answer to a later publication. Its config/apply timings and derived comparisons are not accepted v4 baseline evidence. These raw results and historical interpretations are retained unchanged in substance. The standard (5 per build) and fanout (3 per build) campaign with harness v4 is deferred under #272 until the P1 incremental-build fix #275 merges.

# Workload refresh after the #153 rework

Measured product commit: `8f60b8a9aeb16be06735918c0729054adb9d48d7`, the head of
`claude/project-thread-9kb106` at the start of #272. The later `8f0e5895` advance contains
documentation and alert wording; it is not another joint-review fix round. The measured source
includes the joint-review fixes through #261. No product code changed for this refresh.

Five standard repeats per build, in ABBA order, compare a fresh `78649da` baseline with the
target. Three fanout repeats per build are in the [fanout report](fanout/README.md), which covers
every one of its 37 heuristic calls and distinguishes small CPU-rate/tick effects. The committed historical
[`78649da`](../78649da/) results remain available; the fresh baseline is in
[baseline-78649da](baseline-78649da/), measured with the same harness and machine as the target.

## Standard profile

[Full comparison](compare-78649da-8f60b8a.md) · [Target summary](summary.md) ·
[Fresh baseline summary](baseline-78649da/summary.md)

The noise rule calls **19 improvements and three regressions** across 111 judged metrics.
The three regressions describe one correlated finding: the core process after restart has
about 6 MiB more resident memory. All ten runs have zero failed changes, DNS timeouts,
REFUSED replies and unexpected edge answers. Every change has all timing stages and all
per-edge timing entries. Control uses an echo responder, so its block-query answer kinds are
not edge correctness checks.

Medians and observed ranges follow; the verdict is from the fresh five-against-five comparison.

| metric | unit | 78649da median [range] | 8f60b8a median [range] | change | noise band | verdict |
|---|---|---:|---:|---:|---:|---|
| import.effective_s | s | 257 [253–262] | 44.6 [43.9–46.1] | -82.6% | ±5% | improvement |
| churn.change.build | ms | 3111 [2932–3720] | 663 [583–808] | -78.7% | ±34% | improvement |
| churn.change.apply | ms | 255 [240–297] | 163 [159–176] | -36.0% | ±22% | improvement |
| churn.change.total | ms | 16129 [15886–16524] | 12759 [12620–12974] | -20.9% | ±5% | improvement |
| churn.activation.dns.p99 | µs | 4222 [4011–12340] | 4088 [3129–6386] | -3.2% | ±197% | within noise |
| churn.dns.p99 | µs | 5580 [4278–39870] | 4989 [4545–8216] | -10.6% | ±638% | within noise |
| steady.dns.p99 | µs | 4933 [4170–31165] | 5452 [3949–18280] | +10.5% | ±547% | within noise |
| churn.edge.rss_peak | MiB | 97.3 [92.0–108] | 64.3 [60.9–67.0] | -33.9% | ±17% | improvement |
| run.edge.hwm | MiB | 131 [115–148] | 98.9 [94.2–109] | -24.6% | ±26% | within noise |
| saturate.dns.answered_qps | q/s | 21173 [19673–22084] | 20029 [18247–20843] | -5.4% | ±13% | within noise |
| run.core.hwm | MiB | 82.0 [81.8–82.9] | 88.1 [85.4–90.8] | +7.4% | ±6% | **regression** |
| end.core_data | MiB | 176 [172–178] | 161 [155–168] | -8.4% | ±8% | improvement |
| end.edge_data | MiB | 12.7 [12.7–12.7] | 4.71 [4.71–4.71] | -63.0% | ±5% | improvement |

Activation-window p99 (4.222 → 4.088 ms), whole-churn p99 (5.580 → 4.989 ms),
steady p99 and saturation throughput are **within noise**. Their medians do not establish a DNS
speedup or a throughput regression. The activation p99 band is 197%; churn p99 is 638%; steady
p99 is 547%. These noisy tails cannot resolve modest changes. Contended tails are upper bounds.
The churn edge RSS improvement is distinct from the whole-run edge high-water mark: its
131 → 98.9 MiB median change remains within the 26% noise band.

## Historical anchor

The committed version-2 baseline and the fresh version-3 baseline are separate datasets.
These medians give context; the verdicts above use only the fresh ABBA pair on Linux 6.18.64.

| metric (unit) | committed 78649da | fresh 78649da | target |
|---|---:|---:|---:|
| `import.effective_s` (s) | 258.72 | 256.82 | 44.59 |
| `churn.change.build` (ms) | 3140.02 | 3111.49 | 663.06 |
| `churn.change.apply` (ms) | 279.24 | 255.00 | 163.27 |
| `churn.edge.rss_peak` (MiB) | 98.11 | 97.29 | 64.29 |
| `run.core.hwm` (MiB) | 81.15 | 82.00 | 88.06 |

## Every standard-profile call

### Build and publication (9 calls)

`import.effective_s`, `import.published_s.bench-allow`, `import.published_s.bench-block`, `churn.change.build`, `churn.change.lane_wait`, `churn.change.total`, `import.core.cpu_mean`, `import.core.rss_peak`, `steady.core.rss_peak`.

The range includes the already measured #210 work in `90a9a836`: ordered feed seeks and
batched private-database work replace repeated seeks and small transactions. See the earlier
[publication comparison](../publication-210/compare-78649da-90a9a83.md) and
that change.
It explains the direction of the build/setup/publication time changes; this campaign does not
isolate #153 from that intervening work. The unchanged ten-second feed debounce remains in
total latency. Mean import CPU is also duration-dependent: that fixed idle period occupies
more of the shorter import. The lower import/steady core RSS accompanies the smaller build
working set, but its allocation-level cause was not isolated.

### Edge application and RSS (4 calls)

`churn.change.apply`, `churn.edge.rss_peak`, `restart.edge.rss_peak`, `steady.edge.rss_peak`.

Both builds give Debian edges the same 4 MiB overlay budget. Exact overlays now charge key
bytes (`overlay_key_bytes`, `overlay_compaction` in core's compiler). The standard import
therefore compacts the large hot overlay into an FST base. In every retained run the baseline's
initial hot base is 87 bytes with a 3,964,050-byte overlay; the target's base is 1,439,120 bytes
with no overlay. This changes what later small updates load and keep resident. The quick/fanout
profile is smaller and still uses an overlay; this is not a uniform saving from exact keys.
Binary delta replay and delivery manifests with an unchanged config also change the apply path.
The apply measurement combines fetch, verification and activation; their individual contributions
were not profiled. The representation change supplies a concrete cause for reduced resident
overlay work, rather than evidence that the revert itself is cheaper.

### Edge writes and disk (4 calls)

`churn.edge.write`, `import.edge.write`, `run.edge.write`, `end.edge_data`.

Cold pages use front coding and a separator directory. The retained import statistics show
10,698,752 → 3,080,192 cold-page bytes, while the hot part changes as above. Binary front-coded
deltas replace JSON deltas. The smaller artifacts and changed delivery/persistence path are
consistent with the lower edge disk and writes. Kernel write bytes include persistence work,
not just payload sizes; no byte-by-byte attribution was collected for the 90.7% churn-write drop.

### Core writes and disk (2 calls)

`churn.core.write`, `end.core_data`.

Median churn duration is 59.735 → 49.879 seconds at the same 1,000 q/s. The 18.1%
write reduction therefore includes fewer logged queries and is not an 18.1% per-query I/O
efficiency claim. Ending compiled-blob bytes are 18.809 → 10.824 MiB; log files are
135.045 → 128.453 MiB (component medians). Feed files stay at 7.335 MiB. Both smaller
artifacts and variable query-log volume contribute to the ending core footprint.

### Core RSS after restart (3 calls)

`drain.core.rss_peak`, `saturate.core.rss_peak`, `run.core.hwm`.

`run.core.hwm` covers the new core process after restart, not the whole run. Saturation and
drain observe that same process. The three calls are thus one correlated increase, about
82 → 88 MiB, while the pre-restart import/steady peaks are lower. The ELF `size` text
category grows from 45,012,872 to 53,271,216 bytes (+7.88 MiB), providing evidence of a
larger executable/readonly footprint, but this does not measure resident mappings or explain
the entire RSS change. Drain anonymous-RSS peak medians rise 47.86 → 49.50 MiB, much
less than the total RSS increase; peaks need not coincide, so this is not exact mapping
attribution. No mapping/allocation profile isolated the remaining cause. This finding belongs
on #165; no product fix is included here.

## Harness and machine

Harness `picket-workload/3` at `da563269` was built once and used for both products. It selects
bundle `purpose`/historical `action` and profile `upstream_group`/historical `upstream` from
entities read from each API. The client limit is 100,000 q/s, the supported current maximum;
all retained runs have zero REFUSED replies, so it did not constrain these loads.

The legacy `config` metric now ends at `manifest_published_at` on current core, and at
`config_published_at` on older core without the manifest field. Both publications carry the
target heads. A current head-only update need not change its config. A present but unavailable
manifest timestamp never falls back to a stale config timestamp. The load profiles, inputs
and metric names remain unchanged. Preliminary runs used to identify compatibility breaks
are outside this retained campaign.

Rust 1.100.0, release builds with overflow checks and thin LTO,
`RUSTFLAGS=-C link-arg=-fuse-ld=lld`, two Cargo build jobs. Product sources were exported
with `git archive` at each measured commit; `--bins` reused those binaries across profiles.
All builds, tests and linting finished before timing. Binary hashes, full revisions, input
hashes, profiles and machine identity are in every `meta-N.json`, retained from each harness
invocation; the aggregate summaries retain them too.

Intel Xeon Platinum 8573C, five online/affinity CPUs and a four-core quota
(`cpu.max = 400000 100000`), 18,007 MiB visible RAM with a 16 GiB limit
(`memory.max = 17179869184`), x86_64, Linux 6.18.64. The historical committed workload
baseline used the same reported model, RAM and quota on Linux 6.18.57. Some phases measured
more than 0.25 foreign CPU cores despite no concurrent builds/tests. The comparison lists
five contended baseline phase windows and three target windows; their tails are upper bounds.
The system daemons, task agent and small metadata-retention observer were present.

The retained order is `A B B A A B B A A B` for standard and `A B B A A B` for fanout,
where A is 78649da and B is 8f60b8a. Workload run timestamps are UTC; this campaign was
measured on 4 December 2026 in Australia/Sydney.

## Reproduction and limits

```sh
cargo metadata --locked --manifest-path tools/workload/Cargo.toml
cargo metadata --locked --manifest-path tools/storage-bench/Cargo.toml
CARGO_BUILD_JOBS=2 RUSTFLAGS='-C link-arg=-fuse-ld=lld' \
  tools/workload/baseline.sh --repeat 5 --out work/272-rerun/standard 78649da 8f60b8a9
CARGO_BUILD_JOBS=2 RUSTFLAGS='-C link-arg=-fuse-ld=lld' \
  tools/workload/baseline.sh --profile fanout --repeat 3 --out work/272-rerun/fanout 78649da 8f60b8a9
```

Workload directory sizes sum file lengths; the storage benchmark reports allocated blocks.

Both secondary lockfiles passed locked metadata without changes. The current quick profile
passed before the retained campaign; all 22 harness unit tests, release build and Clippy with
warnings denied passed. The raw-result audit checks every change's stages, per-edge entries,
run errors, and the maximum (not only median) of DNS error counts.

These are loopback, successful-update scenarios. They do not inject a failed activation or
force a degraded plan/revert, large override layer, SSD failure or ARM cold read. No revert
latency or worst-case layered activation RSS is established. Saturation is the combined
core/edge/generator ceiling on this machine. The noise rule is a detection heuristic with
multiple comparisons; it does not turn a within-noise verdict into proof of equal performance.
