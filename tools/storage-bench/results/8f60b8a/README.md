# Core storage refresh after the #153 rework

**User-approved limited campaign:** eight complete repeats (HaGeZi ×3, 10 feeds ×3, 50 feeds ×2). The 150-feed case was cancelled during its second incremental build; large-feed, packed and chunk-500k cases were deliberately not run. See [partial 150-feed observations](scale-150/README.md). No completed repeat was discarded.

Product: `8f60b8a9aeb16be06735918c0729054adb9d48d7`, the starting integration head for #272.
The storage binary was built at `31327c8b` with the same product/storage sources. No product
code was changed. HaGeZi inputs are pinned; generated inputs are recorded in `inputs.sha256`.

Values are **upper medians [minimum–maximum]**, matching storage-bench's existing report
convention (with two repeats, the upper value is the reported median). Source JSON retains
all values. Disk counts allocated blocks and includes store, retained sources, artifacts and
scratch. Steady is total disk after settle; end is after maintain. Build time is the sum of
all build phases; writes sum all phases; RSS is the maximum reported phase peak.

The following is **historical prototype → current production-storage adapter**. Timing is
cross-campaign and descriptive: historical runs had other builds present and a different
reported allocation. Formats, retention defaults and compilation models differ, so this is
not an isolated before/after measurement of #153. One-run cases establish no noise interval.

| case | historical layout | repeats old → core | steady MiB | ending MiB | peak MiB | writes MiB | build s | RSS MiB |
|---|---|---|---|---|---|---|---|---|
| hagezi | segments-z | 3 → 3 | 46.50 [46.49–46.50] → 47.06 | 59.64 → 75.21 | 84.97 [84.89–85.04] → 219.02 [209.72–219.02] | 110.47 [110.21–111.60] → 132.11 [131.55–132.33] | 8.89 [7.53–10.18] → 36.84 [36.01–39.60] | 87.78 [86.12–93.73] → 86.01 [85.75–86.14] |
| scale-10 | sql-current | 2 → 3 | 1220.78 → 102.86 [102.85–102.86] | 1292.48 [1292.47–1292.48] → 157.42 [157.41–157.45] | 1726.89 [1726.69–1726.89] → 370.02 [368.81–370.14] | 77469.66 [76994.69–77469.66] → 561.11 [547.65–580.84] | 722.88 [640.33–722.88] → 735.09 [714.02–784.40] | 96.71 [96.66–96.71] → 98.47 [98.38–98.62] |
| scale-10 | segments-z | 3 → 3 | 96.87 → 102.86 [102.85–102.86] | 117.35 → 157.42 [157.41–157.45] | 203.15 [203.12–203.72] → 370.02 [368.81–370.14] | 217.79 [217.72–218.20] → 561.11 [547.65–580.84] | 24.98 [24.09–25.44] → 735.09 [714.02–784.40] | 106.76 [102.32–115.77] → 98.47 [98.38–98.62] |
| scale-50 | segments-z | 2 → 2 | 240.87 [240.86–240.87] → 252.06 | 301.36 → 346.40 [346.39–346.40] | 366.16 [365.92–366.16] → 846.28 [845.61–846.28] | 576.60 [570.36–576.60] → 2045.11 [2044.80–2045.11] | 109.78 [93.12–109.78] → 3671.84 [3664.35–3671.84] | 177.24 [172.98–177.24] → 185.56 [183.32–185.56] |

## Interpretation and boundaries

The core adapter uses production feed storage, key-set files, private build WorkDb and blob
storage. Its compilation driver is a model and omits domain-key exceptions in overrides;
this is not the complete production compiler or a revert test. The harness-v4 workload campaign for real core/edge compilation and activation is
deferred under #272 until P1 fix #275 merges; the retained v3 checkpoint is provisional
and has a delivery-attribution flaw.

The larger scratch peaks include production staging/private build storage. Ending disk also
reflects different retention defaults and compiled formats. These totals do not identify a
single cause or imply equal retention policies. Incremental builds show substantial gaps
against the prototypes; per-key feed/head lookups are a candidate scaling path, and the
exclusive hotspot has not been profiled. No performance fix is included here.

`BENCH_SORT_PACK=1` and `BENCH_SQL_CHUNK=500000` affect prototypes only. Both are no-ops for
core. The core large-feed/packed and scale-10/chunk variants use the same respective storage
configuration; their differences are repeat variation, not a packing/chunk-size gain.

## Machine load and validation

Each raw result has a machine sidecar with model, CPUs, cgroup limits, binary identity,
source/build revisions and samples. `machine-load-summary.json` derives whole-run competing
CPU from those retained samples. A whole-run mean below 0.25 cores does not establish a quiet
short phase. **Phase contention is unknown**: stderr receipt follows accounting and is not
an observed workload-end timestamp. Older sidecar phase means/flags are receipt-window
diagnostics only. Contended tails remain upper bounds.

Each case's `core.md` is produced by the unmodified native comparator. Its `validation.json`
retains the native core-only exit code, mixed historical/core mismatch diagnostics and exact
comparison commands. Current repeats must agree. Mixed format identities may differ;
matching bundle/phase/key/changed counts do not establish byte identity. Any mismatch beyond
object/build identity must be inspected before finalizing this report.

## Historical layouts and core

The tables below retain each recorded prototype layout for context. The main comparison
above uses `segments-z`, or both recorded SQL chunk variants for `chunk-500k`.

### hagezi

| layout | repeats | steady MiB | ending MiB | peak MiB | writes MiB | build s | RSS MiB |
|---|---|---|---|---|---|---|---|
| segments | 3 | 76.48 | 89.65 | 126.68 [126.66–126.73] | 184.85 [184.83–185.04] | 7.85 [6.86–8.38] | 87.69 [87.67–87.79] |
| segments-z | 3 | 46.50 [46.49–46.50] | 59.64 | 84.97 [84.89–85.04] | 110.47 [110.21–111.60] | 8.89 [7.53–10.18] | 87.78 [86.12–93.73] |
| snapshots | 3 | 76.48 | 89.65 | 219.10 [218.04–219.52] | 214.02 [213.41–214.13] | 10.69 [9.80–13.71] | 87.86 [82.62–87.89] |
| sql-compact | 3 | 153.95 [153.95–153.98] | 167.91 [167.90–167.94] | 306.32 [305.74–306.39] | 687.58 [685.74–693.96] | 40.22 [32.67–49.47] | 75.28 [73.86–77.52] |
| sql-current | 3 | 748.09 | 764.19 | 1055.70 [1055.49–1055.71] | 28133.12 [27983.61–28657.68] | 274.51 [217.91–276.25] | 90.50 [86.16–93.09] |
| sql-gen | 3 | 153.97 [153.90–153.97] | 169.11 | 306.38 [306.29–306.61] | 809.81 [808.94–810.18] | 26.26 [21.23–26.64] | 105.73 [105.66–106.71] |
| core | 3 | 47.06 | 75.21 | 219.02 [209.72–219.02] | 132.11 [131.55–132.33] | 36.84 [36.01–39.60] | 86.01 [85.75–86.14] |

### scale-10

| layout | repeats | steady MiB | ending MiB | peak MiB | writes MiB | build s | RSS MiB |
|---|---|---|---|---|---|---|---|
| segments | 3 | 156.70 | 178.28 [178.27–178.28] | 297.04 [297.01–297.89] | 367.12 [366.12–367.17] | 22.35 [21.69–25.76] | 102.12 [102.11–102.20] |
| segments-z | 3 | 96.87 | 117.35 | 203.15 [203.12–203.72] | 217.79 [217.72–218.20] | 24.98 [24.09–25.44] | 106.76 [102.32–115.77] |
| snapshots | 3 | 156.70 | 183.94 [183.94–183.95] | 429.45 [428.07–431.15] | 399.74 [397.61–400.49] | 27.73 [22.39–28.03] | 104.31 [102.20–104.60] |
| sql-compact | 3 | 315.97 [315.97–315.98] | 349.68 [349.68–349.69] | 589.31 [584.98–589.45] | 5233.32 [5196.96–5294.36] | 162.29 [156.45–216.41] | 93.69 [88.61–100.27] |
| sql-current | 2 | 1220.78 | 1292.48 [1292.47–1292.48] | 1726.89 [1726.69–1726.89] | 77469.66 [76994.69–77469.66] | 722.88 [640.33–722.88] | 96.71 [96.66–96.71] |
| sql-gen | 3 | 315.96 [315.95–315.96] | 356.37 [356.36–356.38] | 589.25 [585.28–589.46] | 5212.75 [5112.77–5443.45] | 133.76 [106.18–151.07] | 122.15 [120.91–122.18] |
| core | 3 | 102.86 [102.85–102.86] | 157.42 [157.41–157.45] | 370.02 [368.81–370.14] | 561.11 [547.65–580.84] | 735.09 [714.02–784.40] | 98.47 [98.38–98.62] |

### scale-50

| layout | repeats | steady MiB | ending MiB | peak MiB | writes MiB | build s | RSS MiB |
|---|---|---|---|---|---|---|---|
| segments | 2 | 369.99 | 431.81 [431.80–431.81] | 530.98 [530.73–530.98] | 866.60 [861.95–866.60] | 88.74 [84.32–88.74] | 181.08 [161.40–181.08] |
| segments-z | 2 | 240.87 [240.86–240.87] | 301.36 | 366.16 [365.92–366.16] | 576.60 [570.36–576.60] | 109.78 [93.12–109.78] | 177.24 [172.98–177.24] |
| snapshots | 2 | 369.99 | 510.15 [510.14–510.15] | 883.67 | 955.21 [949.41–955.21] | 135.09 [113.45–135.09] | 173.13 [172.55–173.13] |
| sql-compact | 2 | 759.76 [759.75–759.76] | 846.97 [846.95–846.97] | 1162.70 [1161.96–1162.70] | 18684.20 [18068.38–18684.20] | 570.11 [474.38–570.11] | 192.03 [184.87–192.03] |
| sql-current | 1 | 2730.36 | 2867.05 | 3803.34 | 163056.70 | 1699.64 | 152.86 |
| sql-gen | 2 | 759.72 [759.71–759.72] | 844.68 [844.64–844.68] | 1134.02 [1078.59–1134.02] | 19657.25 [18750.91–19657.25] | 569.08 [386.15–569.08] | 210.00 [208.68–210.00] |
| core | 2 | 252.06 | 346.40 [346.39–346.40] | 846.28 [845.61–846.28] | 2045.11 [2044.80–2045.11] | 3671.84 [3664.35–3671.84] | 185.56 [183.32–185.56] |

## Main-layout context and follow-up

The 10-feed comparison to the recorded `sql-current` layout is more relevant to main than
the standalone prototype: upper-median total build time is 722.876 → 735.089 seconds
(about 1.7% higher), while peak allocated disk is 1,726.887 → 370.023 MiB (about 4.7×
smaller). Its dense second incremental build is 204.571 → 620.248 seconds (about 3×
slower). These use two historical versus three current repeats, with the full raw ranges
retained; they are descriptive cross-campaign comparisons, not isolated rework regressions.

The likely repeated-lookup scaling path requires profiling. #275
tracks that work under #149 and preserves the relevant correctness/resource constraints.
It need not land before PR #274 or the final rework PR to main on current evidence; a
correctness problem or an established rework regression would require reassessment.

## Machine, provenance and reproduction

Intel Xeon Platinum 8573C, five online/affinity CPUs with a four-core quota
(`cpu.max=400000 100000`), 18,007 MiB visible RAM and a 16 GiB cgroup memory limit,
x86_64 Linux 6.18.64. The historical storage campaign reported four CPUs, about 15 GiB
RAM and ext4, with other builds present. No build/test/workload campaign ran concurrently
with the retained storage timing; system daemons, task agent and lightweight observer were
present. Diagnostics during the partial 150-feed run are identified separately.

The original storage benchmark source and binary were kept unchanged throughout. Both
secondary Cargo workspaces passed locked metadata without lockfile changes. Source/build
and checkout revisions are retained separately: later checkout revisions contain tooling
or result updates. Each complete machine sidecar identifies its binary hash. The first
seven complete repeats used observer version 1; the second 50-feed repeat used version 4.
Earlier raw phase flags are retained but never interpreted as observed phase contention.

The benchmark was built with Rust 1.100.0, release/locked, one Cargo build job and
`RUSTFLAGS=-C link-arg=-fuse-ld=lld`. Recreate the pinned HaGeZi workload with
`fetch-hagezi.sh`/`hagezi.sha256`, and the generated workloads with the unchanged generator.
`inputs.sha256` records every generated input; current complete cases used
`storage-bench run --layout core --workload WORKLOAD --dir FRESH_STORE --out RESULT`.
Run HaGeZi and scale-10 three times each, and scale-50 twice, sequentially.
`record-machine.py` is the campaign-specific observer with fixed executable, input/output
and scratch-location guards; its complete invocation is in every machine sidecar.

`campaign.json` records the earlier interrupted incomplete attempts and the later explicit
user stop. The retained matrix is intentionally limited: the larger/sensitivity cases are
omitted, and no inference about them or a completed 150-feed result is claimed.

## Deferred workload refresh

At the user's direction, PR #274 is finalized with this limited storage campaign, the
harness-v4 changes and the explicitly provisional harness-v3 workload checkpoint. The
v4 standard (5 per build) and fanout (3 per build) campaign was stopped and will run after
P1 incremental-build fix #275 merges, since that work changes build and churn times.
Issue #272 remains open. No incomplete v4 campaign is promoted to an accepted baseline.
