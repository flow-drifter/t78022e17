# Core memory after a restart (#158)

Does core's higher memory use after a restart persist once it is idle? Yes. From `e56249f` to
`a31d8d9` the restarted core's resident memory rose by 25 MiB (+27%), and the increase lasted through a 30 s
idle window.

**Raw data.** The harness (`.github/workflows/measure-core-memory-158.yml`,
`tools/workload/measure-core-memory-158.sh`, `summarize-core-memory-158.py` and its tests), the
per-run output and the Heaptrack profile are in git history at
`74b420c6b8c44ae9017258711388487a8d8868bc` (#360), under `tools/workload/` and
`tools/workload/results/core-memory-158/`.

## Findings

- **The increase persists.** RSS is 25.1 MiB higher at both the start and the end of the window. On
  each build it climbs about 3 MiB during the window, to its high-water mark.
- **Most of it is anonymous memory.** Of +25.2 MiB of settled RSS, +21.0 MiB is anonymous and
  +3.8 MiB file-backed, of which `picket-core`'s text is +3.6 MiB.
- **Without a restart it is smaller.** The `fanout` profile, which doesn't restart core, rose by
  7.3 MiB.
- **The live heap is steady.** Heaptrack shows the restarted core's heap at about 51 MiB through the
  window (peak 53.5 MiB).
- **The cause is a cache, as intended.** This campaign's allocation sites are hashed, so it couldn't
  name one. #359 then bisected the increase to #46, which added a shared cache of segment blocks and
  ID chunks bounded at 32 MiB. With that cache off, `a31d8d9` settles at 95.4 MiB, in line with
  builds before #46.

## Method

Five `standard` and three `fanout` repeats per build, in ABBA order, on one GitHub-hosted
`ubuntu-26.04` runner (4 × AMD EPYC 7763, 16 GiB, kernel 7.0.0-1020-azure, no cgroup limits) on
2026-12-09, with rustc 1.100.0 and harness `4b8114cb`. After the load drained, core's RSS was
sampled every 250 ms for 30 s and `/proc/<pid>/smaps` captured. Every run had a valid window. Three
`a31d8d9` `standard` phases were contended, with other processes using 0.26–0.84 cores: the import
and churn of run 1 and the churn of run 3.

## `standard`: after a restart

Medians [min–max] of five runs a build.

| metric | unit | base median [min–max] | target median [min–max] | delta | change % | band | verdict |
|---|---|---:|---:|---:|---:|---:|---|
| `run.core.hwm` | MiB | 93.01 [92.59–94.59] | 118.15 [116.77–120.58] | +25.14 | +27.03% | ±5.0% | **regression** |
| `settle.core.hwm` | MiB | 93.01 [92.59–94.59] | 118.15 [116.77–120.58] | +25.14 | +27.03% | ±5.0% | **regression** |
| `settle.core.rss_median` | MiB | 92.98 [92.58–94.52] | 118.14 [116.77–120.57] | +25.16 | +27.06% | ±5.0% | **regression** |
| `settle.core.rss_min` | MiB | 90.14 [89.36–91.83] | 115.25 [113.72–116.16] | +25.11 | +27.85% | ±5.0% | info |
| `settle.core.rss_max` | MiB | 93.01 [92.59–94.59] | 118.15 [116.77–120.58] | +25.14 | +27.03% | ±5.0% | info |
| `settle.core.rss_start` | MiB | 90.14 [89.36–91.83] | 115.25 [113.72–116.16] | +25.11 | +27.85% | ±5.0% | **regression** |
| `settle.core.rss_end` | MiB | 93.01 [92.59–94.59] | 118.15 [116.77–120.58] | +25.14 | +27.03% | ±5.0% | **regression** |
| `settle.core.rss_anon_median` | MiB | 54.07 [53.58–55.15] | 75.08 [73.97–77.69] | +21.01 | +38.85% | ±5.0% | **regression** |
| `settle.core.rss_file_median` | MiB | 39.13 [38.79–39.45] | 42.95 [42.80–43.06] | +3.82 | +9.76% | ±5.0% | **regression** |

Largest `smaps` categories, RSS in MiB:

| category | `e56249f` | `a31d8d9` |
|---|---:|---:|
| `anon_rw` | 26.65 [22.06–32.38] | 39.48 [24.02–40.20] |
| `heap` | 26.12 [21.30–30.05] | 35.97 [33.48–48.41] |
| `binary_text` | 31.96 [31.64–32.22] | 35.57 [35.52–35.66] |
| `binary_rodata` | 6.02 [5.99–6.02] | 6.25 [6.20–6.28] |

`picket-core`'s text section grew from 54,007,544 to 60,846,014 bytes.

## `fanout`: no restart

Medians [min–max] of three runs a build.

| metric | unit | base median [min–max] | target median [min–max] | delta | change % | band | verdict |
|---|---|---:|---:|---:|---:|---:|---|
| `run.core.hwm` | MiB | 97.37 [97.18–98.53] | 104.64 [102.81–106.52] | +7.28 | +7.47% | ±5.0% | **regression** |
| `settle.core.hwm` | MiB | 97.37 [97.18–98.53] | 104.64 [102.81–106.52] | +7.28 | +7.47% | ±5.0% | **regression** |
| `settle.core.rss_median` | MiB | 97.37 [97.17–98.53] | 104.24 [102.59–106.52] | +6.87 | +7.06% | ±5.0% | **regression** |
| `settle.core.rss_min` | MiB | 97.37 [97.17–98.53] | 104.24 [102.59–106.52] | +6.87 | +7.06% | ±5.0% | info |
| `settle.core.rss_max` | MiB | 97.56 [97.29–98.88] | 104.95 [103.05–106.62] | +7.39 | +7.58% | ±5.0% | info |
| `settle.core.rss_start` | MiB | 97.56 [97.29–98.88] | 104.95 [103.05–106.62] | +7.39 | +7.58% | ±5.0% | **regression** |
| `settle.core.rss_end` | MiB | 97.37 [97.18–98.53] | 104.24 [102.59–106.52] | +6.87 | +7.06% | ±5.0% | **regression** |
| `settle.core.rss_anon_median` | MiB | 54.59 [54.44–55.79] | 59.36 [57.68–61.77] | +4.77 | +8.73% | ±6.9% | **regression** |
| `settle.core.rss_file_median` | MiB | 42.74 [42.73–42.77] | 44.88 [44.75–44.91] | +2.14 | +5.01% | ±5.0% | **regression** |
