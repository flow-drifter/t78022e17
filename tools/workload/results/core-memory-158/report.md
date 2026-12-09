# Post-restart Core Memory Measurement (#158)

- **Base commit**: `e56249f476dbdeef2f48ca0837654f18b6ca1645`
- **Target commit**: `a31d8d915d59cbe9bde47217157dd7aebf9ad26f`
- **Harness commit**: `4b8114cb544a5a384ed077fb7ebc8244a9d85f91`

## Environment

```text
utc=2026-12-09T03:59:49Z
base_ref=e56249f476dbdeef2f48ca0837654f18b6ca1645
base_sha=e56249f476dbdeef2f48ca0837654f18b6ca1645
target_ref=a31d8d915d59cbe9bde47217157dd7aebf9ad26f
target_sha=a31d8d915d59cbe9bde47217157dd7aebf9ad26f
harness_sha=4b8114cb544a5a384ed077fb7ebc8244a9d85f91
arch=x86_64
kernel=7.0.0-1020-azure
cpus=4
cpu_model=AMD EPYC 7763 64-Core Processor
mem_total_kib=16366628
cgroup_cpu_max=-
cgroup_memory_max=-
loadavg_start=0.61 0.37 0.15 2/278 2915
loadavg_end=1.20 1.21 1.31 1/259 26396
rustc=rustc 1.100.0 (0ef1bc386 2026-11-09)
settle_s=30
standard_repeats=5
fanout_repeats=3
run_heaptrack=1
```

## ELF sizes (`picket-core`)

```text
text    data     bss     dec     hex filename
54007544 1283848   27456 55318848 34c1940 e56249f/picket-core
60846014 1383632   26256 62255902 3b5f31e a31d8d9/picket-core
```

## Profile: `standard`

### Commit `e56249f` (5/5 valid settled runs)

- Settle condition: drained (quiet confirmed and post-load edge heartbeat received) (interval 250 ms, duration 29.75 [29.75–29.75] s, samples 120.0 [120.0–120.0])
- Contended phases: none

| metric | median [min–max] (MiB) |
|---|---:|
| `run.core.hwm` (post-restart `VmHWM`) | 93.01 [92.59–94.59] |
| `settle.core.rss_median` | 92.98 [92.58–94.52] |
| `settle.core.rss_start` → `rss_end` | 90.14 [89.36–91.83] → 93.01 [92.59–94.59] |
| `settle.core.rss_anon_median` | 54.07 [53.58–55.15] |
| `settle.core.rss_file_median` | 39.13 [38.79–39.45] |

| `/proc/<pid>/smaps` category | RSS median [min–max] (MiB) | Anonymous median [min–max] (MiB) |
|---|---:|---:|
| `anon_rw` | 26.65 [22.06–32.38] | 26.65 [22.06–32.38] |
| `binary_data` | 0.09 [0.09–0.09] | 0.09 [0.09–0.09] |
| `binary_rodata` | 6.02 [5.99–6.02] | 1.14 [1.14–1.14] |
| `binary_text` | 31.96 [31.64–32.22] | 0.00 [0.00–0.00] |
| `data_files` | 0.09 [0.09–0.09] | 0.00 [0.00–0.00] |
| `heap` | 26.12 [21.30–30.05] | 26.12 [21.30–30.05] |
| `other` | 0.01 [0.01–0.01] | 0.00 [0.00–0.00] |
| `shared_lib_data` | 0.02 [0.02–0.02] | 0.02 [0.02–0.02] |
| `shared_lib_rodata` | 0.66 [0.65–0.69] | 0.03 [0.03–0.03] |
| `shared_lib_text` | 1.71 [1.59–1.71] | 0.00 [0.00–0.00] |
| `stack` | 0.14 [0.14–0.15] | 0.14 [0.14–0.15] |

### Commit `a31d8d9` (5/5 valid settled runs)

- Settle condition: drained (quiet confirmed and post-load edge heartbeat received) (interval 250 ms, duration 29.75 [29.75–29.75] s, samples 120.0 [120.0–120.0])
- Contended phases: run-1/import (0.30 cores), run-1/churn (0.84 cores), run-3/churn (0.26 cores)

| metric | median [min–max] (MiB) |
|---|---:|
| `run.core.hwm` (post-restart `VmHWM`) | 118.15 [116.77–120.58] |
| `settle.core.rss_median` | 118.14 [116.77–120.57] |
| `settle.core.rss_start` → `rss_end` | 115.25 [113.72–116.16] → 118.15 [116.77–120.58] |
| `settle.core.rss_anon_median` | 75.08 [73.97–77.69] |
| `settle.core.rss_file_median` | 42.95 [42.80–43.06] |

| `/proc/<pid>/smaps` category | RSS median [min–max] (MiB) | Anonymous median [min–max] (MiB) |
|---|---:|---:|
| `anon_rw` | 39.48 [24.02–40.20] | 39.48 [24.02–40.20] |
| `binary_data` | 0.09 [0.09–0.09] | 0.09 [0.09–0.09] |
| `binary_rodata` | 6.25 [6.20–6.28] | 1.23 [1.23–1.23] |
| `binary_text` | 35.57 [35.52–35.66] | 0.00 [0.00–0.00] |
| `data_files` | 0.09 [0.09–0.09] | 0.00 [0.00–0.00] |
| `heap` | 35.97 [33.48–48.41] | 35.97 [33.48–48.41] |
| `other` | 0.01 [0.01–0.01] | 0.00 [0.00–0.00] |
| `shared_lib_data` | 0.02 [0.02–0.02] | 0.02 [0.02–0.02] |
| `shared_lib_rodata` | 0.69 [0.66–0.70] | 0.03 [0.03–0.03] |
| `shared_lib_text` | 1.59 [1.58–1.59] | 0.00 [0.00–0.00] |
| `stack` | 0.15 [0.15–0.15] | 0.15 [0.15–0.15] |

## Profile: `fanout`

### Commit `e56249f` (3/3 valid settled runs)

- Settle condition: drained (quiet confirmed and post-load edge heartbeat received) (interval 250 ms, duration 29.75 [29.75–30.00] s, samples 120.0 [120.0–121.0])
- Contended phases: none

| metric | median [min–max] (MiB) |
|---|---:|
| `run.core.hwm` (no-restart control `VmHWM`) | 97.37 [97.18–98.53] |
| `settle.core.rss_median` | 97.37 [97.17–98.53] |
| `settle.core.rss_start` → `rss_end` | 97.56 [97.29–98.88] → 97.37 [97.18–98.53] |
| `settle.core.rss_anon_median` | 54.59 [54.44–55.79] |
| `settle.core.rss_file_median` | 42.74 [42.73–42.77] |

| `/proc/<pid>/smaps` category | RSS median [min–max] (MiB) | Anonymous median [min–max] (MiB) |
|---|---:|---:|
| `anon_rw` | 27.46 [24.29–30.00] | 27.46 [24.29–30.00] |
| `binary_data` | 0.09 [0.09–0.09] | 0.09 [0.09–0.09] |
| `binary_rodata` | 7.39 [7.34–7.45] | 1.14 [1.14–1.14] |
| `binary_text` | 33.89 [33.85–33.91] | 0.00 [0.00–0.00] |
| `data_files` | 0.09 [0.09–0.09] | 0.00 [0.00–0.00] |
| `heap` | 25.71 [23.02–30.08] | 25.71 [23.02–30.08] |
| `other` | 0.01 [0.01–0.01] | 0.00 [0.00–0.00] |
| `shared_lib_data` | 0.02 [0.02–0.02] | 0.02 [0.02–0.02] |
| `shared_lib_rodata` | 0.78 [0.77–0.79] | 0.03 [0.03–0.03] |
| `shared_lib_text` | 1.76 [1.75–1.77] | 0.00 [0.00–0.00] |
| `stack` | 0.14 [0.14–0.14] | 0.14 [0.14–0.14] |

### Commit `a31d8d9` (3/3 valid settled runs)

- Settle condition: drained (quiet confirmed and post-load edge heartbeat received) (interval 250 ms, duration 29.75 [29.75–29.75] s, samples 120.0 [120.0–120.0])
- Contended phases: none

| metric | median [min–max] (MiB) |
|---|---:|
| `run.core.hwm` (no-restart control `VmHWM`) | 104.64 [102.81–106.52] |
| `settle.core.rss_median` | 104.24 [102.59–106.52] |
| `settle.core.rss_start` → `rss_end` | 104.95 [103.05–106.62] → 104.24 [102.59–106.52] |
| `settle.core.rss_anon_median` | 59.36 [57.68–61.77] |
| `settle.core.rss_file_median` | 44.88 [44.75–44.91] |

| `/proc/<pid>/smaps` category | RSS median [min–max] (MiB) | Anonymous median [min–max] (MiB) |
|---|---:|---:|
| `anon_rw` | 31.34 [26.00–31.66] | 31.34 [26.00–31.66] |
| `binary_data` | 0.09 [0.09–0.09] | 0.09 [0.09–0.09] |
| `binary_rodata` | 6.36 [6.34–6.36] | 1.23 [1.23–1.23] |
| `binary_text` | 37.31 [37.16–37.31] | 0.00 [0.00–0.00] |
| `data_files` | 0.09 [0.09–0.12] | 0.00 [0.00–0.00] |
| `heap` | 28.58 [26.50–30.15] | 28.58 [26.50–30.15] |
| `other` | 0.01 [0.01–0.01] | 0.00 [0.00–0.00] |
| `shared_lib_data` | 0.02 [0.02–0.02] | 0.02 [0.02–0.02] |
| `shared_lib_rodata` | 0.67 [0.66–0.69] | 0.03 [0.03–0.03] |
| `shared_lib_text` | 1.71 [1.71–1.71] | 0.00 [0.00–0.00] |
| `stack` | 0.15 [0.15–0.15] | 0.15 [0.15–0.15] |

## Heaptrack allocation attribution

- **Status**: collected and verified for restarted `picket-core` (settled window 32.167–61.917 s since core start).
- **Massif trace**: 6151 snapshots (unit `s`, span 0.01–62.325 s, covers_window_start=True, covers_window_end=True), peak heap 53.48 MiB, end heap 3.11 MiB, in-settled-window snapshots: 2943 (50.88 [50.55–52.62] MiB, delta -1283417 B).

