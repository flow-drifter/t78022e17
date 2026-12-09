# Workload baseline: a31d8d9

- profile: `fanout` (no-restart control), commit `a31d8d915d59cbe9bde47217157dd7aebf9ad26f`, runs: 3
- contended phases: none

| metric | unit | median | min | max | spread % |
|---|---|---:|---:|---:|---:|
| `run.core.hwm` | MiB | 104.64 | 102.81 | 106.52 | 3.55 |
| `settle.core.hwm` | MiB | 104.64 | 102.81 | 106.52 | 3.55 |
| `settle.core.rss_median` | MiB | 104.24 | 102.59 | 106.52 | 3.78 |
| `settle.core.rss_min` | MiB | 104.24 | 102.59 | 106.52 | 3.78 |
| `settle.core.rss_max` | MiB | 104.95 | 103.05 | 106.62 | 3.40 |
| `settle.core.rss_start` | MiB | 104.95 | 103.05 | 106.62 | 3.40 |
| `settle.core.rss_end` | MiB | 104.24 | 102.59 | 106.52 | 3.78 |
| `settle.core.rss_anon_median` | MiB | 59.36 | 57.68 | 61.77 | 6.90 |
| `settle.core.rss_file_median` | MiB | 44.88 | 44.75 | 44.91 | 0.36 |
| `settle.core.duration` | s | 29.75 | 29.75 | 29.75 | 0.00 |
| `settle.core.samples` | samples | 120.0 | 120.0 | 120.0 | 0.00 |
