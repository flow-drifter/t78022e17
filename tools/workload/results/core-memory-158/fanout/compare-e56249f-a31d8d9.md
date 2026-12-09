# e56249f → a31d8d9 (`fanout`, no-restart control)

Base: `e56249f` (3 runs); target: `a31d8d9` (3 runs).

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
| `settle.core.duration` | s | 29.75 [29.75–30.00] | 29.75 [29.75–29.75] | +0.00 | +0.00% | ±5.0% | info |
| `settle.core.samples` | samples | 120.0 [120.0–121.0] | 120.0 [120.0–120.0] | +0.0 | +0.00% | ±5.0% | info |
