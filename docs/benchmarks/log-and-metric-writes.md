# Bytes written for metrics and query logs (#2236)

Core writes many times what it stores, because each small commit writes whole pages of several
indexes to the WAL, and each checkpoint writes them again.

## Findings

- **`metrics.db`: 1 KiB pages write about a third** of what SQLite's default of 4 KiB does. Charts
  aren't slower.
- **Log partitions keep 4 KiB pages.** At 2 KiB they write 36 % less, but counting an hour's
  queries takes 14 to 19 % longer; at 1 KiB they write 56 % less, but an hour takes about 40 % more
  space and counting it about twice as long. Many records no longer fit a page.
- **The checkpoint interval is counted in pages.** With 1 KiB pages and SQLite's 1,000 pages,
  `metrics.db` writes 17 % more than with the interval kept at 4 MB.

## A real Core

A release build of `585597f1b` with the page sizes taken from the environment, fed over the
edge API with batches of made-up query records. MiB written by the process, by file:

| | 4 KiB | 1 KiB |
|---|---:|---:|
| `metrics.db`, 20,000 queries in 4,000 batches | 210.6 | 68.1 |
| `metrics.db`, one batch a second for 263 s | 11.7 | 4.5 |
| of 55 queries each instead of 5 | 12.9 | 5.0 |

One batch a second is about 3,840 MiB a day at 4 KiB pages and 1,480 MiB at 1 KiB, before any
heartbeat: each log batch counts itself in a `metrics.db` transaction of its own, and the analysis
adds one for the batches it takes together.

A batch of five was acknowledged in 1.1 ms (p50) and 2.1 ms (p95) with either page size, in memory.

## A model of a day

The real schema, writes, charts and hourly retention of `metrics.db`, for one edge with 110
heartbeat series, histograms, samples and Core's own series. MiB written in a day:

| Pages | With one small transaction a second | With four a minute |
|---|---:|---:|
| 4 KiB | 6,313 | 3,025 |
| 2 KiB | 3,474 | |
| 1 KiB, checkpoint after 1,000 pages | 2,452 | |
| 1 KiB, checkpoint after 4 MB | 2,100 | 1,070 |

With 330 heartbeat series: 11,511 and 3,783 MiB.

**What reaches the device** is less of a gain, since a file system writes blocks of 4 KiB. Without
the small transactions, on an ext4 file system of its own, a day put 2,681 MiB on the device at
4 KiB pages, 1,905 at 2 KiB and 1,423 at 1 KiB.

Reading 32 series, in memory: one hour 1.2 ms at either size, a day 63 ms at 4 KiB and 36 ms at
1 KiB.

## Not measured

A gateway's own storage, and a whole day on a real Core. Times were taken in memory, so they show
the work, not a slow disk.
