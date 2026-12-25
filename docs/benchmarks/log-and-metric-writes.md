# Bytes written for metrics and query logs (#2236)

Core writes many times what it stores, because each small commit writes whole pages of several
indexes to the WAL, and each checkpoint writes them again.

## Findings

- **`metrics.db`: 1 KiB pages write about a third** of what SQLite's default of 4 KiB does. Charts
  aren't slower.
- **Log partitions keep 4 KiB pages.** At 2 KiB they write 36 % less, but counting an hour's
  queries takes 14 to 19 % longer; at 1 KiB they write 56 % less, but an hour takes about 40 % more
  space and counting it about twice as long. Many records no longer fit a page.
- **Three log indexes wait for the hour's close.** Those on the name, the address and the device take
  58 % of what an hour's records write. Built two minutes after the hour, they cost 1 %.
- **The checkpoint interval is counted in pages.** With 1 KiB pages and SQLite's 1,000 pages,
  `metrics.db` writes 17 % more than with the interval kept at 4 MB.

- **A batch of query records writes nothing to `metrics.db` of its own.** The analysis counts the
  records it takes, and its counts are moved every 15 seconds instead of after each batch. That takes
  `metrics.db` from 4.1 to 0.4 MiB in four minutes of one batch a second.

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

## Counts of log batches

`5a20e4d4c`, before and after the counts of a batch moved into the analysis's `core.db` transaction
and their way to `metrics.db` from every batch to every 15 seconds. MiB written:

| | `metrics.db` | `core.db` |
|---|---:|---:|
| a batch of 5 queries a second, 243 s | 4.1 → 0.4 | 3.2 → 3.6 |
| a batch of 55 queries a second, 243 s | 4.4 → 0.4 | 3.2 → 3.9 |
| 4,000 batches of 5 queries, 50 a second | 68.7 → 0.3 | 47.6 → 57.5 |

One batch a second for a day comes to about 2,600 MiB before and 1,420 after, both files together. The
number of batches counts, not that of queries. The DNSSEC audit was off, since the names were made up:
each of its rounds still moves its own counts at once.

Two limits stay as they were. A power loss can take the last counts from `metrics.db`, but never
counts one twice. An outbox at its bounds can report up to 256 rows as dropped that were moved.

**A table for recent points** was the other candidate: points go into a table without indexes and are
moved into the indexed one every 15 minutes. In the model below, with two small transactions a second,
one edge of 95 series writes:

| | MiB in a day |
|---|---:|
| before | 3,063 |
| counts of batches joined | 925 |
| recent table alone | 921 |
| both | 359 |

Joining the counts gets as much without a second table that charts, retention and restarts have to know
about. The rest are heartbeats: with three edges it is 2,288 MiB joined and 703 with both.

## Log indexes

The same 20,000 queries, in partitions of 4 KiB pages. MiB written to the partition, and what each
index adds in a model of the same schema:

| | MiB |
|---|---:|
| all indexes from the start | 582 |
| without those on name, address and device | 247 |
| without those on decision and bundle too | 198 |
| the index on device, name, address, decision, bundle alone | 122, 118, 112, 42, 12 |

The indexes on decision and bundle stay: they cost little, and searches for refused queries and the
tiering dry run need them. Every index is used by some query, so none is dropped.

**Searches in the open hour,** p50 in ms, over the API:

| | with all indexes | without the three |
|---|---:|---:|
| exact name | 1.6 | 8.9 |
| address with matches | 4.9 | 6.2 |
| totals of one exact name | 1.4 | 7.3 |
| newest records, a name with its subdomains, text, block, refused, bundle, totals | | the same |

A device or address with no match reads the hour as an exact name does. A closed hour is searched as
before, so a search over 72 hours takes the same 7 to 10 ms more in all.
With ten times the queries, an exact name in the open hour took 43 ms.

The one automatic search for an exact name, for earlier answers when a lookup provider returns a new
Block, takes 4.5 ms for such an hour.

**While the hour closes,** batches kept arriving, every fourth with late records of the closing hour.
Longest acknowledgement in ms while the three indexes were built:

| | each index | open hour | late records |
|---|---:|---:|---:|
| 20,000 queries, in memory | 9 to 10 | 1 | 2 |
| 200,000 queries, in memory | 68 to 106 | 1 | 56 |
| 20,000 queries, on a busy disk | 96 to 150 | 124 | 169 |

On that disk other acknowledgements took 39 ms (p50) and up to 3.4 s. Without the breaks between the
indexes, a late record waited 437 ms in the hour of 200,000.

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
