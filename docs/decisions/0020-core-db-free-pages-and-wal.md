# 0020: core.db keeps a reserve of free pages and a bounded WAL

Issue: #149 (the immediate storage fixes only; the storage redesign is separate).

## Context

`core.db` runs with `auto_vacuum = INCREMENTAL`. The hourly retention job ran
`execute_batch("PRAGMA incremental_vacuum(2000)")` and looped while `freelist_count` was above
zero. `incremental_vacuum` frees one page per step of its statement, and `execute_batch` steps a
statement once, so each call freed a single page. A run of at most 50 calls freed at most 50
pages while builds freed thousands, and the file never shrank.

Nothing bounded the WAL either. SQLite's automatic checkpoint is passive: a reader on an old
snapshot stops it at that reader's frame, and the WAL file keeps its largest size, since
`journal_size_limit` was unset. A long build transaction or a long export left a WAL of hundreds
of MiB in place.

`feed_entries_ip` indexed `ip_first` for every row. Only IP rules have one, so the index carried a
NULL entry for each of the millions of domain rows.

## Options

How far a vacuum frees:

1. Every free page, each run.
2. Down to a reserve of free pages, measured against the file size.
3. Down to a reserve measured against the pages in use.
4. Down to a reserve the size of the builds' working set, measured where builds release it.

Bounding the WAL:

1. A `TRUNCATE` checkpoint each run, waiting for readers.
2. `journal_size_limit`, plus a `RESTART` checkpoint each run that doesn't wait for readers,
   followed by an empty write transaction to restart the log.
3. `journal_size_limit`, plus a `TRUNCATE` checkpoint each run that doesn't wait for readers.

## Decision

Free pages: option 4, with option 3 as its floor. A build fills and empties its work tables every
time, so freeing every page would grow and shrink the file on every build. Measured against the
file size (option 2), a reserve shrinks as the vacuum frees pages, so every run found a little
more to free. The pages in use don't change with a vacuum, so a run that stops at the reserve
leaves the next run nothing to do.

Option 3 alone was built first: a tenth of the pages in use, at most 64 MiB. A review pointed out
that this is smaller than the issue's own working set. Its instance had 208 MiB free after builds
on about 626 MiB in use, so that reserve kept 62.6 MiB, each hourly run freed about 146 MiB, and
the next build grew the file by as much again.

So the reserve now follows what the builds need (`retention::reserve_pages`):

- **Measure:** a build's working set is measured where it is released. `compiler::store::clear_work`
  returns the pages its deletes put on the freelist, in the commit's transaction, and the commit
  notes them (`Retention::note_build_work`).
- **Size:** the reserve is the largest working set of the last 24 hours. It is at least the old
  floor (a tenth of the pages in use, at most 64 MiB) and at most 512 MiB.

On the issue's instance, the reserve becomes about 208 MiB. Idle disk then equals what builds
reach anyway, and nothing is freed and regrown while the builds keep coming. After a day without
such a build, the reserve falls back to the floor, and the next run frees the rest.

Each step runs the pragma until it returns no more rows (`db::incremental_vacuum`) and frees up to
2,000 pages. A run takes at most 50 steps, about 100,000 pages, or 400 MiB at 4 KiB pages.

WAL: option 3. `journal_size_limit` is 64 MiB for `core.db` and 16 MiB for `metrics.db`
(`DbOptions::wal_keep_bytes`). SQLite truncates the WAL to that size each time the log restarts
between runs. The retention run's `wal_checkpoint(TRUNCATE)` runs with a zero busy timeout
(`Db::checkpoint`), so it never waits behind a reader or blocks writers. If a reader holds an old
snapshot, the checkpoint reports `busy`, leaves the WAL, and the next run tries again. Otherwise
it copies every frame and truncates the WAL file to zero bytes before it returns. The automatic
passive checkpoint stays as it was.

Option 2 was built first and didn't work: an empty transaction writes no frame, and the log only
restarts (and is truncated) when a write adds one. A review reproduced a 2.3 MiB WAL that stayed
after the checkpoint and the empty transaction. The WAL sizes are now read on the writer just
before and after the checkpoint, so no other write comes between it and the measurement, and the
tests assert a zero-byte WAL straight after it.

A checkpoint that fails is logged, and the run still goes on to `ANALYZE`.

Index: `feed_entries_ip` is partial, `WHERE rule_type = 'ip' AND ip_first IS NOT NULL`. The
replay and retro lookups query `rule_type = 'ip' AND ip_first = ?`, which implies the condition,
so the planner still uses it. A schema test checks the plans for IPv4, IPv4-mapped and IPv6
lookups. The baseline schema is version 9.

Each run records what it did (`Retention::last_maintenance`, logged as `core.db maintenance`):

- the free pages before and after, the pages freed, and the pages in use;
- the reserve and the working set that sized it;
- the vacuum steps and the checkpoint's result;
- the WAL size before and after.

The run stores these as the `core_db_maintenance{measure}` core gauges, in bytes: `free_before`,
`freed`, `free_after`, `reserve`, `build_work`, `wal_before` and `wal_after`. The two WAL measures
are left out when the checkpoint failed.

## Consequences

- After a large deletion, `core.db` shrinks to the data plus the reserve, about 400 MiB per
  hourly run. The reserve is the last day's largest build working set (at most 512 MiB), or at
  most 64 MiB without builds.
- The working sets are kept in memory. The first run after a restart uses the floor unless a
  build has finished since. Two builds whose work tables are full at once are measured apart,
  so the reserve can be smaller than their sum; the file then grows by the overlap.
- The WAL is empty after each run, unless a reader holds a snapshot across the run (a snapshot
  held that long is a bug to fix elsewhere). Between runs it settles at 64 MiB or less each time
  the log restarts. A WAL that starts from zero after each run grows again as writes come; that
  cost is one hourly regrowth, not a peak.
- The tests drive these through the retention job and assert on its report
  (`tests/storage/retention.rs` `a_run_reclaims_free_pages_down_to_the_reserve_and_shrinks_the_wal` and
  `the_reserve_keeps_room_for_the_last_days_builds`, the unit tests in `retention.rs`,
  the unit tests in `db/mod.rs` including `checkpoints_defer_to_readers_and_truncate_the_wal`,
  and the plan test in `db/schema.rs`). The storage redesign
  (#149) can use them as acceptance tests.
