# 0021: A closed feed entry ages by its closing run, which stays while the entry does

Issue: #171.

Status: replaced for the segment store by 0060 §6 (#149). An entry now carries the time of the
run that closed it (option 1 below, which the segment format has anyway), so the run's row need
not stay. The per-store keys `retention.feed_entries` and `retention.feed_runs` were later unified
into `retention.short_term`, and the guarantee still holds: an entry is never dropped before
`retention.short_term` has passed since the run that closed it. The test is now
`a_closed_entry_keeps_its_age_without_its_closing_runs_row`.

## Context

Feed retention deletes closed `feed_entries` rows by the time of the run that closed them
(`removed_run`), and deletes old `feed_runs` rows in the same pass. A run could go first. On the
next pass the closed entry's run was missing, so its age read as empty, and the entry was deleted
whatever its window. This happened when `retention.feed_runs` was shorter than
`retention.feed_entries`. It also happened with equal windows, because entries took the run's
confirmation time first and runs took their download time first.

A missing closing run is still expected in one case: a deleted feed's purge closes the feed's
open entries with a purge id that has no row (`feeds::purge`). Those entries go once no bundle
version needs them.

## Options

1. Store the closing time on each entry (a `removed_at` column written by every run that closes
   rows, by undo, and by the purge).
2. Keep a run while any entry it closed is kept.

## Decision

Option 2. It needs no schema change, and the run's time stays the one source of an entry's age.
The run delete skips a run that some `feed_entries` row names as `removed_run`, using the
existing partial index `feed_entries_removed`. Entries keep their deletion rule. Once the last
entry a run closed goes, the run can go in the same pass.

The run delete also keeps each feed's latest run that changed entries (`applied` or `expired`).
Builds read the feed at that run (`compiler::spec::snapshot`). Before, an
`expire` sweep that wasn't the newest run could be deleted while it was still the version read.

Feed retention now reads "now" from the core's clock (`state.clock`), like the job that gates
it.

## Consequences

- An entry is never deleted before `retention.feed_entries` has passed since the run that closed
  it, whatever `retention.feed_runs` is.
- With a short `feed_runs` window, the runs that closed kept entries outlive that window, up to
  `feed_entries`. A run row is small, and there is at most one per change.
- Test: `tests/feeds/runs/retention.rs` `a_closing_run_stays_while_the_entries_it_closed_do` (a manual clock,
  runs kept a day and entries 30 days).
