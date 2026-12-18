# 0022: Browsing and export read a feed's accepted version

Issue: #185.

Status: the rule stands; the mechanism was replaced by the segment store (0060 §6, #149). A run
publishes its changes with its final transaction or not at all, so the entry list and the
export read the feed's current view (`feeds::browse`), and `ACCEPTED_ENTRIES` and the undo
journal are gone. The gap named last under Consequences is closed: a deleted feed's store is
closed with the deletion, and builds stop reading it when the feeds runtime reloads.

## Context

A feed run writes its diff into the live `feed_entries` rows in committed chunks: it inserts
rows (`first_run`), closes rows (`removed_run`), and changes `first_seen_at`, `last_seen_at` and
`dropped_at` in place. Only its final transaction writes the `feed_runs` row. A run that fails,
is cancelled or is cut short by a crash is undone later, also in chunks. The entry list
(`GET /feeds/{id}/entries`), both exports (`GET /feeds/{id}/export`, JSON and `?as=file`) and
`export-size` read `removed_run IS NULL`. So while a run was open, or while it was being undone,
they showed its partial changes. The export's read transaction only fixed which partial state it
got.

Two related gaps showed up in the same reads:

- While a deleted feed's purge waited, a feed created again with the same id listed the deleted
  feed's rows that were not closed yet.
- Between a `format` or `format_options` edit and the run that re-reads the feed, an export put
  the new format in its header over lines read in the old one. An import would then read those
  lines as other rules.

## Options

1. Publish each version explicitly: copy or snapshot the entries when a run finishes.
2. Read the accepted version from what is already stored. Replay's rule
   (`first_run ≤ r < removed_run`, at the feed's newest `applied` or `expired` run *r*) gives
   membership. The undo journal gives the dates an open run changed in place. Every in-place
   change except `removed_run` is journaled before it is made (`feed_entry_undo`), and the
   journal row goes only once its row is restored or its run is final.
3. Hold browse and export while the feed is busy.

## Decision

Option 2. Option 1 is the storage redesign (#140, #149), which is out of scope here. Option 3
would block reads for a whole run and still race with undo.

`feeds::store::ACCEPTED_ENTRIES` is one subquery that does three things:

- It selects the rows open at *r*.
- It leaves out rows of a deleted feed whose purge waits (`first_run ≤ D`).
- It takes `first_seen_at`, `last_seen_at` and `dropped_at` from the journal of the feed's open
  runs. When more than one open run journaled a row, the oldest run's copy is used.

The entry list, both exports and `export-size` read through it. Each is one statement, or one read
transaction for the export, so it sees one snapshot. The unary `+` on `first_run` and
`removed_run` keeps SQLite's plan on the feed's rows, as before: the rowid range for the list,
`feed_entries_lookup` for the export. Without it, SQLite picks a `first_run` range across all
feeds. When no run is open, the journal lookup is a probe of an empty table for each row.

The export takes its format, `format_options` and MISP list `type` from the run behind its
entries. That run is `feeds::store::accepted_run_at`: the newest `applied` run up to the newest run
of the view the export reads. The run's settings are used only when they read differently from the feed's
current ones. The response's content type and file name follow that format too. They are decided
inside the export's read transaction and passed back before the body streams.

## Consequences

- None of these reads show any part of a run before its final transaction. That holds during the
  diff, during a failed or cancelled run's undo, and during the undo at start after a crash.
  Dates agree with the run history.
- A feed created again shows nothing of the deleted feed's rows, even before its purge finishes.
- The reads now also visit the feed's closed rows that retention still keeps. This is the same
  set replay and bundle builds read.
- `GET /feeds/{id}/export` becomes `async`, and its first byte waits for the snapshot to open.
- `IngestJob::applied` (doc-hidden) lets tests stop a run just before its final transaction.
- Tests in `tests/feeds/runs/unfinished_runs.rs`:
  - `browsing_and_export_show_the_accepted_version_during_a_run` (replace mode: crash undo,
    cancellation, success, the next run);
  - `an_aggregate_feeds_unfinished_run_shows_no_new_dates`;
  - `a_feed_created_again_shows_nothing_of_a_failed_run_or_a_waiting_purge` (a run failing in its
    final step, and a waiting purge);
  - `an_export_before_a_format_edits_run_declares_the_format_read`.
- Not covered: `compiler::spec::snapshot` reads a feed at its newest run without regard to a
  waiting purge. A bundle that takes a feed created again before the deleted feed's purge
  finishes reads the old rows until the purge's tombstone appears. Fixing this needs the same
  `first_run > D` filter in the build's entry reads. That belongs to the compiler's source
  queries and is left as a follow-up.
