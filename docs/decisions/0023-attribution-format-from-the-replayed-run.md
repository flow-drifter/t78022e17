# 0023: An attributed rule's format comes from the run replay read

Issue: #188.

## Context

Attribution replays a record against the bundle versions the record names. It reads each member
feed's entries at the run that version recorded. Each stored match also names the feed's format,
and `logs::attribution::matches_of` read that from the current configuration model. So an
analysis that ran after the feed changed could show the wrong format:

- after a `format` edit, it showed the new format over rules read in the old one;
- after the feed was deleted, it showed none;
- after a feed was created again with the same id, it showed that feed's format.

## Options

1. Store each member's format in the version's `definition_json` at build time.
2. Read it from the replayed run itself: `feed_runs.params_json` holds the ingest parameters each
   run used, format included.
3. Read it from the run that inserted each entry (`first_run`).

## Decision

Option 2. Loading a version (`replay::load_version`) already checks that every recorded run
still exists, and the version is `unavailable` when one doesn't. It now also reads the
`params_json` of the run that read the rows, and keeps each feed's format in
`VersionInfo::formats`.

The run that read the rows is the newest applied run at or before the recorded run *r*: *r*
itself, unless *r* is an expiry sweep. A sweep reads nothing. Its parameters are the definition at
the sweep, so a sweep between a `format` edit and its re-ingest names the new format over rows
read in the old one. Run ids follow the order runs changed a feed's entries, so the applied run
before a sweep is the one with the highest smaller id.

An applied run's rows were all read in its format. A `format` or `format_options` change makes the
next run replace every open entry, and an import is accepted only in the feed's format.

Each candidate row keeps the format of the version it was read from (`Candidates::formats`, in
step with `rows`). This matters because the shards of one record can come from different heads.
`matches_of` takes the format from there.

When a run has no `params_json`, or its params name no format, the match has no format (`null`).
It is never filled in from today's definition, nor from a sweep's. Feed retention keeps the
applied run at or before each recorded run, as it keeps the recorded run itself, so a recorded
sweep never loses the run its format comes from.

Option 1 would leave every version stored before this change without a format, and it would
record the build-time configuration, not the format the rows were read in. Option 3 would lose the
format once retention deletes old inserting runs, though their entries stay open.

## Consequences

- Delayed analysis shows each rule's format as it was read. This holds after the feed is edited,
  deleted, or created again, also for versions stored before this change.
- No schema change. Loading a version reads one more column per member run.
- `Match.format` is described in the API as the replayed run's format. The OpenAPI document is
  regenerated.
- Test: `tests/logs_analysis.rs` `delayed_attribution_keeps_each_rules_format`. The record is
  analysed after one feed's format is edited and the other feed is deleted and created again in
  another format.
- Test: `a_version_recording_a_sweep_takes_the_format_its_rows_were_read_in`. The version
  records a sweep run under another format; the match keeps the format of the run before it.
