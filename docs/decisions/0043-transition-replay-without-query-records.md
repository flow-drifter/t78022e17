# 0043: The transition replay for queries a profile doesn't log

Issue: #32. Builds on decision record 0042 and #153 §4 (step 6b).

## Context

Core replays the queries an edge answered during an activation attempt against the previous and
target revisions, and raises `transition_false_block` or `transition_false_allow` when the edge
disagreed with both (`apps/picket-core/src/logs/transition_check.rs`). It read only `q` records,
and the edge sends only the `q` records a profile's `query_log` keeps (`query_admitted`). So the
query log decided how much of each update was checked: everything under `all`; under
`blocked_and_problems` every block but almost no allowed answer, so most false allows went
unseen; nothing under `none`. The check recorded the gap as flags (`allow_coverage_zero`,
`allow_coverage_zero_profiles`, `logging_off_profiles`) and its alert texts said a
`blocked_and_problems` log "gives no allow-side coverage", which overstated it (the few allowed
answers the log keeps were replayed) and contradicted 0042: the query log decides what core
keeps, not which checks run.

## Options

(a) Keep the flags and the wording, corrected.
(b) Send the replay what it needs whatever the query log keeps, as 0042 did for lookups, and keep
it only for the check.

## Decision

(b). The transition replay is a check, so it gets every query of the window.

- **Edge.** A query served by a snapshot of an activation attempt (`ActiveState.attempt_id` set)
  goes to core whatever `query_log` says. A record the log keeps goes as before. One it doesn't
  goes as a `q` record with `transition_only: true`, filled like a kept one (its fields are
  allocated only then, `QLog::records`), without a waterfall. A `check` record still goes beside
  it when a check takes the query: the replay's record feeds nothing but the replay. Outside an
  attempt nothing changes, and the allocation budget of an unlogged query holds.
- **Wire.** `QueryRecord.transition_only` (default false, left out when false). Core drops a
  record that sets it without `attempt_id` as invalid.
- **Storage.** Partitions gain a `transition_only` table (log schema 7): the `events` columns the
  replay reads, the answer's wire in the row (not in `answers`), an AUTOINCREMENT rowid so a row
  added after a drop never falls below the replay's cursor. Its key (edge, boot, seq) is also kept
  in `transition_only_seen`, which outlives the dropped rows: a batch the edge sends again after
  its window was checked (the ack lost) is still a duplicate, not replayed twice. It is a
  table of its own, rather than a column of `events`, so that every reader of the query log
  (search, device views, trials, attribution, retro-match, the DNSSEC audit, evidence rules) is
  blind to it by construction. Only the replay reads it (`record::select_sql_from`), and the
  window's cursor keeps a rowid per hour and table (the hour key, with `+t` for this table). A
  partition from before log schema 7 has no table: its transition-only records are dropped and
  counted as `store_failed`.
- **Ingest.** A transition-only record dirties its window like any record of the attempt and goes
  nowhere else: no lookups, no `log_records` or `queries_by_transport`, no analysis wake.
- **Retention.** Once a closed window is `checked`, the rows its cursor passed are deleted. A late
  record re-opens the window and goes in turn once checked. Rows of a window that is never
  checked (open, `unavailable`) go with their partition under `query_logs` retention. A failed
  delete is logged and left to retention.
- **Bound.** A window keeps at most 100,000 transition-only records
  (`MAX_TRANSITION_ONLY_PER_WINDOW`; an attempt normally lasts seconds, so this is about a day of
  a busy home network). Past it a record is dropped at ingest and counted
  (`activation_windows.transition_only_over_cap`, or `activation_query_bounds` before the window
  exists), and the window reports it as checked and indeterminate; the alert details break it out
  as `over_cap`. The count is read before the batch's partitions are written; an edge's batches are
  stored one at a time, so it can't move meanwhile.
- **Flags.** `allow_coverage_zero`, `allow_coverage_zero_profiles` and `logging_off_profiles` are
  gone from `activation_windows` (core.db schema 22), the alert details and the UI, with the "no
  allow-side coverage" wording.
- **Help.** The field's help ends: "Checks always receive what they need, including every query
  during a rule update. Anything the log doesn't keep is dropped once checked." The
  `blocked_and_problems` and `none` choices say what crosses during an update (below).

## Consequences

What the operator is told, in the choices' help (decision record 0002):

- **Client address.** Unlike a `check` record (name, type and profile only), a transition-only
  record carries the client address and the device, as a kept record does: the replay uses them
  to choose the profile and to evaluate `$client` and `$ctag` rules (`choose_profile`,
  `build_client_ctx`).
- **Retention.** Held until the window is checked, at most for `query_logs` retention, where
  nothing else reads them.
- **Evidence.** A `transition_false_allow` or `transition_false_block` alert copies the records it
  concerns as evidence (`logs/evidence.rs`), transition-only ones included; the copies outlive the
  rows until the alert is deleted. There is still no standing evidence rule.
- **Traffic.** One record per query, only while an attempt's snapshot serves: during an update
  under `none`, as much as `all` sends. The `dnssec-validator` profile's own lookups are among
  them while an attempt runs; they replay as equal (the profile has no bundles).

Not done: a series counting transition-only records, as `log_checks` counts `check` records.
