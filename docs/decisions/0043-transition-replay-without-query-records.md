# 0043: The transition replay for queries a profile doesn't log

Issue: #32. Builds on decision record 0042 and #153 §4 (step 6b).

## Context

Core replays the queries an edge answered during an activation attempt against the previous and
target revisions, and raises `transition_false_block` or `transition_false_allow` when the edge
disagreed with both (`apps/picket-core/src/logs/transition_check.rs`). It read only `q` records,
and the edge sends only the `q` records a profile's `query_log` keeps (`query_admitted`). So the
query log decided how much of each update was checked: everything under `all`; under
`blocked_and_problems` every block but almost no allowed answer, so most false allows went
unseen; nothing under `none`, a value removed since (#2321). The check recorded the gap as flags (`allow_coverage_zero`,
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
  goes to core whatever `query_log` says. A record the log keeps goes as before, as a `q` record.
  One it doesn't goes as a `transition` record, filled like a kept one (its fields are allocated
  only then, `QLog::records`), with its answer and without a waterfall. A `check` record still goes
  beside it when a check takes the query: the replay's record feeds nothing but the replay.
  Outside an attempt nothing changes, and the allocation budget of an unlogged query holds.
- **Wire.** `LogRecord::Transition` (`t: "transition"`), a `q` record's fields under a kind of its
  own: a core from before it drops it as an unknown kind, where a flag on a `q` record would put
  the query in that core's query log (decision record 0030: an edge can be newer than its core).
  Core drops one without `attempt_id` as invalid.
- **Storage.** Partitions gain a `transition_only` table (log schema 7): the `events` columns the
  replay reads, the answer's wire in the row (not in `answers`), an AUTOINCREMENT rowid so a row
  added after a delete never falls below the replay's cursor. Its key (edge, boot, seq) also goes
  in `transition_only_seen`, which outlives the deleted rows: a batch the edge sends again after
  its window was checked (the ack lost) is still a duplicate, not replayed twice. It is a table of
  its own, rather than a column of `events`, so that every reader of the query log (search, device
  views, trials, attribution, retro-match, the DNSSEC audit, evidence rules) is blind to it by
  construction. Only the replay reads it (`record::select_sql_from`), and the window's cursor keeps
  a rowid per hour and table (the hour key, with `+t` for this table). A partition from before log
  schema 7 has no table: a record for it is not kept (below).
- **Ingest.** A transition-only record dirties its window like any record of the attempt and goes
  nowhere else: no lookups, no `log_records` or `queries_by_transport`, no analysis wake.
- **Deletion.** Rows go once their window is checked and final: closed, its start seen and its
  previous and target revisions known (so never a `start_from_disk` window, which has no target).
  Short of that, a later event can fill in an endpoint or change the kind and reset the scan, which
  replays every record from the start, so the rows stay; a reset also cancels a deletion still
  pending. Once a window's rows are set to go (`transition_dropped`), its scan is never reset:
  an unexpected event that would (a late `start_from_disk` unstaged event naming it, say) leaves
  the verdicts it reached while final standing, rather than replaying without the rows. The deletion is recorded in the transaction that marks the window
  checked (`activation_windows.transition_drop_json`, the cursor's `+t` entries), done on the log
  writer, and cleared once every partition is done; a failure or a restart leaves it for the next
  turn, windows picked at random so ones whose deletes keep failing can't hold back the others. It
  skips once a config restore has begun or committed since (the restore deletes the
  windows and the partitions). Only rows up to the cursor go: a late record past it re-opens the
  window and goes in turn. A window with false blocks keeps its blocked records
  (`transition_keep_blocks`, until retention): a late predecessor naming a leftover revision
  re-reads them to tell whether a false block was a mixed state, whenever it arrives. Rows of a
  window that never becomes checked and final (open, `unavailable`, its start never seen,
  `start_from_disk`, an edge's first attempt with no previous revision) go with their partition
  under `query_logs` retention.
- **Bound.** A window keeps at most 100,000 transition-only records
  (`MAX_TRANSITION_ONLY_PER_WINDOW`; an attempt normally lasts seconds, so this is about a day of
  a busy home network). Ingest reads how many the window kept (`transition_only_count`, or
  `activation_query_bounds` before the window exists; an edge's batches are stored one at a time)
  and gives the writer the room left per attempt. The writer recognises a duplicate first, so a
  batch sent again takes no room. Past the room it keeps only the record's key, marked not kept.
  The counts come from those keys: the partition counts them per attempt in the transaction that
  adds each new key (`transition_only_totals`), after each write the writer reads that row, and
  the window keeps the totals per partition hour (`transition_counts_json`, merged by the larger
  value, summed into `transition_only_count` and `transition_only_not_kept`). Being totals, not
  increments, they count each record once even when core.db fails after the partition commit and
  the edge sends the batch again; and the check reads them too, for every partition hour it
  visits, so an hour whose counts core.db lost (the batch acked, nothing written there since) is
  reconciled by the window's next check. That loss takes core.db refusing the batch's window
  effects with an error of its own (a system error fails the batch, and the edge sends it again):
  the batch is acked rather than retried, since a retry would fail the same way and hold back
  the edge's logs. Until a check reconciles the counts (the next batch's window effects wake one,
  and it runs on its own schedule), room is read from the lower counts, so later batches can keep
  past the bound as many records as core.db failed to count; they are checked like any other. A partition from before log schema 7 (one made in the hour core
  was upgraded) has no tables to record them: its records count as not kept, but per hour only as
  many as the largest batch written there, so that hour can under-report. The alert
  details report `not_kept` apart from `checked`, `determined` and `indeterminate`, which count
  what was replayed, and the title says "N not kept"; core logs a warning for each write with
  records not kept.
- **Flags.** `allow_coverage_zero`, `allow_coverage_zero_profiles` and `logging_off_profiles` are
  gone from `activation_windows` (core.db schema 24), the alert details and the UI, with the "no
  allow-side coverage" wording.
- **Help.** The field's help ends: "Checks always receive what they need, including every query
  during a rule update (of those the log doesn't keep, about 100,000 per update; the check reports
  the rest as not kept). Anything the log doesn't keep is dropped once checked; while a late report
  about the update could still change its check, it stays until `retention.short_term`. Copies an
  alert keeps as evidence stay until the alert is deleted or expires after `retention.long_term`
  once resolved." The alert kinds say the replay checks
  about 100,000 of a window's queries the log doesn't keep, and counts the rest as not kept. The
  `blocked_and_problems` choice says what crosses during an update (below).

## Consequences

What the operator is told, in the choices' help (decision record 0002):

- **Client identity.** A lookup `check` needs only a name, type and profile. Replay also
  needs the client address and enough identity to reproduce the original decision.
  Edges send the device key
  for `$client` and the assignment revision. `$ctag` follows from the profile. They omit the
  duplicate MAC, display name and network. Core uses these fields for internal replay—and keeps
  them in alert evidence copies if replay raises `transition_false_allow` or
  `transition_false_block` (below)—never in the query log or external requests. See
  [what external services can receive](0042-checks-without-query-records.md#internal-processing-and-external-privacy).
- **Retention.** Held until the window is checked, at most for `retention.short_term` (a window with
  false blocks keeps its blocked records that long, for a late mixed-state reclassification), where
  nothing else reads them. The keys (edge, boot, seq) stay with their partition.
- **Evidence.** A `transition_false_allow` or `transition_false_block` alert copies the records it
  concerns as evidence (`logs/evidence.rs`), transition-only ones included; the copies outlive the
  rows until the alert is deleted or expires after `retention.long_term` once resolved. There is
  still no standing evidence rule.
- **Traffic.** One more query record per query the log doesn't keep (with its answer, beside any
  `check` record), only while an attempt's snapshot serves: during an update, about
  what `all` sends.

Not done: a series counting transition-only records, as `log_checks` counts `check` records.
