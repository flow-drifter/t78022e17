# 0120. Common queue interfaces in core

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

Accepted for issue #121. Plan and owner review.

## Upgrading and rolling back

This change raises the core.db schema from 13 to 14. Export the configuration and retain a
stopped copy of the version 13 data directory before upgrading. Initialise a fresh data
directory with the new binary and restore the configuration export. Pending asynchronous
lookups, DNSSEC validations and cross-checks are runtime state and start empty after restore.
To roll back, run the previous binary with the retained version 13 directory. It refuses
a version 14 database.

## Item queues

An `ItemQueue` owns its table, item key, share key, duplicate merge, ordered selection
of due work, and transactional application of results. It supplies the next due time and
any gate that prevents an item from running. One dispatcher drives bounded turns on the
existing light lane. It wakes on new work, the next deadline, or a gate change.

The dispatcher claims each key once. A guard travels with the submitted future so refusal,
cancellation before or after first poll, and panic all release the claim and wake the
dispatcher. The owner keeps the durable work recoverable until its result commits.
Shutdown stops new claims. After restart, each queue reads outstanding work from its store.

A gate reports a reason and a deadline or wake signal. Check it before lane admission and
again before I/O. Waiting holds no worker slot and consumes no attempt. The outcomes for
claimed work are `Done`, `Retry`, `Wait`, and `Drop(reason)`. Shared helpers handle expiry,
attempt budgets, and capped exponential backoff with optional jitter. On the writer, merge
existing work before checking room for a new row, charge each new row to both caps during
the batch, and count discards by reason with the change that caused them.

## Async lookups and observable completion

Keep one row per `(provider, name)`. The lookup queue owns class and deadline ordering,
cache and scope checks, daily call reservations and refunds, and provider generations.
Exclude held providers before paging and keep the existing 64-dispatch bound and provider
lane keys. When every provider with rows is held, skip the page query. A provider at its
in-flight limit is looked at again when one of the queue's claims is released, or after one
second for a slot another caller frees; the dispatcher never polls it.
The dispatcher and reports read admission gates from the active provider client.
An in-place configuration update preserves its rejection pause, breaker and token bucket.
A replacement client starts with its own gates. A claim snapshots the provider generation, row version, need kind and due time,
and the pending deadlines. The database and client must still match that generation before
the provider call is admitted. A claim superseded before the call refunds its reservation.
Only re-checks due at claim time can be cleared. A successful
answer can settle a same-kind need merged after claim in the same generation. A different
need or a re-check added during the call survives. The writer re-reads the row and commits
the storable verdict, queue changes and any alert effects in one transaction.

An observer receives a handle keyed by provider, name, generation and admission ID.
Dropping the handle removes its subscription. Normal ingest uses the same admission
transaction without registering an observer.
For example, a retry and a later re-check can share one row. After the retry result commits,
its caller can observe success while the re-check caller continues waiting. A gate or
retry leaves the handle pending. Terminal failure, drop, and supersession each resolve
the affected handle after commit. A result from a stale provider generation cannot
acknowledge success for the current work. A flush leaves work available to the new
generation. Deleting the provider or detaching it from the requesting profile supersedes
the affected subscription. After a configuration commit, the reload reconciles pending
subscriptions on the writer, including rows with no active claim. A committed restore
supersedes all lookup subscriptions and wakes scan waiters whose cursor was reset.
A rolled-back apply publishes no completion. A worker awaiting a storage retry releases its
light-lane slots and retains the captured answer in its claim. The 64-claim bound limits
memory during a persistent database failure. If all 64 claims are waiting for writes, new
lookups wait for a write to recover. Shutdown releases the claims, and the persisted daily
reservations still account conservatively for calls that may already have reached a provider.

## Scans, heavy jobs, and reporting

A `Scan` supplies its partition key, saved cursor, bounded read and commit. Keep
replay-safe partition writes and commit the effects in core.db with the cursor advancement.
Share per-record attempt accounting and count skips when a record exhausts its budget.
A caller can observe completion through its particular cursor.

Each queue implements `QueueReport`. One registry supplies lane totals, queue depth and
drop metrics, and the two Queues endpoints (`GET /api/ui/v1/queues` and
`GET /api/ui/v1/queues/{id}`).
The list shows ready, delayed and in-flight counts, oldest ready age, status, and drops
over the selected window. Gates use the same waiting reasons as component status, including
provider rate limiting, an open circuit, an offline edge, or an unsynchronised clock.
Analysis and retro-match counts come from a background sample every 30 seconds. Both views
show the time of the last successful sample or that the first sample is pending.
A failed scan sample marks both scans unavailable and omits their depth gauges until a
successful sample. The last successful sample time remains visible. A restore clears it.
A failed live count read marks its queue unavailable, and
a failed drop-history read marks the window unavailable while other sources still report.
Queue drops without a synchronised timestamp contribute only to process totals.
The detail view adds retries, next retry, wait and run times, and drops by reason.
The heavy scheduler exposes a read-only snapshot of each job’s completed steps, named phase,
base priority and current aged priority. Store maintenance reports merges and folds, the
feed retention hook reports segment and key-set scrubs, and rebuilds report their current phase.

## Waiting reasons and test hooks

The wire values in `queues::WaitingReason` are `rate_limited`, `circuit_open`,
`provider_busy`, `edge_offline`, `clock_unsynchronised`, `scheduled`, `retry_backoff`, `lane_full`,
`waiting_for_plugin`, `waiting_for_route`, `disabled` and `not_configured`. The UI maintains their labels in `terms.ts`.
Ready and running queues have no waiting reason. The metrics store owns
`queue_dropped{queue,reason}` and its retention. Its reasons are `full`, `too_old`,
`attempts`, `no_longer_applies`, `daily_limit` (a lookup re-check over the provider's
`max_per_day`) and `rechecks` (a new lookup re-check once the provider's part or the whole queue is half full; the rest
is for first lookups). A gate, a deferred retry and supersession leave this
series unchanged. The lane totals count refused submissions separately from durable items.

Drive an item turn through `dnssec::turn`, `dnssec::crosscheck::turn`,
`lookups::queue::turn` or `feeds::check_turn`. Use `lookups::ingest::apply_observed`
for a receipt, or the scan's cursor wait for a particular record or run. Advance
`ManualTime` to a deadline and use the provider's checkpoint to place a concurrent
admission inside a claim. `Backoff::with_factor` fixes the jitter in arithmetic tests.

## Port order and tests

1. Add the contracts, registry and controlled test hooks. Drive the production turn with
   `ManualTime` and controlled jitter. Observe committed outcomes by request or cursor.
   Cover concurrent merges, refusal, cancellation, panic, gates, expiry, caps and restart.
2. Port cross-check, DNSSEC, async lookups, feed checks, log analysis and retro-match, one
   commit per port. Preserve cross-check's serial token pacing, DNSSEC's four validations
   within one light job, both #178 regressions, and feed checks' existing due calculation
   and two lane keys. Use the shared backoff for SQS receive and delete while preserving
   their separate failure streaks and schedules.
3. Add the System → Queues collection and detail sheet, cover every metric series, and
   document the queue-author contract in the module. Regenerate the OpenAPI document and
   TypeScript schema in the final commit and verify the drift test.
