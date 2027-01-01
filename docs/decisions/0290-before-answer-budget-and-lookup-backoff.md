# 0290: Before-answer budget, lookup backoff, and flush confirmation

## Context

Lookup providers run both on edges (`before_answer`) and on Core (`after_answer`, retries, and
re-checks). Three areas needed explicit, uniform contracts across Core, Edge, and the console:

1. How `profile.before_answer_budget_ms` interacts with each attached provider's
   `settings.before_answer_timeout_ms`.
2. How lookup clients classify and back off from rate limits, provider refusals, transport
   failures, missing routes, and authentication failures without conflating credentials with
   throttling or poisoning caches.
3. How cache flushes distinguish "requested" from "confirmed" across Core and edges.

## Decisions

### 1. Parallel `before_answer` execution and deadline clamping

- All `before_answer` lookup providers attached to a profile run **in parallel** on the edge.
- Each provider's call deadline is measured from query receipt (`tstart`) as:

  ```
  deadline = tstart + min(provider.before_answer_timeout_ms, profile.before_answer_budget_ms)
  ```

  (with `before_answer_timeout_ms` clamped to `[1 ms, MAX_SYNC_TIMEOUT]` and
  `before_answer_budget_ms` bounded by `bounds::SYNC_LOOKUP_BUDGET_MS`). Time that the query waited for
  cold reads of bundles is added to `tstart`, so that no provider pays for it.
- **How long a query waits is set at the provider** (since 1.0.7, #3115). A profile that sets no
  `before_answer_budget_ms` gets the default of 10,000 ms, which is also the most that a provider's
  `before_answer_timeout_ms` can be (`BEFORE_ANSWER_MAX_MS`). So each provider has its own time, and
  the slowest one that is asked sets the longest wait. Until then the default was 150 ms, which cut a
  provider set to 300 ms to 150 ms in every profile without a budget of its own, with only a warning
  when it was saved. The console
  has no field for the budget or for a profile's own `include_bundles` and `exclude_bundles`, as the
  provider has both.
- A budget that a profile does set still counts: it caps the total synchronous wait of its queries.
  The API takes it as before, and the console shows it, with a button to remove it. So it does with
  the bundles of an attachment.
- The longest limit of the attached providers would have the same effect as the default. It isn't
  sent, because it would have to be worked out again with every change of a provider, and an edge
  stages the changing bundles of a profile whose budget changes.
- Core validation emits a non-blocking `timeout_exceeds_budget` warning on both the profile and the
  provider whenever an attached `before_answer` provider's `before_answer_timeout_ms` exceeds the
  budget that the profile sets.

### 2. Automatic backoff, refusal handling, and credential failures

Each `LookupClient` reports an explicit runtime state (`LookupClientState`) alongside its counters:

- **`active`**: normal operation.
- **`rate_limited`**: triggered by HTTP `429` or `503` with `Retry-After` (or provider
  `RateLimited`). Enters a timed pause honoring `Retry-After` (bounded) or exponential backoff
  (`FIRST_PAUSE`, doubling up to `MAX_PAUSE`). When the pause expires, a single probe call is
  admitted; a normal `Answer` restores `active`, while another rejection extends the pause.
  A `Retry-After` of zero, or a date already past, backs off as if none came.
- **`refused`**: triggered by HTTP `403` or an unmatched DNS `REFUSED` response (a DNS rule that
  explicitly matches `rcode = REFUSED` still evaluates as a normal verdict rule first). Repeated
  refusals reaching `breaker.failures` enter the same timed pause + single-probe recovery loop
  without treating refusal as a normal DNS clean/block verdict.
- **`breaker_open`**: consecutive transport failures or timeouts reaching `breaker.failures` open
  the circuit breaker for `breaker.open_s`, then allow `breaker.half_open` probe calls to close it.
  An answer that is unusable for what the looked-up domain publishes (such as nine aliases in a
  row, or more records than fit a message) isn't a failure of the provider: the next server is
  asked, and without a verdict the lookup ends as an error for that name alone. The same goes for
  a name that no DNS server answers in time, as its own servers may be silent: if a server that
  timed out answers a question about the root, the provider works.
- **`invalid_credentials`**: triggered by HTTP `401` or an unresolved `${secret:...}` reference.
  - Kept strictly separate from throttling/rate-limiting (`rate_limited` / `refused`): Core raises
    `lookup_provider_auth_failed:{id}` immediately rather than waiting for `lookup_provider_down`.
  - Cached verdicts in Core (`lookup_verdicts`) and Edge (RAM tier and verdict set) remain
    usable while credentials are broken.
  - Updating the provider's configuration or secret value clears the auth gate immediately on
    reload; a successful `Answer` also clears it.
- **Route unavailable**: when the sender has no route to the destination or configured proxy
  (`RouteUnavailable`), the attempt is skipped without incrementing provider errors, without
  tripping the breaker/pause/auth gates, and without writing a negative RAM-tier error entry. Core
  and Edge subscribe to netlink route changes to resume promptly once routing recovers. Core's queue
  leaves the names of such a provider as they are, without a write, and tries one of them every 30 seconds
  until a route or its configuration changes or a call gets through.
- **RAM error cache metrics**: serving a cached error from the RAM tier does not increment
  `cache_hits`; `cache_hits` counts cached verdict hits only.

### 3. Requested vs confirmed cache flushes

- Core records every flush request (full provider flush via `POST /lookup-providers/{id}/flush`,
  save with `clear_cached_verdicts=true`, or single-edge RAM flush via `POST /edges/{id}/flush`)
  in `lookup_flushes` with `requested_at` and nullable `confirmed_at`.
- A full provider flush (`scope = "all"`) confirms immediately only when no edge runs that provider
  synchronously (or no edges exist). Otherwise it stays `pending` until every edge reports the new
  `cache_generation` (or a newer superseding generation) in its heartbeat `metrics.lookups`.
- A per-edge flush (`scope = "edge"`) stays `pending` until the edge acknowledges the request id in
  `applied.flush_lookups` (or the request is retired/superseded).
- `GET /lookup-providers/{id}/status` reconciles pending confirmations against live edge state on
  demand and exposes both per-instance and provider-level `flush_state` plus recent `flush_history`.
