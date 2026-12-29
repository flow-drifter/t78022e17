# Retained query waterfalls

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

An operator can enable **Record request waterfalls** in an edge’s query log delivery settings
(`logging.query_waterfall`). Its profile’s query log setting decides which queries to
retain. Opening a query shows its recorded operations, including parallel waits, and the
underlying JSON for each selectable bar.

## Timing and retention

The monotonic clock starts on entry to the DNS pipeline, after any listener queueing or early
UDP admission. Aggregate processing time stops when the pipeline has its reply decision.
The optional `trace.delivery` adds the listener's start/end offsets on that same clock. UDP
records socket acceptance, TCP and DoT record a completed write and flush, and DoH records
handoff of the first response body frame to HTTP. A failed or cancelled send has its own outcome. Network transit and
client receipt are outside these measurements. Offsets and elapsed durations use whole microseconds. A stage that
ran inside one clock unit can have zero elapsed time. Unrecorded stages have no rows.

The initiating resolution reports its upstream attempts with their parent, sources and
primary, retry or hedge roles. Each attempt includes its transport work, including a UDP
truncation retry over TCP. A coalesced waiter records only the interval it spent waiting.
Losing attempts end at cancellation. A group deadline identifies pending attempts as
`budget_timeout` even when DNS returns an earlier failure as the EDE cause. A provider span
ends when its synchronous wait returns and carries the effective fail mode. Background cache
refreshes and late provider calls have their own lifetimes outside the request.

The edge ships the optional trace under `us.trace` in the existing gzip JSONL record. Core
stores it in a nullable `events.trace_json` column and reads it for `GET /logs/{id}`.
The aggregate `timings_json` column used by list responses and alert evidence contains only
the total and filter timings, including when an older core reopens the partition after rollback.
Waterfall storage starts with the first hourly partition created under schema version 6.
Records appended to earlier partitions keep their aggregate timings and show the trace as
unavailable. If a development build previously wrote waterfalls inside `timings_json`,
wait for those partitions to expire before rolling back to a core that exposes that column.
The edge spools full waterfalls while they fit. Before a new gzip member would exceed its
location’s spool cap or free-space floor, the edge tries the same records and answers with
aggregate timings only. If the smaller member fits, the pending segments survive. Previously
spooled waterfalls count toward disk usage until their segment drains, expires or is evicted.
The existing acknowledgment, replay and expiry rules apply. Cache provenance comes from
the retained upstream and group IDs.
An expired answer served after a failed resolution can have both a cache access and upstream
attempts in its timeline.

Each trace holds at most 32 spans, each source at most 128 UTF-8 bytes, and at most 48 KiB of
serialized trace data. Core checks the wire size before decoding an oversized waterfall and
keeps the query and aggregate timings. The trace marks omitted spans or source names. If adding
timings would exceed core’s record size limit, the edge first sends a partial trace with an empty
span list, then omits the optional field if even the marker would overflow. Older records and unreadable
optional traces display a timing-unavailable message.

## Background lookup waterfall

Query detail opens on the full Edge timeline. Core after-answer attachments have a separate
waterfall whose zero is the first timed Core admission for this query. Core registers receipts
and publishes lookup and Block notifications before timing storage begins. Admission links and
terminal results share a bounded FIFO. Core queues the links in commit order so that even a fast
provider's completion follows its admissions. The worker submits one write at a time, checks the
storage quota there, and writes up to 128 provider links at once, keeping each query together.
A full queue or a restart can omit observations. Core coalesces committed link and completion
updates into a `lookup_trace` event, and coalesces committed reply-delivery attachments into a
bounded `log_delivery` event. An open inspector refreshes the named record, or any open record if
either list overflowed. Only pending async lookup spans need periodic refresh; reply delivery
relies on `log_delivery` events rather than polling.
Queue-row identity, provider generation and covered admission versions distinguish reused names,
retries and shared work.
Each provider row shows the wait before its terminal lookup and the lookup client's measured
elapsed time (including any wait on a shared call). Time before a final attempt can include a
retry or provider backoff. An admission satisfied from cache has no call bar. Pending, dropped
and unavailable timing observations retain their status. Core stores at most 33 provider
links per query to show 32 rows and a truncation indicator, and expires these observations
with the last retained query-log hour. The Core database allows 32,768 links per edge and
131,072 rows in total, reserving capacity for terminal results at admission. When a query's
links exceed the remaining capacity, its background timings are omitted and its lookups
proceed. A failed timing write leaves the provider verdict and any Block in effect. Only a
live need covering the query's admission version appears as pending. A missing completion
appears as unavailable, even if Core has scheduled a future recheck. Results use Core's
monotonic process clock. A lookup that spans a Core restart retains its outcome with
unavailable duration. Edge and Core timings have independent origins.

## Pre-release database cutover

Core schema 21 stores the async lookup observations. The schema version is checked at startup
even with capture disabled. For an existing schema-20 test installation, retain its data
directory, initialize a fresh directory with the new binary, and restore a configuration
export. Rolling back requires the schema-20 binary and its matching data directory. A
configuration export excludes pending lookups and timing history.

## Cost and default

Capture defaults off. Edge queues the query and answer at reply production. The listener keeps
only a timestamp, query sequence and timing handle until delivery. It then sends a short
`delivery` record with its own sequence and the query's timestamp and boot. Core updates
the retained trace in that query's partition after rechecking the Edge key at commit.
Core acknowledges durable primary records independently of delivery updates. One background
worker accepts up to four waiting batches, keeps the four newest partition hours per batch,
and yields to queued log work between groups of 128 markers. A matching update waits at
most 5 ms to acquire the Core key-check lock. Unmatched markers skip that lock. Core counts
observations dropped under pressure. A Core restart can also discard queued markers.
The retained query remains usable in either case.

Delivery observations have their own bounded memory allowance and yield to query records
under disk pressure. The following x86-64 measurements cover a single in-process worker and
warm ready paths. The edge benchmark uses a release build, reusable reply buffers, a counting
allocator and the median of three 1,000-query batches. Admitted cases include serialization and
enqueue. Throughput is the reciprocal of serial service time.

(Query log `none`, which kept no queries, was removed later: #2321.)

| Query log | Path | Allocations off / on | µs per query off / on | Thousand queries/s off / on |
| --- | --- | ---: | ---: | ---: |
| none | cache hit | 0 / 0 | 1.36 / 1.37 | 736 / 733 |
| none | block | 0 / 0 | 1.65 / 1.66 | 607 / 601 |
| blocked and problems | excluded cache hit | 0 / 0 | 1.37 / 1.73 | 732 / 579 |
| blocked and problems | block | 26 / 28 | 3.15 / 3.61 | 318 / 277 |
| all | cache hit | 28 / 31 | 2.86 / 3.72 | 349 / 269 |
| all | block | 26 / 28 | 3.12 / 3.65 | 320 / 274 |

A separate core test posts 1,000 synthetic queries with varying offsets and upstream IDs to a
fresh SQLite partition. Each traced query has seven spans covering admission, filtering, a cache
miss, resolution, one upstream attempt, response checks and reply construction. The test measures
a fast gzip body, loopback ingestion through the ACK, and the allocated SQLite pages including indexes. Sizes
exclude transport headers, the WAL and filesystem overhead. Core times below use a debug build
and describe this fixture only.

| Per batch | Capture off | Capture on |
| --- | ---: | ---: |
| JSONL bytes | 460,804 | 1,152,363 |
| Gzip bytes | 14,618 | 58,791 |
| SQLite partition bytes | 417,792 | 1,253,376 |
| Gzip time | 0.23 ms | 0.63 ms |
| POST through ACK | 41.4 ms | 79.8 ms |

The listener adds one short completion record per retained network query with capture enabled.
In a separate debug run, 1,000 such records added 150,720 bytes of JSONL and 18,234 bytes of
gzip data. The batch was acknowledged in 4.8 ms, and all markers were stored 13.8 ms after
the POST began. The updates fit the existing 1,253,376 bytes of allocated partition pages. The pipeline allocation figures above exclude the listener's
completion handle and serialization of this second record.

Reproduce with the following commands.

```sh
cargo test --release -p picket-edge --test alloc waterfall_capture_cost -- --ignored --nocapture
cargo test -p picket-core --test integration waterfall_batch_cost -- --ignored --nocapture
```

The inline recorder increased the x86-64 UDP query future from 7,680 to 8,552 bytes, including
when capture is off. The existing per-query limit is 16 KiB. On the native ARM64 CI runner,
excluded cache hits used zero allocations with capture off and on. A fully logged cache hit
used 28 allocations with capture off and 31 with it on. The unoptimized CI build measured
51.3 and 75.3 µs per fully logged hit, respectively. Production gateway
measurements, including ARM, are still needed before enabling capture by default. Edge-level
opt-in permits bounded diagnostic periods while retaining the results after capture ends.
The measurements above do not establish a need for a separate live capture mode.
