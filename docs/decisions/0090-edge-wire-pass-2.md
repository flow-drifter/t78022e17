# 0090 — Edge wire pass 2

Status: built (#155, #156, #157, and two follow-ups from #130).

## Scope

- **#155**: serve UDP queries with less overhead, and stay as responsive.
- **#156**: stop decoding the reply a second time to learn each address's TTL for the firewall.
  This has to keep working with #133's confirm-before-answer (0050).
- **#157**: keep useful TLS refusal reports with less TLS code of the edge's own.
- **#130 follow-ups** (comment 7254289618):
  - A deleted edge's `edge_tls_version_refused` alerts resolve.
  - A clean stop reports the `unlogged` count even when no device has pending counts.
- **Host-IP mappings**: the pipeline and picket-wire decide as
  `picket_rules::matcher::host_mapping_rewrites` does, and a test pins that.

Out of scope, and unchanged: the verdict-set wire format, the bundle and cold-page formats (#153),
new firewall backends, and policy-based early grant revocation (#134).

## How it was measured

Each issue's claims were checked against the code before changing it. What the code did is
under each heading.

**Builds.**

- *Before*: the edge and picket-wire sources at `5b1e15a`, with this pass's measurement tests.
  The tests are adapted only where they name the new tuning knob.
- *After*: this branch.

Both are built with `cargo test --release -p picket-edge --test udp_listener --test alloc
--no-run`. That is the release profile with debug info, so callgrind can name functions. The
binaries are copied aside so that both builds run in turn on the same machine.

**Machine.** A container with 4 vCPUs, shared with other work and loaded by it. Only counts
repeat exactly. Times are the median of several rounds, with the range beside it, and before
and after runs were interleaved. The edge runs in process on a tokio runtime with 2 workers,
with its `dns` listener on loopback. Its 2 UDP sockets are `SO_REUSEPORT` (one per worker, at
most 4). Clients run on plain threads with sockets of their own. The edge's CPU is the
process's CPU time (`/proc/self/task/*/schedstat`) less the client threads' own.

**Counts** (identical on every run, or nearly so):

- **Allocation operations** (allocations plus reallocations), counted by a `stats_alloc` global
  allocator:
  - `tests/udp_listener.rs`: the whole listener path, decode to send. Closed loop with one query
    in flight, the least of 7 batches of 2,000. It runs in the normal suite as a ceiling. The
    count is process-wide, so the test edge sets its tunable background work (the log shipper's
    1 s tick, the watchdog's test query every 5 s) to once an hour. What is left allocates at
    most every 5 to 10 s (the memory monitor, temporary-allow expiry), and the least of the
    batches leaves it out. The throughput bench also reports the count under floods.
  - `tests/alloc.rs`: the pipeline alone.
- **Instructions**: `valgrind --tool=callgrind --separate-threads=yes` on
  `queries_for_a_syscall_count`, 20,000 closed-loop cache hits. The total is summed over the
  edge's worker threads and divided by 20,000.
  For the firewall step: `--dump-before=alloc::set_hook` on `the_time_the_firewall_step_takes`.
  Each round lands in a dump of its own: 100,000 answers with the hook, then 100,000 without.
- **System calls**: `strace -f -c` on the same 20,000 queries.
- **Passes over the reply**: from the code.

**Times**:

- `cpu_and_wall_time_per_100k_cache_hits`: 9 rounds after a warm-up round, in four shapes:
  - 1 client and 4 clients, each with one query in flight;
  - one client with 32 in flight, all on one socket;
  - 4 clients with 8 in flight each.
- `cache_hit_latency_beside_slow_queries`: a closed-loop client's cache hits while another
  client keeps about 80 slow queries in flight (the upstream answers after 20 ms). 5 rounds of
  20,000 hits, then the same hits alone.
- `slow_query_latency_beside_a_hit_flood`: 1,000 slow queries per round, one per millisecond,
  while another client floods cache hits with 32 in flight. 5 rounds, then the same queries
  alone.
- `the_time_the_firewall_step_takes`: per fixture, the least of 9 rounds of 100,000 answers with
  a hook that accepts every answer, less the least without one.

How to run them:

```sh
cargo test --release -p picket-edge --test udp_listener -- --ignored --nocapture --test-threads 1
PICKET_INLINE_RUNS=0,1,2,4,8 cargo test --release -p picket-edge --test udp_listener -- \
  --ignored --nocapture --test-threads 1 cpu_and_wall_time_per_100k_cache_hits
cargo test --release -p picket-edge --test alloc -- --ignored --nocapture
strace -f -c <udp_listener binary> --ignored --test-threads 1 queries_for_a_syscall_count
valgrind --tool=callgrind --separate-threads=yes <udp_listener binary> --ignored \
  --test-threads 1 queries_for_a_syscall_count
valgrind --tool=callgrind --dump-before=alloc::set_hook <alloc binary> --ignored \
  --test-threads 1 the_time_the_firewall_step_takes
```

`tools/workload` was not run for this pass: five standard repeats per build take about 40
minutes of a quiet machine, and this one is shared. The figures it should move are listed under
each issue.

## #155: the UDP listener

**What the code did.** The issue is right. For every datagram, cache hits and blocks included,
the receive loop:

- took two buffers from the socket's shared, mutex-guarded `BufPool` (one for the query, one for
  the reply) and copied the datagram in;
- cloned five `Arc`s;
- spawned a task.

That cost 2.000 allocation operations per query through the listener in a debug build, and 1.0 in
a release build. After a burst the pool kept
up to 512 buffers of 4 KiB per socket. Every reply went out through a 2 s `timeout` around
`async_io`. `tests/alloc.rs` counted only the pipeline, so none of this was measured.

**What changed.**

- **Ready queries are served on the receive loop.** Each admitted datagram becomes one query
  future (`query`: the pipeline, then the send). The loop polls it once, where it is.
  - A query that finishes in that poll costs no task and no allocation: a cache hit, a block, a
    local answer, a reply the socket takes at once. Its future lives in a heap slot that the loop
    writes the next query into (`Pin::set`). The query and reply buffers come back for the next
    datagram too, kept only up to 4 KiB.
  - A query that has to wait moves into a task of its own, slot and all: an upstream, a cold
    page, a synchronous lookup, a firewall confirmation, a send buffer that is full. The future
    stays where it is in memory and resumes where it stopped. So no policy is evaluated twice
    and no request restarts. Its first poll in the task replaces the loop's waker with the
    task's, as the `Future` contract allows.
- **A backlog goes to tasks.** The loop counts the datagrams it has taken since its socket last
  ran dry. Past `udp_inline_run` (`INLINE_RUN`, 4) the socket has a backlog, and each further
  query is spawned at once with buffers of its own, so an idle worker can take it.
  - The count is a small type of its own (`Run`). Its unit test pins the default run, the reset
    when the socket runs dry, and the limits 0, 1, `u32::MAX - 1` and `u32::MAX`.
  - Each query spawned this way is counted (`ListenerManager::udp_backlog_queries`,
    process-local, not a heartbeat metric). `a_backlog_on_one_socket_is_answered_in_full`
    asserts the path ran: every query goes this way with a run of 0, and some but not all with
    the default run (each socket's first 4 datagrams are served inline).
  - Without this, a flood on one socket ran on the loop's worker only. The numbers below show
    what that cost.
  - The run starts above 1 because a closed-loop client sends its next query the moment its
    answer arrives, which can land before the loop looks at the socket again. With a run of 1, a
    debug build counted 0.1 to 0.2 allocation operations per closed-loop query, a few percent of
    them spawned.
  - On a loaded machine the loop can be held up past that moment again and again. Then up to
    one query in five of such a client goes to a task even under a run of 4: during the full test
    suite, block replies counted 0.54 operations per query.
  - So the suite's allocation check counts the inline path itself, with no run limit (still at
    most 0.01, and it held under six busy loops on four CPUs). The backlog path has its own test,
    `a_backlog_on_one_socket_is_answered_in_full`.
- **What is the same on every path:**
  - the per-socket in-flight limit (`udp_inflight`, 4096). The permit is a field of the query
    future and is released after the send or when the future is dropped;
  - the watchdog test query's own lane;
  - the source and interface checks;
  - the listener spec as it was when the datagram arrived;
  - replies leaving from the address the query was sent to.
- **The send** tries once. If the socket refuses, the query waits up to 2 s for room, always in a
  task: the loop never waits on a send.
- **The UDP `BufPool` is gone.** Stream listeners keep theirs.

**The coordinator's conditions.**

- **Panic containment.**
  - The pipeline still turns its own panics into one SERVFAIL.
  - The loop also wraps its poll in `catch_unwind`. On a panic it counts the panic as a
    panicked task would be counted (`note_panic`, shared with `serve_with`), drops the slot
    (inside `catch_unwind` too) and keeps receiving.
  - `a_panic_on_the_udp_ready_path_is_contained` injects a panic on the ready path, a firewall
    hook that panics on a cache hit. The pipeline's own catch takes it, inside the inline poll:
    the client gets SERVFAIL, `panics` is 1, and the loop answers the next datagram from the
    cache without an upstream query.
  - The loop's own catch is for a panic outside the pipeline's, such as one in the send.
    Nothing a test can reach panics there without a seam in production code, so it is covered by
    `poll_once`'s unit test (an injected panic comes back as `Inline::Panicked` with its
    message), not end to end.
- **The same context inline as spawned.** Both paths run the same future, so nothing differs
  between them:
  - Neither the old spawned task nor anything on the DNS path uses a tracing span or task-locals.
  - The in-flight permit travels inside the future.
  - The UDP listener has no in-flight gauge beyond that semaphore.
- **The watchdog.** The liveness stamp is still taken in the `select!` tick branch, when the loop
  is back between batches. Inline time per batch is bounded:
  - A batch is one receive: one datagram, or at most 64 segments of one GRO buffer.
  - Each datagram gets exactly one poll. Everything that can wait (upstream, cold read,
    synchronous lookup, firewall, send) returns `Pending` and moves to a task.
  - Each datagram spends a unit of tokio's cooperative budget, so after 128 datagrams the loop
    yields its worker as a stream of spawned tasks would.
  - A poll that never returns is a stuck loop, and the stale stamp reports it as one, which is
    what the watchdog is for.
- **Fairness**: the tables below.
- **The slot's size.** `size_of` of the query future is 7,680 bytes, in a release build and a
  debug build alike. `the_query_slot_size` holds it to at most 16 KiB.

**Burst residency.**

- Before, after a burst: up to 512 × 4 KiB = 2 MiB of spare buffers per socket, so up to 8 MiB
  with 4 sockets (one per worker, at most 4). Each query in flight held two 4 KiB buffers
  besides its task.
- After, per socket: one slot (the size above) and one buffer of each kind, at most 4 KiB each.
- A query in flight holds its future:
  - The first query of a run brings the loop's spare buffers.
  - A backlog query has a query buffer of the datagram's size and a reply buffer of at least
    512 bytes, sized to the reply.
  - Nothing is kept once the burst is over.

**Numbers: counts.** Closed loop: one client, one cache hit in flight.

| | before | after |
|---|---:|---:|
| Allocation operations per query, debug build (the suite's check, inline path), cache hit / block reply | 2.000 / 2.000 | 0.000 / 0.000 |
| Allocation operations per query, release build (throughput bench) | 1.001–1.003 | 0.001–0.004 |
| Instructions per query, edge worker threads (callgrind) | 36,150 | 24,510 (−32%) |
| — with every query served on the loop (`PICKET_INLINE_RUNS=4294967295`) | | 26,379 (−27%) |
| — with every query in a task (`PICKET_INLINE_RUNS=0`) | | 34,725 (−4%) |
| System calls per query (`strace -f -c`): `recvmmsg` (of them `EAGAIN`) | 2.00 (1.00) | 1.98 (0.98) |
| — `epoll_wait` | 2.01 | 1.00 |
| — `sendmsg` | 1.00 | 1.00 |
| — `futex` | 0.005 | 0.005 |

Notes on the counts:

- Of the 36,150 instructions before, the pipeline (`serve_with`) took 18,640. The listener, the
  task and the scheduler took the other 17,510; with every query on the loop they take about
  7,700.
- Valgrind runs one thread at a time, so the client's next query is always waiting when the loop
  looks again. Under the default run, one query in five goes to a task (3,987 of 20,000), which
  is why the default count differs from the all-inline one.
- The second `epoll_wait` per query went with the task: run 0 has it again (2.01 per query).
- `memcpy` is 17% of what is left on the inline path (about 4,500 instructions). It is spread over
  many callers; moving the query future into its slot is about 750 of it.

**Numbers: throughput.** Release build, 2 workers, 100,000 cache hits per round. Each cell is the
median of 9 rounds, with the range. Both builds were run twice, interleaved.

| Edge CPU, ms per 100k | before (run 1) | before (run 2) | after (run 1) | after (run 2) |
|---|---|---|---|---|
| 1 client, 1 in flight | 1,106 (1,022–1,157) | 1,103 (1,049–1,226) | 961 (878–1,021) | 965 (852–1,003) |
| 4 clients, 1 in flight each | 1,594 (1,512–1,735) | 1,665 (1,541–1,741) | 1,435 (1,139–1,608) | 1,550 (1,278–1,703) |
| 1 client, 32 in flight (one socket) | 1,391 (1,315–1,514) | 1,517 (1,230–1,637) | 1,525 (1,405–1,726) | 1,429 (1,187–1,532) |
| 4 clients, 8 in flight each | 1,169 (1,085–1,420) | 1,131 (1,000–1,313) | 1,081 (1,001–1,507) | 1,206 (817–1,474) |

| Wall time, ms per 100k | before (run 1) | before (run 2) | after (run 1) | after (run 2) |
|---|---|---|---|---|
| 1 client, 1 in flight | 4,012 (3,868–4,189) | 4,217 (3,966–4,346) | 3,922 (3,830–4,117) | 3,823 (3,681–3,997) |
| 4 clients, 1 in flight each | 1,331 (1,238–1,395) | 1,383 (1,307–1,578) | 1,482 (1,094–1,744) | 1,511 (1,076–1,933) |
| 1 client, 32 in flight (one socket) | 907 (864–969) | 1,004 (849–1,077) | 1,097 (1,019–1,207) | 1,036 (931–1,095) |
| 4 clients, 8 in flight each | 853 (806–992) | 845 (772–973) | 851 (773–1,199) | 934 (705–1,156) |

| Allocation operations per query | before | after |
|---|---:|---:|
| 1 client, 1 in flight | 1.00 | 0.002 |
| 4 clients, 1 in flight each | 1.00 | 0.87–0.89 |
| 1 client, 32 in flight (one socket) | 1.00 | 2.67 |
| 4 clients, 8 in flight each | 1.00 | 2.37–2.41 |

What the throughput numbers say:

- **One client, one query in flight**: 13% less edge CPU per query, and the wall time is a little
  lower.
- **Four clients, one query each**: 7–10% less CPU. The wall time is about 10% higher in both
  runs, although the ranges overlap widely.
  - This is the multi-client case the coordinator asked about. Two sockets' worth of interleaved
    clients are served on their loops' workers, and a run of more than 4 goes to a task.
  - Shorter runs were no better within the noise: 1,437 ms with a run of 1, 1,403 ms with 2,
    and 1,387 ms with a task per query (the sweep below).
- **Floods**: CPU and wall time are within the noise of the old design, run to run.
- **Allocations under floods**: the queries that go to tasks allocate their task, query buffer
  and reply buffer (3 operations; run 0 counts 3.00). The old pool reused 4 KiB buffers and
  allocated only the task.
  - That is the price of keeping no pool. It shows in no CPU or wall figure here.
  - Bringing back a small bounded free list for the backlog path would remove it, at up to
    `n` × 4 KiB per socket kept after a burst.

**Without the backlog hand-off.** The first version served every ready query on the loop, which
is run ∞ in the sweep below.

- One client flooding one socket took 2,214 ms (2,049–2,302) per 100k against 907–1,004 before.
  The flood was pinned to the loop's worker while the other worker idled.
- Four clients with 8 in flight each took 1,316 ms (591–2,243): the two loops sometimes shared a
  worker.
- Hence the hand-off.

The sweep below is one build, with `PICKET_INLINE_RUNS=0,1,2,4,8,4294967295`. Each cell is edge
CPU / wall, the median in ms per 100k, then allocation operations per query.

| run | 1 client, 1 in flight | 4 clients, 1 each | 1 client, 32 (one socket) | 4 clients, 8 each |
|---|---|---|---|---|
| 0 (a task per query) | 1,044 / 3,935; 3.00 | 1,640 / 1,387; 3.00 | 1,478 / 1,012; 3.00 | 1,238 / 907; 3.00 |
| 1 | 874 / 3,770; 0.008 | 1,584 / 1,437; 1.58 | 1,445 / 1,005; 2.91 | 1,200 / 875; 2.82 |
| 2 | 920 / 3,756; 0.002 | 1,538 / 1,403; 1.27 | 1,435 / 1,028; 2.82 | 1,230 / 906; 2.66 |
| **4 (default)** | 961 / 3,922; 0.002 | 1,435 / 1,482; 0.87 | 1,525 / 1,097; 2.67 | 1,081 / 851; 2.37 |
| 8 | 917 / 3,874; 0.002 | 1,386 / 1,462; 0.57 | 1,326 / 1,042; 2.43 | 1,165 / 890; 2.05 |
| ∞ (every ready query on the loop) | 935 / 3,775; 0.001 | 1,334 / 1,572; 0.002 | 1,411 / 2,214; 0.001 | 1,080 / 1,316; 0.002 |

**Choosing the run.** Between 1 and 8 the differences are within the noise.

- 4 was kept so that a closed-loop client on an idle machine doesn't read as a backlog, in a
  debug build too.
- With a run of 1, a debug build counted 0.10 operations per closed-loop cache hit, against
  0.000 with a run of 4.

**Numbers: latency.** Each cell is the median of 5 rounds' percentiles, in µs, with the range.
Both builds were measured twice: in this pass's interleaved runs (*before* and *after*), and in
an earlier pair of builds, the second of which served every ready query on the loop (*before′*
and *after′*).

| Cache hits beside ~80 slow queries | p50 | p99 | p99.9 |
|---|---|---|---|
| before | 45 (41–45) | 170 (162–186) | 381 (312–427) |
| after | 42 (39–44) | 148 (131–164) | 305 (262–542) |
| after, every query in a task (run 0) | 44 (43–46) | 146 (140–162) | 356 (277–424) |
| before′ | 45 (44–47) | 153 (142–159) | 366 (272–580) |
| after′ (every ready query on the loop) | 42 (41–43) | 140 (121–158) | 280 (253–379) |

| Cache hits alone | p50 | p99 | p99.9 |
|---|---|---|---|
| before | 37 (37–39) | 83 (74–98) | 266 (215–310) |
| after | 35 (33–36) | 86 (74–94) | 253 (215–339) |
| before′ | 35 (33–38) | 72 (63–113) | 210 (179–357) |
| after′ | 35 (31–37) | 70 (64–73) | 207 (138–272) |

| Slow queries (20 ms upstream) beside a cache-hit flood, 32 in flight | p50 | p99 | p99.9 |
|---|---|---|---|
| before | 21,799 (21,713–21,900) | 23,079 (23,026–25,807) | 23,693 (23,322–27,709) |
| after | 21,598 (21,497–21,660) | 23,125 (22,905–28,031) | 24,952 (24,068–36,206) |
| after, every query in a task (run 0) | 21,834 (21,704–21,950) | 24,773 (22,915–38,608) | 32,810 (24,110–42,765) |
| before′ | 21,802 (21,708–21,820) | 23,274 (23,053–23,996) | 24,794 (23,981–28,991) |
| after′ (every ready query on the loop) | 21,916 (21,167–21,933) | 24,335 (23,476–25,849) | 26,430 (25,433–29,681) |

| Slow queries alone | p50 | p99 | p99.9 |
|---|---|---|---|
| before | 21,365 (21,345–21,397) | 22,612 (21,999–22,668) | 24,209 (22,535–25,367) |
| after | 21,401 (21,383–21,445) | 22,998 (22,574–23,657) | 24,336 (23,521–25,948) |

What the latency numbers say:

- Cache hits beside slow queries are a little faster: the p99 is 13% lower in this pass's pair,
  and the p99.9 is lower in both pairs.
- Slow queries beside a flood keep their median and p99.
- Their p99.9 (the 999th of 1,000 queries) is 1.3 ms higher in the median round (+5%), and the
  ranges overlap. It is the noisiest figure here: the same build with a task per query read
  32.8 ms.

**Figures that should move.**

- Edge CPU per query at low and moderate load: `steady.edge.cpu_mean` in `tools/workload`, and
  edge CPU in production metrics.
- Edge RSS after bursts: `run.edge.hwm` and `<phase>.edge.rss_peak` (the pool is gone).
- Cache-hit latency (`steady.dns.p50`/`p99`): the same or lower.
- `saturate.dns.answered_qps` and `saturate.dns.p99` should stay within noise. Saturation is a
  backlog, served by tasks as before.
- `panics` counts a panic on the ready path as it counted one in a task.

## #156: firewall TTLs without decoding the reply again

**What the code did.** The issue is right.

- For an answer whose addresses go to the firewall, the pipeline wrote the reply, then decoded
  it again with hickory: every question and answer record, and SVCB parameters for hints. It
  did this only to find each address's TTL as served.
- The check that built the cache entry had parsed those TTLs and dropped them. `AnswerAddr`
  kept the address and its source.

**What changed.**

- `AnswerAddr` keeps its record's header TTL as received. That is the TTL the encoded copies
  hold for the record.
- `ServeParams::served_ttl` applies the rule that `serve_hit` and `write_cname_rewrite` apply
  to those copies: aged and clamped by `ttl.min`/`ttl.max`, or `stale_ttl` for a stale serve.
- `served_addrs` maps the facts through that rule. Records rewrites, CNAME rewrites and host
  mappings already knew the TTL they wrote and pass it in.
- What is unchanged:
  - A TC reply or no reply gives the firewall no addresses.
  - A duplicate address takes its longest TTL.
  - The per-address TTL is still the one the device was given, so firewall expiry still follows
    the answer actually served.

Hickory still does all parsing and encoding.

**Kept the same, and how that is pinned.**

- picket-wire `served_ttls_from_the_facts_match_the_reply`: for upstream answers aged across
  `ttl.min`/`ttl.max`, stale serves, CNAME chains, duplicate addresses and HTTPS/SVCB hints, the
  facts' TTLs equal the TTLs in the written reply, record by record.
- The differential tests now also compare those served TTLs. That makes them stricter.

**#133 (0050) and #134.**

- Confirm-before-answer is untouched. The firewall request carries the same addresses and
  client TTLs, the reply is still written before the step, and a refusal still replaces it with
  SERVFAIL.
- 0050's option C noted that TTLs were "read back" from the replies. They are now computed, but
  C would still have to rewrite the four reply sites, so its assessment stands.
- Expiry is still TTL plus grace (#134 stays closed).

**Memory.**

- An address in the facts takes 24 bytes instead of 18.
- The facts' address list is now sized exactly. A one- to three-address answer used to carry
  spare capacity for four, so typical cache entries get smaller.
- The https-hints answer check loses a reallocation (picket-wire budget 36 → 35).

**Numbers.** The answers come from cache, through the pipeline, with a hook that accepts every
address.

Instructions are per answer: callgrind, one round of 100,000 answers per dump.

| | before | after |
|---|---:|---:|
| Passes over the written reply for the firewall | 1 (a full hickory decode) | 0 |
| Allocation operations in the firewall step (`tests/alloc.rs`, both fixtures) | 3 | 1 (the hook call's boxed future) |
| Instructions, CNAME chain to two addresses (`fw.example.com` A): with the step / without | 44,191 / 35,764 | 36,469 / 35,891 |
| — the step | **8,427** | **578** |
| Instructions, HTTPS with address hints (`fwh.example.com` HTTPS): with the step / without | 26,598 / 23,435 | 24,112 / 23,534 |
| — the step | **3,163** | **578** |
| Time for the step, `fw.example.com` A (5 runs: median, range) | 651 ns (494–836) | 75 ns (0–511) |
| Time for the step, `fwh.example.com` HTTPS (5 runs: median, range) | 309 ns (202–516) | 111 ns (87–564) |

The time is the least of 9 rounds with the step, less the least of 9 rounds without it; 0 means
the difference was below the noise. Times on this machine are noisy, and the instruction counts
are the measure to trust.

What is left of the step is the request itself: building it and calling the hook. Without a
hook, an answer costs about 100 instructions more than before (+0.4%). A function-by-function
diff shows lookups moving between inlined and out-of-line code from one build to the other
(device-limiter map lookups, prefix-map lookups), with no one function to blame.

**Figures that should move.**

- `fw_ack_late` and the firewall counters: no change. The same requests go to the helper.
- Edge CPU per answer on edges whose firewall enforces: down, by the step's share.
- `tools/workload` doesn't reach this path: its profile has `firewall.add_entries` off and runs
  no helper (0050 "Cost").

## #157: TLS refusal diagnostics

**What the code did.** The issue is right.

- Every TLS connection's handshake bytes were copied, up to 4 KiB per handshaking connection.
- When rustls refused a hello for its version, the edge parsed the copy with a ClientHello
  parser of its own (377 lines, a fuzz target, 25 corpus seeds) to find the highest version
  offered and the SNI.
- rustls had already decided the refusal. Its error says why, and its `ClientHello` gives the
  SNI whenever it read one.
- A hello without `signature_algorithms` (which rustls refuses before it looks at versions) was
  reported with the version the parser read. That was presented as a confirmed old TLS version.

**What changed.** The edge reports what rustls says. The parser, its fuzz target and corpus, and
the handshake copy are gone.

| rustls's refusal | `tls_offered` | SNI |
|---|---|---|
| `SupportedVersionsExtensionRequired` (no `supported_versions`, legacy TLS 1.2) | `tls12` | from rustls |
| `Tls12NotOffered` (no `supported_versions`, older legacy version) | `tls11_or_older` | from rustls |
| `Tls12NotOfferedOrEnabled` (`supported_versions` without TLS 1.3) | `no_tls13` | from rustls |
| `SignatureAlgorithmsExtensionRequired` | `no_signature_algorithms` (new) | none: rustls reads it, but hands over only the error |

The UI says what each reason means. `no_signature_algorithms` reads as "a handshake without
signature algorithms", with a hint that claims no version: such handshakes are what TLS 1.1 and
older clients send. Its server name reads "Not reported for this refusal", never "none sent".
Core's alert title follows the reason (`tls_refusal_title`):

- a version refusal: "… offers no TLS 1.3, so listener … refuses it";
- `no_signature_algorithms`: "… sends no TLS signature algorithms, so listener … refuses its
  handshake";
- a reason core doesn't know, or none: "listener … refuses the TLS handshake of …".

The alert kind is now "Client refused for its TLS handshake", and the attention list's effect no
longer says the device lacks TLS 1.3.

**Hellos that offer TLS 1.3 without `signature_algorithms`.** The old parser found TLS 1.3 in
such a hello and reported nothing. They are now reported as `no_signature_algorithms` and raise
the alert. RFC 8446 §9.2 lets a TLS 1.3 hello that offers only a PSK leave the extension out.
The decision is to report them, with the wording above, because each one meets the bar of
"rustls really refused it for that reason, and the refusal is useful to an operator":

- rustls 0.23 refuses every hello without `signature_algorithms`
  (`PeerIncompatible::SignatureAlgorithmsExtensionRequired`), before it looks at versions or a
  PSK. So the reason reported is the reason the handshake failed.
- Such a hello works only with a server that accepts an external PSK. Picket's listeners
  configure none, and rustls refuses the hello whatever it carries. A resuming client can't rely
  on its PSK either, since a server that declines it needs the extension to authenticate with a
  certificate, so mainstream TLS stacks always send it. A device that sends such a hello never
  gets an answer over DoT or DoH from this listener, and the operator's remedy is the same as
  for an old client: update it, or point it at plain DNS.
- Telling these hellos apart would need the edge's own ClientHello parser, which this pass
  removed (rustls hands over no `ClientHello` for this refusal).
- So the title and the UI claim no version for this reason, and no server name.

**What is coarser, and why that is acceptable.**

- A `supported_versions` list without TLS 1.3 no longer says which older version it listed
  (TLS 1.2 or older). The action is the same either way: the client needs TLS 1.3, or a plain
  DNS listener.
- An old client that sends no `signature_algorithms` no longer has its SNI reported (the alert
  says it is not reported, not that none was sent), but the device, MAC, listener and transport
  still identify it.

**What is unchanged.**

- TLS 1.3 enforcement and the handshake deadline.
- The device and MAC attribution, the listener and transport.
- The per-device refusal aggregation and its bounds.
- Counts never lost when the table is full.

**Maintenance.**

- 624 lines removed, 319 added, tests and UI included.
- One fuzz target and 25 seeds fewer.
- `handshake::accept` returns `TlsStream<IO>` directly.

**Memory.** Up to 4 KiB less per handshaking DoT/DoH connection.

## #130 follow-ups: TLS refusals across shutdown and deleted edges

**Clean shutdown.**

- `TlsRefusals::drain` attached the `unlogged` count (refusals the full table couldn't attribute)
  only to devices that had pending counts. With none, the count stayed in memory and was lost
  at exit.
- `drain` now returns what is left, and a clean stop logs it as a `tls_refusals_unlogged` edge
  event, `{"unlogged": n}`, which names no device.
- Core stores the event on the edge's page and adds it to `tls_refused_unlogged`. It raises no
  alert. The UI labels the event.
- Tests:
  - edge: `a_clean_stop_reports_the_unlogged_count_without_a_pending_pair`;
  - core: `unlogged_tls_refusals_from_a_clean_stop_are_counted_without_an_alert`.

**Deleted edges.**

- The quiet-day rule only iterates configured edges, but `resolve_deleted_edges` already
  resolves a deleted edge's open `edge_tls_version_refused` alerts. It covers every kind that
  core resolves itself, and records `{"edge_deleted": true}`. So the claim didn't hold, and no
  code change was needed.
- A regression test pins it: `a_deleted_edges_tls_refusal_alerts_resolve_and_keep_their_history`.
  - Each device's alert resolves and keeps its history (raised, then resolved with
    `edge_deleted`), its Warning severity and its edge/device grouping.
  - A live edge's alert still waits for the 24-hour quiet rule.

## Host-IP mappings

**What the code did.** Whether a host-IP mapping answers with its addresses (a rewrite) or as a
block was decided three times, by separate code that happened to agree:

- by `picket_rules::matcher::host_mapping_rewrites`, core's attribution self-check;
- by the edge pipeline, for the TTL;
- by picket-wire's `write_host_mapping`, for the reply.

**What changed.**

- The pipeline decides once, with `host_mapping_rewrites`.
- A mapping that rewrites is written by picket-wire's new `write_mapped`: the mapped addresses
  of the question's family, NOERROR, no EDE.
- Any other mapping answer goes through `bundle_block`, like every blocking rule. So a mapping
  block now has the cold-block metric and the log's block preview, which other blocks already
  had.
- picket-wire keeps no policy decision of its own here, and needs no picket-rules dependency.
  That is why the brief's "picket-wire agrees" is met by picket-wire no longer deciding.

**The test.** `host_mappings_answer_as_core_attributes_them` checks the decision end to end
against `host_mapping_rewrites`:

- IPv4, IPv6, both, and IPv4-mapped mappings;
- A, AAAA, MX and HTTPS questions;
- under `null_ip`, `nxdomain` and `custom_ip`.

## Follow-ups seen, not done

Callgrind on the inline path gives about 26,400 instructions per cache hit. The places that stand
out:

- **`memcpy`**: 17%, about 4,500 instructions, from many callers:
  - building name views for bundle lookups, about 1,000;
  - moving the 7,680-byte query future into its slot, about 750;
  - the filter ladder, about 650.

  Smaller futures and fewer by-value copies of large structs would cut it.
- **SipHash.** About 8% (2,200 instructions) goes to std `RandomState` hashing of per-query map
  keys: device keys in `DeviceLimiter`, and `&str` keys.
- **`check_query`**: about 2,460 instructions, of which `QName::from_hickory` is 940.
- **`DeviceLimiter::admit`**: about 1,880 instructions.

Other follow-ups:

- A bounded free list for the UDP backlog path, if flood-time allocations matter more than the
  memory a burst leaves behind (#155 above).
- `tools/workload` repeats on a quiet machine, for the figures listed under each issue.
