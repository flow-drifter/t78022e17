# 0004: Core tests drive time through `Clock` and wait on completion signals

Issue: #158 (phase 1; the broad reorganisation of the tests is #162).

## Context

Core's integration tests start a whole core and infer completion from polling or quiet periods.
`settled()` called core idle after two idle readings taken 200 ms apart. `bundles::wait` polled
every 100 ms. Anything due minutes later could not be tested in reasonable time. For example,
the retry of a failed build `RETRY_AFTER` (5 min) later had no test.

Core's time reads were spread over `jiff::Timestamp::now()`, `crate::util::now_ts()`,
`tokio::time::Instant::now()`, `tokio::time::interval` and `sleep`. `AppState.clock` held only
the "is the wall clock synchronised" flag. The lookups have their own wall clock with a test
offset (`lookups::clients::WallClock`), but it covers only the wall clock and only lookups.

## Options

1. **tokio's paused time** (`start_paused`, `time::advance`) for whole-core tests. It moves every
   tokio timer at once. But a paused runtime advances by itself whenever it is idle, and core
   relies on `spawn_blocking` (SQLite) and real I/O. A test would see 10 s debounces and 30 s
   intervals fire while it waited on a database read. It also needs the current-thread runtime,
   which many core tests can't use.
2. **A time trait threaded through every subsystem** (`Arc<dyn TimeSource>` in each
   constructor). It is the most complete, but it touches nearly every module at once and
   conflicts with every stream working in parallel.
3. **A manual time source behind the existing `Clock`.** `Clock` gains `now()`, `now_ts()`,
   `instant()` and `sleep_until()`. These read the system unless the core was started with a
   `ManualTime` (`StartOptions::time`). Paths move over one at a time, each reading both its
   deadlines and "now" through the clock.

For completion: polling with a quiet period (today), or explicit signals that the subsystems
publish and tests wait on.

## Decision

Option 3, and explicit signals.

- **`ManualTime`** (`apps/picket-core/src/clock.rs`) holds a monotonic and a wall offset in a
  `watch` channel. `advance(d)` moves both and wakes every `sleep_until` whose deadline it
  reaches. `step_wall(d)` moves only the wall clock, as an NTP step does. Clones share one time.
  Without a `ManualTime`, `Clock` reads the system as before. The synchronisation flag is
  unchanged.
- **First paths on the clock: the compiler.** The failure retry deadline and the sweep that
  fires it (now a `sleep_until` loop; it still sweeps at once, then 30 s after each sweep). Also
  the times a build stamps (`built_at`, head and delta times unless a test fixed one), the
  failure time (taken inside the write that records it), and every tier decision: the check in
  the start and configuration re-derivation, the split a build applies, the release of reported
  proposals and the dry runs. One time source for all of them, so a re-derivation and the build
  it requests agree on whether a proposal still waits.
- **Signals.**
  - `HeavyLane::activity()` is a `watch` counter, bumped with every change to the lane's stats
    (queued, coalesced, picked, requeued, ended, closed).
  - `Compiler::activity()` is bumped on a request, a build's start and end, a scheduled retry, and
    a configuration generation acted on.
  - `Compiler::config_seen()` is the configuration generation whose bundle definitions the
    compiler has acted on. The two other subscribers that react to a commit in their own task
    and set off work `settled` waits for keep the same mark (`config::Seen`, a `watch`):
    `Feeds::config_seen()` once the feed set is reloaded (feed runs queued) and
    `edges::Runtime::config_seen` once the key registry is refreshed and every config marked
    for a render. `idle` requires all three to have reached the current generation.
  - `Compiler::events()` is a broadcast of `BuildEvent` (`Built { head, published }`,
    `Failed { error }`, `Restarted`, `Retired`, `UpToDate`). Each is sent after the result is
    in core.db and what it sets off directly has run. A build job that finds another build of
    its bundle running sends none: that build announces its own end, and its end resubmits the
    requests merged meanwhile.
  - `Compiler::pending()` is a snapshot for failure messages, with retry deadlines.
  - `Feeds::activity()` is a `watch` counter, bumped whenever a manual feed starts, finishes, or
    hands off follow-up work. `Feeds::manual_busy()` / `Feeds::busy_manual_feeds()` report whether
    any manual feed still has an in-flight run, queued save, purge, or follow-up handoff (bridging
    the gap between `trigger_manual` / `release` / `purge_done` and the heavy lane), and `is_idle`
    requires `!s.feeds.manual_busy()`.
  - `Publisher::activity()` and `Publisher::idle()` show whether an edge config waits for, or
    is in, a render. A build's publication renders configs 300 ms later, and `settled` waits for
    that render too.
- **Directly driven pending work.** `Dirty::flush()` hands the feeds' dirty bundles to the
  compiler at once instead of after their 10 s debounce. Before, `settled` returned while such
  a build was still waiting, and it then landed in the middle of the test. Now `settled` flushes
  the dirty set and waits for the resulting builds.
- **A controlled failure boundary.** `Compiler::fail_next_build(bundle, error)` fails the next
  build of the bundle right after it starts, through the same path as a real step error. It is
  compiled only with the crate's `testkit` feature, which the integration tests turn on through
  their dev-dependency, so the shipped binary can't inject a failure.
- **Test helpers** (`apps/picket-core/tests/common/wait.rs`, documented there and in
  `tests/common/mod.rs`):
  - `Signals::until` re-checks a condition after each change to any signal and panics after
    240 s (below nextest's 300 s termination limit so pending-work diagnostics print), naming the
    condition and what core had pending.
  - `idle` and `settled` replace the 200 ms double-check.
  - `bundles::settle` is event-driven.
  - `next_build` awaits a bundle's next `BuildEvent`.
  - `start_core_at` starts a core on a `ManualTime`.

## Consequences

- `tests/compiler/lifecycle.rs` tests publication, retirement, failure and retry, a wall-clock
  step, and requests merged during a build. Nothing in it sleeps; the 5 min retry takes no real
  time.
- Every caller of `settled`, `bundles::settle` and `bundles::build` now wakes on signals rather
  than 50–100 ms polls and a 200 ms quiet period.
- A condition given to `Signals::until` must change together with a build, a heavy job, a
  configuration commit or a subscriber's reaction to it, or it is never re-checked (the panic after 240 s names it). Other state,
  such as edge sessions or downloads, still uses `bundles::wait` (polling) or that component's
  own signal.
- With a `ManualTime`, only paths on the clock stand still. The feeds' 10 s dirty-set debounce,
  the heavy lane's aging, the edge publisher's debounce and periodic render, retention and the
  lookups' `WallClock` still run in real time. They move over when their tests need it: Wave 1
  streams call `state.clock.now()` / `instant()` / `sleep_until()` instead of the system time,
  and must move a path's deadlines and its "now" together.
- An advance past what an `Instant` holds stops `ManualTime` at a far-future instant (30
  years) instead of panicking.
- `settled` no longer waits a quiet 200 ms after idle. It waits for the edge publisher to be
  idle instead: nothing marked and no render running. The old quiet period was shorter than the
  publisher's 300 ms debounce, so it never covered that render.
- `Compiler::now()` takes the clock (`now(&state.clock)`).
- No core integration test sleeps for "done" or "nothing more happens" (#309). Only the
  bounded polling helpers in `tests/common/wait.rs` (`poll`, `poll_within`, `poll_blocking`,
  `Retry`) sleep. `scripts/check-core-test-sleeps.py` fails CI on any other direct sleep under
  `apps/picket-core/tests/`, including one reached through a `use`.

## Update (#366): every wall-clock read is on the clock

The wall-clock half of the migration is finished: core reads the time only through `Clock`, or
through `clock::host_now()` where no `Clock` reaches (the offline commands, `init`, and recovery,
whose operations outlive the core that runs them). `apps/picket-core/clippy.toml` bans
`jiff::Timestamp::now` elsewhere. Monotonic time isn't banned: `Clock::instant()` is for deadlines
a test must drive, and timeouts, debounces and periodic tasks may stay on tokio's clock.
