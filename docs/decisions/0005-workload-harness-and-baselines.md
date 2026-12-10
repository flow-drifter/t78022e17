# 0005: End-to-end performance is measured by a black-box harness with interleaved repeats

Issue: #165.

## Context

The rework needs to know whether it makes core and the edge faster or slower. That covers DNS
latency including the tail, throughput, CPU and memory, the delay from a feed change to active
policy, and resource peaks during updates. It must compare the pre-rework commit (4b93300)
against the current base, and later against each stream's result. The machine that makes the
baselines has 4 CPUs and is shared with other agents' builds and tests, so other processes'
load can't be avoided and has to be measured.

## Options

1. **In-process benchmarks** (criterion, or tests that time things): precise for one function,
   but they link one version of the crates. They can't compare 4b93300 with today across API
   changes, and they say nothing about two processes, a socket and a database together.
   `tools/storage-bench/` (#149) covered the storage layer this way until it was retired (#448);
   its results are in [storage-bench.md](../benchmarks/storage-bench.md).
2. **A black-box harness driving release binaries** through their command lines, core's UI API,
   `/metrics` and DNS. One build of the harness measures any commit that keeps those interfaces.
3. **External load tools** (dnsperf, flamethrower) plus scripts. They are good at load, but
   they don't configure picket, time a feed change through its stages, or sample /proc per
   phase, and they would add tools to install.

How to tell noise from change on a shared machine:

- one long run per build;
- repeated runs per build, back to back;
- repeated runs alternated between builds, with the spread reported and contention measured.

## Decision

Option 2: `tools/workload` (`picket-workload`), its own Cargo workspace with its own lock file,
never linking picket's crates. Option 3's strengths are built in, at small scale. The README
documents what it measures and where its boundaries are.

- **Scenario.** One core, one edge (three in the `fanout` profile), synthetic deterministic
  lists (splitmix64 from a seed, hashed into the results), manual feeds, and a local UDP
  upstream. It runs these phases:
  - control: the load generator against the harness's own responder, before core starts: the
    harness's floor, recorded beside every run;
  - import;
  - steady open-loop load: latency from the actual send, harness lag recorded separately, no
    coordinated omission. The generators run on plain threads (a sender sleeping to each
    query's schedule, a blocking receiver per socket), off the async runtime that polls the
    API, so a reply is stamped when `recv` returns it;
  - tls (`tls` profile): DoT and DoH clients with reconnects beside the UDP load, on
    listeners whose LAN-CA certificates the edge requests from core;
  - churn: each feed change timed through save, ingest, the feed→bundle debounce, heavy-lane
    wait and setup, build, commit, edge config publication and edge apply. From the debounce on, the
    stages are core's own timestamps (`built_at` and the build's `duration_ms`, its log lines
    "bundle build started" and "bundle built", each edge's delivery publication timestamp), so the
    commit and the publisher's 300 ms debounce no longer hide inside build or apply. With
    several edges, each edge's apply and core's CPU over the fan-out are recorded;
  - core restart under load;
  - closed-loop saturation;
  - log drain: waits for an edge heartbeat after the load, so the edge's own counts are final.
- **Resources.** `/proc` is sampled every 250 ms on a thread of its own: CPU, RSS, high-water
  mark and I/O for core, the edges and the harness, summed per pid so core's restart doesn't
  reset them, plus the whole machine's busy time. Other processes' CPU ("foreign CPU") flags
  any phase above 0.25 cores as contended.
- **Identity.** Every result records:
  - the binaries' file names, SHA-256 and version, the commit and the build command with
    flags;
  - the harness version and commit;
  - the input hashes, the profile and the mix;
  - the machine and cgroup limits.
- **Noise.** At least 3 runs per build, alternated build by build in ABBA order
  (`baseline.sh`), so a slow drift in machine load falls on every build alike and neither
  always runs first. `compare` calls a regression only when all hold:
  - each side has at least 3 runs;
  - the medians differ by more than max(5%, both spreads), except from a base of zero, where
    any non-zero value counts;
  - the ranges don't overlap.

  Timeouts count in the latency percentiles at the 2 s timeout. Each summary prints the
  smallest change it could detect per figure, and `compare` prints the chance that runs of one
  build separate completely (10% per figure at 3 against 3) and what that implies over all the
  figures.
- **Baselines.** The standard profile, 3 runs each of 4b93300 and 8559ef0 in ABBA order, built
  with the same toolchain and flags. Their conclusions are in
  [`docs/benchmarks/workload-baselines.md`](../benchmarks/workload-baselines.md); the raw runs are
  in git history at `15fde24e4ca3fa240399a6d4ca4b426e0e4cbd16`. Each commit was built from a `git archive` export, the two
  sharing one target directory so dependency builds were reused. The exports and the target
  were deleted after the binaries were copied out.

## Consequences

- Any stream can rerun `tools/workload/baseline.sh <base> <new>` and get a comparison that says
  which differences exceed the noise.
- The first baselines ran on a contended machine (the summaries list each contended phase).
  Their tails are upper bounds, and comparisons should be repeated on a quiet machine (5 runs a
  side) before a tail regression is acted on.
- The README's budgets are set from these baselines; those measured under contention are
  marked provisional until a quiet-machine rerun confirms them.
- Feed downloads, the firewall helper, real upstream delays, ARM hardware, learned scheduling
  and browser-list pruning are outside the scenario (README, Boundaries: each depends on
  hardware or another stream's work).
- Version 3 follows `manifest_published_at` for delivery after the channel split (0131), falling
  back to `config_published_at` only on older APIs without the manifest field. The legacy
  `config`/`apply` metric names still split publication from edge fetch, verify and activation.
  A current bundle-head-only update need not change its config. Both compared builds must run
  through the same harness version.
- Version 4 observes each delivery object's identity and timestamp before probing that edge's
  DNS answer, then requires exactly one matching-channel publication log event between commit
  and its answer, before the observation. Legacy config ids must match; current manifest logs
  lack an id, so multiple publications make attribution unavailable. It retains the evidence
  and any unavailable reason, and never reports a negative apply interval. Reading latest
  status only after all edges answered could otherwise attribute an earlier answer to a later
  publication. Fresh comparisons use version 4 on both sides.
- The harness depends on the UI API's shape (feed file saves, bundle status, edge status), on
  metric names, core's two build log lines and its edge config/manifest publication log lines. A change there needs a matching harness change and a `HARNESS` version bump,
  which keeps older results from being compared silently with newer ones.

The activation rework's workload checkpoint (`78649da` → `8f60b8a`) used harness v3 and remains
[provisional](../benchmarks/workload-baselines.md#activation-rework-78649da--8f60b8a-provisional)
because of the delivery-attribution flaw described above. The v4 rerun was dropped when #27 closed.
