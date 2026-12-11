# 0011 — Running the fuzz targets

Status: built (#159).

## Context

`fuzz/` holds 79 cargo-fuzz targets in eight workspaces (bundle, core, edge, helper, lookup,
rules, update, wire). CI only checked that they compiled, and only when `fuzz/**` changed. A
change to the code they fuzz (`crates/`, `apps/`) didn't select the job at all. No target was
ever executed, so CI never fed generated input through the decoders or ran the assertions the
targets encode. Five workspaces have a committed corpus (about 18 targets); bundle, helper and
update have none.

## Options

- **cargo-fuzz on nightly with AddressSanitizer** (the targets' documented way). This needs a
  second toolchain and a cargo-fuzz install. ASan adds little here: `unsafe_code` is forbidden in
  the workspace, and memory errors in dependencies' unsafe code are out of scope for these
  harnesses.
- **OSS-Fuzz or ClusterFuzzLite.** OSS-Fuzz needs external onboarding. ClusterFuzzLite needs a
  Docker build image and nightly. Both are more machinery than eight workspaces need.
- **libFuzzer on the pinned stable toolchain** (chosen). The targets are `libfuzzer-sys`
  binaries; cargo-fuzz only adds rustc flags, and every flag but the sanitizer is stable. One
  script builds and runs them the same way locally and in CI.
- **Running every target on every PR.** Rejected on cost: a full instrumented build of all eight
  workspaces takes tens of minutes. Change-triggered runs build what the change reaches; the
  nightly run covers everything.

## Decision

`scripts/fuzz.sh` builds with cargo-fuzz's flag set: coverage level 4, inline 8-bit counters,
PC table, compare tracing, stack depth, `--cfg fuzzing`, `-Clink-dead-code`, debug assertions,
plus overflow checks and line tables. The build is release mode with an explicit
`--target x86_64-unknown-linux-gnu`, so the flags reach the targets but not build scripts or proc
macros. No sanitizer is used. Each run is bounded: `-timeout` 10 s per input, `-rss_limit_mb`
2048, `-max_len` 8192.

Builds use 4 cargo jobs unless `CARGO_BUILD_JOBS` says otherwise. Cargo links one target per job,
and each of fuzz/core's 19 links takes about 1.4 GB. With 16 jobs they need more than 12 GB, and the
nightly build was killed on a runner with many CPUs (#581); with 4 the build fits in 8 GB.

**Guarding against blind runs.**
- Every run's log must show non-zero inline 8-bit counters and a PC table; otherwise the run is
  recorded as `uninstrumented`, a failure.
- `fuzz/canary` holds one target with a crash planted behind an eight-byte comparison, which only
  coverage guidance finds quickly. `scripts/fuzz.sh canary` fails unless libFuzzer finds it
  within 120 s; locally it takes a few seconds. Both CI runs start with it.
- So a rustc release that stops honouring the flags fails CI instead of leaving every campaign
  blind.

**Change-triggered (`ci.yml`, job `Fuzz workspaces`).**
- Selection: `fuzz/**`, `crates/**`, `apps/**`, the root `Cargo.toml` (workspace dependencies the
  path crates inherit), `rust-toolchain.toml`, `rustfmt.toml`, the script, `ci.yml` and
  `fuzz.yml`.
- The job takes the changed paths from the router. `scripts/fuzz.sh affected` keeps the
  workspaces whose path dependencies (`cargo metadata`) contain one of them. Global files, and
  scheduled or manual runs, take all workspaces.
- For each affected workspace it builds the targets instrumented. Each target then replays its
  committed corpus and the nightly corpus (restore only), and runs 5,000 mutations from seed 1,
  capped at 60 s.
- Exception: a PR that reaches `fuzz/core` only through the code it builds (`apps/`, `crates/`,
  `providers/`) runs `cargo check --bins` on it instead, so an API change that breaks a target
  still fails the PR (#595). `picket-core` depends on almost every crate, so most Rust PRs reached
  its 19 targets. That job took about 8 minutes, was usually the last to finish, and found nothing
  in 60 PR runs. The cost: a crash the short run would have found shows on `main` just after the
  merge instead.
- The step summary lists every target with outcome, runs, coverage and corpus inputs, and names
  the workspaces left to the nightly campaign.
- `Cargo.lock` alone selects the job only for `scripts/fuzz.sh lockcheck`. It warns, without
  failing, where a fuzz lockfile pins a registry crate at a different version than the root
  lockfile. A failure would be wrong here: Dependabot updates the root and fuzz lockfiles in
  separate PRs.

**Nightly (`fuzz.yml`, 02:17 UTC, and by hand).**
- One shard per workspace; each target gets an equal share of the shard's time (900 s by default,
  at least 30 s per target; the manual run takes the seconds as an input). That is about two
  runner-hours a night including builds.
- Each target's corpus is minimised (`-merge=1`) after its run, so it grows with coverage rather
  than with time.
- The report job:
  - merges the shards' corpora over last night's into one cache, `fuzz-corpus-<run id>`, which the
    next night and change-triggered runs restore;
  - fails if any target failed, or if any target of any workspace has no row (an incomplete run
    is a failure);
  - on a scheduled run, opens an issue or comments on the open one.

**Failures and promotion.**
- A failing input is uploaded (30 days) with its log, the workspace's `Cargo.lock` and
  `REPRODUCE.txt` (commit, `rustc -Vv`, the command).
- To promote it:
  - commit the input to `fuzz/<ws>/corpus/<target>/` under the name libFuzzer gave it
    (`crash-<sha1>`, `timeout-<sha1>`, `oom-<sha1>`) or a descriptive `regress-<what>`;
  - fix the bug;
  - add an ordinary unit or integration test in the crate where the bug was.
- Bare 40-hex names are libFuzzer's generated corpus units, which `.gitignore` keeps out of the
  repository; promoted inputs never use them.
- From then on every change that reaches the workspace replays the input (for `fuzz/core`, with
  the exception above).

## Consequences

- Every implementation change that a target reaches gets an executed fuzz check: on the PR, or for
  most changes to what `fuzz/core` builds, on the push to `main`. Workspaces a change doesn't
  reach, or only compiles, are named in the summary, not silently skipped.
- Bundle, helper and update have no committed seeds yet, so their change-triggered runs start
  from the nightly corpus (once one exists) or from nothing. The cached corpus fills that in after
  the first nights.
- A cache eviction (7 days without access) loses only campaign progress: committed seeds remain.
- `fuzz/canary` is a ninth fuzz workspace. Dependabot, the RustSec job and CodeQL see it like the
  others; `scripts/fuzz.sh` leaves it out of campaigns.
- Only a CI run can confirm the runner-side parts: the router's changed-file list (`list-files:
  json`), cache sharing between the scheduled run and PRs, artifact download in the report job,
  build times against the 90-minute limits, and the issue step.
