# 0150: The activation budget planner (#153 step 4a)

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

Issue: #153 (plan revision 7, §5.1–§5.5, §6.1, §8.2 step 4a). Follows 0033 and 0140.

## Context

An edge checked its bundle budget only after each part had loaded. A head that could never fit was
found out after its payload had been fetched: 1,055,136 bytes in the a92d0bd measurement, and
412.8 MiB cached over 15 seconds for the 1,100.8 MiB hot bundle. The check counted what the
published map held, not what a step was still building. A verdict directory replacing a running
one was refused for good as soon as the two could not sit side by side. That happened even when
the new one alone fitted (the CodeRabbit #234 case: a 9 MiB running directory, a distinct 9 MiB
replacement, a 16 MiB budget). The refusal came after the bundles had already been swapped.

## Decision

**Heads carry what their parts cost** (format 4).
- Every hot, cold and IP shard reference, and every segment (`segment_hints`), carries `ram` and
  `scratch`:
  - `ram` is exactly the `memory_usage` of the part the edge builds;
  - `scratch` is an upper bound on the transient peak while building it: what the edge charges
    beyond `ram`.
- A chain's `scratch` counts what a run holds: the run's files (an edge that keeps no files holds
  a run's deltas from their fetch, and a run closes once its deltas list `CHAIN_RUN` decompressed
  bytes, so this is the largest such window of the chain), one delta's decoded ops, the staged
  changes, and the overlay the run before built. A rebuild allocates only its new table, sized by
  the keys it adds, so a chain that touches a key again counts it once. IP runs can merge, so a
  run's table is bounded by the most runs after any delta, not the last; a delta's deletes can
  add or split runs its upserts then merge, so the staged intervals are bounded by the most runs after
  any op, and the edge charges them at each new height mid-delta.
  The files and ops need only what passes the part's own overlay, which isn't allocated until the
  run's rebuild. An IP base counts its file and its parse.
- Delta references carry their op count and decompressed size (#235's `ops` and `raw`).
- Core computes each figure from the allocation function the edge's reader allocates through.
  A core test and a picket-bundle test hold `ram` equal to the built part at boundary sizes.
- A cold or verdict directory is 0140's separator directory, resident as its serialized bytes:
  a cold shard's `ram` counts `cold.idx` at its file length, and the planner charges a verdict
  directory its manifest's `base_idx.size`.
- `ram`, `scratch` and a delta's `ops` and `raw` are required: a format-3 head doesn't parse.

**One planner for the check and the run** (`bundles/plan.rs`).
- `plan` turns a running bundle and its target head into §3.5's steps, in the order the activation
  publishes them:
  - the head step;
  - cold shards, per shard or per split/merge group;
  - hot shards, the same way;
  - IP shards and their removal;
  - `patterns.bin`;
  - the cold settle.
- A bundle that isn't running, or whose hash seed changes, is one whole-head step.
- Groups are closed under range overlap, and each swaps under an intermediate directory. A shard
  number that would name two ranges on the way makes the changed shards one group.
- A step builds what its parts' `ram` adds (a delta shares its base), holds its largest
  `scratch`, and adds each built part's verify tolerance, since each part is checked against its
  own `ram`. It frees what it replaces once queries let go.

**Phase 0** (`plan_config`).
- After the head preflight, the edge plans every bundle and verdict set the attempt changes, from
  the heads alone, in activation order.
- It starts from what is resident now: every active bundle (shared allocations once), the running
  directories, retired directories readers still hold, and replaced parts past their deadline.
- What the running config names stays until the config swap (#70). That includes the directory of
  a provider the target drops.
- A head the cache let go since the preflight is read again. While one can't be read, what its
  bundle holds stays counted in the steady state.
- The target's steady state must fit. A peak over the budget goes, in order:
  1. it unloads the bundles neither config names, when that is enough;
  2. it is retried while only readers and stuck queries are in the way;
  3. it detaches the running verdict sets the target replaces (degraded, below), when that is
     enough: the largest first, and only as many as the peak needs;
  4. otherwise it is refused at stage `budget` before any payload is fetched. The reason names
     the step, its part, the peak, and what the running config keeps.

**Execution.**
- `activate_bundle` runs the plan's steps. Each step builds within an `Allowance`: the budget less
  what is resident at that moment.
- The readers charge what they allocate as they go: files, decoded deltas, staged changes,
  overlay rebuilds, patterns and rich rules. They fail with `verify` as soon as a build would
  pass the allowance.
- A built part over its `ram` by more than `max(ram / 100, 4 KiB)` also fails with `verify`.
- The head step holds the head's `rich.json` in the bundle, so the steps after it count it before
  any part reads it.
- A cold step installs the phase's previous half, so any cold step is followed by the settle that
  drops it, whatever the step frees.
- A swap waits for, and a part held past the deadline lingers with, what the swap actually frees:
  the allocations the bundle held before it and not after. A continuation that fell back to a
  fresh base frees the whole shard it replaced.
- A continuation stopped at the allowance, by a charge or by a delta's ops refused before they
  are reserved, fails the step: a base would need more.
- `fit` on actual sizes stays as the guard before each publication. The check after each part of
  a whole head is gone: a whole head is admitted from its hints (the sum of `ram`, the largest
  `scratch` and the tolerance, beside the version it replaces while the running config names it).
  Its overlays are checked against `overlay_budget_mib` as each part is built: the hints don't
  split a part's `ram` into base and overlay, so admission can't, but a head past it stops at the
  part that passes it.
- Each object's fetch cap is the smaller of its known size and what the allowance has left.
- A delta is held to its listing (#235): its compressed size, its decompressed size and its op
  count. One listed over the delta cap, compressed or decompressed, is refused before it is
  fetched, however small it compresses.
- A codec-2 delta's decoded ops are admitted before they are allocated. The key arena is sized
  from the frame's `key_bytes`, which can reach about 126 times the decompressed size for keys and
  about 366 times for verdicts. The bundle readers admit it against what the allowance has left,
  and verdict deltas against the delta cap. Core's `scratch` hint counts the same figure.
- A front-coded body shorter than three bytes a row is refused before anything is reserved.
- The entry points that take a delta's bytes without its listing (`apply_delta` on the hot, cold
  and verdict parts, and `ColdShard::apply_upserts`) are test-only.
- Chains are made local on disk and read one delta at a time. An edge that keeps no files (the
  memory-only window) holds a chain's deltas in memory and applies them in runs, each closing once
  its deltas list `CHAIN_RUN` decompressed bytes: their bytes are charged from the fetch on, and each run's new overlay replaces the charge of the overlay the run
  before built, so the allowance holds one overlay of the chain.
- The head step moves every hot shard whose directory entry is unchanged to the new head, whatever
  else the directory changes. A split or merge group swaps only the shards it replaces. Unchanged
  cold shards move with it too, unless other cold shards change and there is no previous half yet:
  they then move at the cold settle, so that the previous half names one head for every shard
  (#1795).
- A cold phase keeps at most one previous half (§5.4). One that starts while an earlier phase
  stopped part-way keeps that phase's older half, the last complete version, as its base instead
  of nesting another.
- Hot, IP and pattern swaps, the cold settle and a replaced whole version each wait for what they
  replaced to be freed. The settle takes what it lets go of only once it does: nothing settles
  while cold parts can't load, and the step then waits for nothing.
- A part still held past the deadline counts as resident until it is freed, so later steps are
  planned with it. Each byte counts once: a verdict directory counts as retired, through the
  directory tracker, and never again as a lingering part. Phase 0, the step allowance and the
  guard before each publication all retry while only lingering parts and retired directories are
  in the way.

**A verdict directory that fits only without the running one is replaced degraded** (§3.5, §3.9).
- When the steady state fits but the transient peak doesn't, the running set is detached first.
  Lookups go to the provider, as for a miss, until the new set swaps in with the config.
- `activation_unstaged` (`reason: headroom`) reports the peak and the headroom.
- An attempt that fails after detaching has the follower load the running config's set again at
  once, instead of at its next round. A retry detaches it again if it still doesn't fit.
- Core's publication check stays a steady-state check: core can't see what a lagging edge runs.
- The same detaching resolves a set that shrinks while bundles change (S2 of the #234 review,
  scenario B). The per-step checks count the smaller of the running directory and the target's: a
  larger one comes only after the bundles' steps, and is checked against their new sizes then.

**A removed provider's directory is drained, not waited for.**
- Before the swap it is the running config's, and it stays counted as running. Retrying for it
  would never end.
- After the swap it is retired, and the activation waits (bounded) for its readers.

**A blob core answers 404 for is lost.** The fetch fails permanently (`Activation::Failed`), so
the edge makes no other attempt until core sends another object or has the file again.
- **The edge asks for that file alone** at its longest retry wait, 5 minutes, with a `HEAD`. A whole
  attempt would load the other parts again, publish some of them and go back, and could detach a
  running verdict set. It attempts the object once the file is there (#1846).
- **The object stays `blocked`** meanwhile, so core goes on showing the rollout as failed with the
  same reason. `failure.retry_at` is the next check.
- **"Build now"**, the daily compaction and the first build after a failed one look for the
  published version's files. When one is missing the build is a fresh one: it writes every file
  again as a new version. It reads the head from the version's row, whose file may be the lost one.

A network fault stays retryable. Heads stay retryable on 404. Core answers 404 only when the blob's row or its file is gone (ENOENT).
Any other failure to reach the file (EMFILE, EIO, EACCES, ESTALE, ENOTDIR) answers 500, which
the edge retries.

**A refused activation sweeps** the verdict files it staged, as well as unloading the bundles only
it named.

## Consequences

- Nothing is fetched for a config whose heads show it can't fit. A wrong hint can't push memory
  past the budget: the build stops at the allowance first.
- A split or merge no longer holds the whole hot part twice, only one group at a time.
- Core needs no transition reserve. The edge owns the transition, and the steady state core checks
  is the one that must fit.
- Format 4 needs the development database and the edges' caches rebuilt together, like 2c.
- Left for later steps:
  - step 4b, from the review of a976693 (both closed in 0170):
    - a bundle a config adds is checked against the running bundles' current overlays, not
      their target overlays (`overlay_room`, and the adds-first order in `activate_locked`). A
      config that adds A while compacting B can therefore fail A for good, even though A fits
      beside B's compacted overlay. This predates step 4a;
    - the staged hash table and its key arena grow by doubling (`HashOverlay::resize`, and the
      arena append in `HashOverlay::set`). For a moment they can reach about 1.5× the staged
      bytes, and that growth isn't charged;
  - batches, layers and unions (steps 5 and 6);
  - the revert peak (step 6);
  - `BundleHave` reporting `R` and the held heads, which §3.7 introduces (step 6);
  - `BundleParts` leaving out per-shard maps (an API change, not made here);
  - streaming verdict deltas to disk. Verdict deltas are still read into memory, in runs that
    close once they list `CHAIN_RUN` decompressed bytes.
