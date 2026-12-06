# Reading an edge activation

The edge checks the published object's bundle and overlay budgets before loading part payloads.
Ship a budget cut on its own. If the same change also grows a bundle, the edge may lack room
to build the replacement or undo a batch while it is still serving the previous parts.

When the object fits at once, the bundles and config go live in one publication. Otherwise
the edge runs the batches from `plan_object` in order:

1. Phase 1 protects the running policy. Changed allow bundles can answer from their previous
   version as well as their replacement. A block bundle's layer can supply exceptions from
   participating heads while its parts change.
2. The edge builds the planned steps beside the serving versions, processes allow bundles
   before block and include-role bundles, and publishes each batch together. It waits for
   readers to release the replaced parts. If readers hold them past the deadline, it plans
   the remaining steps again with those bytes still resident.
3. Changes that must take effect together form the staged group. The final publication installs
   that batch with the target config, drops temporary layers and retained versions, and ends
   the transition. Queries already running finish on their own snapshot.

## When staging or undo lacks room

A degraded transition may split the staged group, detach verdict directories, or serve a
transitional allow list. An intermediate answer can differ from both complete policies.
Read the reason on the edge's `activation_unstaged` event:

| Reason | What happened |
|---|---|
| `headroom` | The complete staged step would not fit. The event identifies the affected changes. |
| `revert_headroom` | A single step fits going forward but its estimated undo does not. |
| `after_degraded` | The attempt starts from parts left by an earlier transition. |
| `start_from_disk` | The edge started with an older stored config or fallback bundle heads. |

On failure before the config swap, the edge walks its publication journal backwards. It takes
back as many changes together as headroom permits under **the failed attempt's budget**,
reuses parts still held, and reloads missing parts from the store or core. A stopped undo stays
pending. The edge keeps filtering and reports `reverting` while it works back or waits to retry.
Each later attempt tries the pending revert first. A successful undo emits `activation_reverted`.

A permanent undo failure or the third failed try raises the warning `recovery_unavailable:<edge>`.
Check the reported reason for missing files or a memory shortfall. The failed target may resume,
or a newer target may run from the remaining parts. Core clears the warning on that boot's
`activation_completed` or `activation_reverted`, or on a hello from a new boot.

## What the budget counts

`bundle_budget_mib` bounds the bundle memory the planner accounts for, worked out from the bundles'
heads. It doesn't cap the process's RSS. A step that joins a batch also leaves `BATCH_RESERVE`, 2%
of the budget, beside its planned peak for what it allocates that the plan doesn't count. Set the
budget below the device's memory limit with room for the following:

- **An activation's transient heap.** Measured in process (#88), a batch that steps joined ran up to
  0.67 MB of live heap over its planned peak, and a whole activation up to 1.1 MB, whatever the
  budget. The reserve covers even the larger figure from a budget of about 56 MiB; the default, 384
  MiB, reserves 7.7 MiB. On a smaller budget an activation can run briefly over its accounted figure
  by up to about 0.8 MB.
- **Allocator retention.** glibc keeps some freed memory, so RSS rose up to 1.4 MB above the plan's
  peak with glibc's defaults in the same runs. The edge unit caps glibc at four arenas
  (`MALLOC_ARENA_MAX=4`); with that cap, the one full run kept RSS within 0.21 MB of the plan's peak
  in every case. Lower trim and mmap thresholds raised the overshoot in every HaGeZi case, and two
  arenas lowered it for base replacements but raised it for HaGeZi deltas, so the unit sets neither.
  Trimming the heap between steps (`malloc_trim`) would need `unsafe`, which the workspace forbids.
- **The rest of the process.** The DNS answer cache, the lookup tiers and the runtime are outside
  the budget.

On UniFi the unit's `MemoryMax` is 768 MiB against the default 384 MiB budget. If the kernel kills
the edge anyway, the next section applies.

## When the edge is killed mid-attempt

If the kernel kills the edge during an attempt, for example for lack of memory, the restart
serves the last complete revision. It does not retry the same config and bundle heads at once.
It reports `retrying` with stage `killed`, naming the config or the first bundle whose head
changes. It waits five minutes per kill, then runs the attempt one step per publication. After
three kills on the same targets it reports `blocked` and keeps serving what it ran, until core
sends a change. A kill for memory also raises `edge_oom_killed`.
`picket-edge status` shows the RSS beside the accounted bundle memory and the budget. See
decision record 0230.

## Reading status and alerts

The edge's `status.activations` counters live for one boot. `by_mode` counts planned attempts as
`one_batch`, `several`, `staged`, `degraded` or `refused`. A plan waiting for readers does not
increment it. `batches` groups completed activations by publication count. `taints` counts
affected profiles by reason. `reverts` counts completed undos, failed tries, and milliseconds
spent reverting for ended reverts. `resumes`, `recovery_unavailable` and `unstaged` (by reason)
distinguish a resumed target from a successful undo. Field definitions live in
`apps/picket-edge/src/bundles/counts.rs`.

Core checks every query from the activation against the previous and target manifests,
whatever each profile's query log keeps: the edge sends the ones the log doesn't keep for this
check only, and core drops them once the window is checked (decision record 0043).
A `transition_false_block` means the edge blocked a query both leave unblocked.
A `transition_false_allow` means both block but the edge allowed or answered, or the edge
returned a rewrite neither gives. Replay counts indeterminate queries separately, and
`not_kept` apart: queries past the 100,000 a window keeps of those the log doesn't. Missing
revision data can make a window unavailable.
