# Reading an edge activation

The edge checks the published object's bundle and overlay budgets before loading part payloads.
Ship a budget cut on its own. If the same change also grows a bundle, the edge may lack room
to build the replacement or undo a batch while it is still serving the previous parts.

When the object fits at once, the bundles and config go live in one publication. Otherwise
the edge runs the batches from `plan_object` in order:

1. Phase 1 protects the running policy. Changed allow bundles can answer from their previous
   version as well as their replacement. A block bundle's layer can supply exceptions from
   participating heads while its parts change, and what its previous version blocks stays blocked
   until step 3 ([0370](decisions/0370-the-version-a-block-list-keeps.md)).
2. The edge builds the planned steps beside the serving versions, processes allow bundles
   before block and include-role bundles, and publishes each batch together. It waits for
   readers to release the replaced parts. If readers hold them past the deadline, it plans
   the remaining steps again with those bytes still resident.
3. Changes that must take effect together form the staged group. The final publication installs
   that batch with the target config, drops temporary layers and retained versions, and ends
   the transition. Queries already running finish on their own snapshot.

## When staging or undo lacks room

First to go is the previous version that block bundles keep (`kept_headroom` below). The rest goes on as planned.

A degraded transition may split the staged group, detach verdict directories, or serve a
transitional allow list. An intermediate answer can differ from both complete policies.
Read the reason on the edge's `activation_unstaged` event:

| Reason | What happened |
|---|---|
| `headroom` | The complete staged step would not fit. The event identifies the affected changes. |
| `revert_headroom` | A single step fits going forward but its estimated undo does not. |
| `kept_headroom` | The previous version of these block lists doesn't fit beside the steps. A name that both versions block can be answered for a moment. |
| `after_degraded` | The attempt starts from parts left by an earlier transition. |
| `start_from_disk` | The edge started with other bundle heads than its stored config names, or without one of them. |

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

`bundle_budget_mib` bounds the memory the planner accounts for: the bundles and the verdict sets'
separator directories, worked out from their heads. It doesn't cap the process's RSS. A step that
joins a batch leaves `BATCH_RESERVE`, 2% of the budget, beside the batch's planned peak; a batch's
first step leaves none. Set the budget below the device's memory limit with room for the following:

- **An activation's transient heap.** In #88's in-process runs (single-bundle updates, no DNS
  traffic, each set against the standalone planner's plan of it with default inputs rather than the
  runtime's), live heap rose from the activation's start up to about 1 MiB further than the plan's
  peak rose above that start (the highest sampled), at every budget tried from 24 to 384 MiB. The
  sampler polls every 500 µs and can miss brief spikes, so that is an observed maximum, not a bound.
  A batch's first step has no reserve, so an activation that plans close to the budget can run
  briefly over it by that much or more, whatever the budget.
- **Allocator retention.** glibc keeps freed heap in its arenas, so RSS sits above the accounted
  memory: its growth over an activation exceeded the plan's by up to 1.4 MiB in #88's idle runs with
  glibc's default malloc settings (1.7 MiB with lower trim and mmap thresholds). A long run under
  query load may hold more. Those bundles were small. With full-size ones the edge kept up to 290 MiB
  after repeated large updates, so the unit now makes glibc return freed bundle shards
  (`MALLOC_MMAP_THRESHOLD_`, [measurements](benchmarks/edge-allocator.md)). It also caps glibc at four
  arenas (`MALLOC_ARENA_MAX=4`). Decision record 0230 records the allocator choices.
- **The rest of the process.** The DNS answer cache (8 MiB by default, up to 1 GiB), the lookup RAM
  tiers, the verdict sets' overlays and the runtime are outside the budget. The bundles' own
  overlays count in it, and are also held to `overlay_budget_mib` with the verdict sets' overlays.

The edge unit's `MemoryMax` is 810 MiB (about 850 MB), with `MemoryHigh` at 720 MiB on UniFi, against
the default 512 MiB budget. The unit's memory includes page cache from the bundle files the edge
writes. A large activation can fill it up to `MemoryHigh`, and the kernel then reclaims that cache.
What must stay below `MemoryHigh` is the process's own memory, which cannot be reclaimed without swap.
It passes the bundle budget by a few MiB at the peak of a large update. Above `MemoryHigh` an update can
stall. One full-size bundle fits the default budget, and two need 600 MiB
([limits](benchmarks/edge-memory-limits.md), [allocator](benchmarks/edge-allocator.md)). If the kernel
kills the edge anyway, the next section applies.

## When the edge is killed mid-attempt

If the kernel kills the edge during an attempt, for example for lack of memory, the restart
serves the last complete revision. It does not retry the same config and bundle heads at once.
It reports `retrying` with stage `killed`, naming the config or the first bundle whose head
changes. It waits five minutes per kill, then runs the attempt one step per publication. After
three kills on the same targets it reports `blocked` and keeps serving what it ran, until core
sends a change. A kill for memory also raises `edge_oom_killed`.
`/data/picket/bin/current/picket-edge status` shows the RSS beside the accounted bundle memory and the budget. See
decision record 0230.

## When the edge can't start with its stored config

After three crashes in a row before its stored config is live, or when that config can't run, the
edge is *closed*: it answers no DNS on purpose, because it can't load its filter, and only connects
to core. `edge_start_fallback` (critical), `picket-edge status` and the log say so. Decision record
[0340](decisions/0340-a-start-from-disk-that-crashes.md) has the reasons.

What to do:

1. The edge tries core's current configuration as soon as it reaches core. The rollout status names
   what fails. Change that, for example remove the block list, and the edge tries the change at once.
2. If it crashes with every configuration, update the edge. An edge that is closed after crashes
   takes a release from core, and the new release tries core's configuration at once. Or install one
   on the gateway by hand (`picket-edge-update install`).

While the edge is down or closed, what its last config set up stays in force:

- the helper's firewall rules: `destination: enforce` and the IPv6 DNS reject (addresses that DNS
  answers opened close as they expire);
- the port-53 redirects and the block policies for other resolvers (port 53, DoT, DoH) in UniFi.

So clients on those networks get no DNS, and nothing hands them another resolver by itself. An
administrator can open DNS by hand meanwhile: see
[While Picket is down](unifi-dns-redirection.md#while-picket-is-down). A network that Picket neither
redirects nor blocks isn't held: its clients can use another DNS server they know.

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
