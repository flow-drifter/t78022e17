# 0033: Activation status and the preflight

Issue: #119. UI need: `ui/API-NEEDS.md` A-3.

## Context

An edge makes a config object live in steps: each bundle head, then the verdict sets, then the
config. Each step swaps one part and frees the one it replaced before the next starts, so the
edge never holds two copies of everything (the bundle budget is 384 MiB, the service's limit
768 MiB). What core and the operator could see of this was thin:

- `have.in_progress.config` was set only when the config itself changed. An object that changed
  only bundle heads, the common case, was never shown as in progress.
- A failure was a log event and `last_error`, a string every successful fetch (a 304 included)
  cleared. An edge stuck on one bundle looked converged between attempts.
- A head that couldn't be fetched or parsed was found when its bundle's turn came, after earlier
  bundles of the same object had been swapped.
- "Applied" didn't mean "loaded": an activation succeeds with cold parts and verdict sets left
  out while there is no usable SSD, and the follower that loads them later only logged its
  failures.
- An object the edge refused at fetch time (too large, malformed) never became a target, so the
  edge reported the old object as applied for good.

## Options

- (a) Stage everything and swap all parts at the end, so an object is live whole or not at all.
- (b) Keep the per-part swaps; check all metadata before the first swap; report the state of the
  activation explicitly, owned by the loop that runs it.

## Decision

(b).

**No swap-all-at-the-end.** It would hold every changed part twice until the end, which the
memory limits rule out (the issue says so too). Mixed versions during an activation are
therefore normal and stay. They are benign with one exception that is accepted and recorded
here: **a rule that moves from one block bundle to another can be in neither while the second
bundle's step is stuck** (the first bundle already runs the head without the rule, the second
still runs the head before it got it). The window is the time the second step takes or stays
stuck; the status below names the stuck bundle, and `edge_activation_failed` raises on it.
Loading the bundles an object adds before updating the ones already running narrows the window
for added bundles: a new bundle is in place before another loses rules to it.

**Preflight.** Before the first swap, every bundle head and verdict-set head the object names
and the edge doesn't already run is fetched, verified against its id and parsed. One that fails
stops the activation there with nothing swapped: the running heads stay as they were, and the
failure names the bundle or set. Heads are small (bounded at 16 MiB, in practice kilobytes) and
are needed anyway, so this costs no extra transfer: the parsed bundle heads are kept for the
steps that follow, in a cache now bounded in bytes (32 MiB of head files) as well as count, and
a verdict-set head is read back from the file the preflight wrote. Verdict-set heads are checked
only while there is a usable SSD, as the sets themselves load only then. A start from disk skips
the preflight: it must be able to fall back to a bundle's previous complete head when core can't
be reached. What the preflight can't know stays where it was: a part that fails later (a blob
that doesn't download, a step over the budget) keeps the swaps already made, and the status
reports the mixture truthfully.

**A head that verifies but doesn't parse blocks.** Its bytes are the ones its id names, so
fetching it again returns the same bytes. It was retried forever; it is now a permanent failure
(stage `parse`) until core names another head.

**The status.** `have.activation`, written only by the convergence loop:

```json
{
  "target": "<config object id>",
  "state": "applied | activating | retrying | blocked",
  "since": "…",
  "steps": {"done": 2, "total": 5},
  "failure": {
    "component": "config | bundle | verdict_set | firewall",
    "id": "ads", "head": "…", "part": "cold_shards/3",
    "stage": "fetch | verify | load | budget | store | build | firewall | parse",
    "reason": "…", "attempts": 4, "since": "…", "at": "…", "retry_at": "…"
  },
  "not_loaded": [{"component": "bundle", "id": "ads", "reason": "storage_unavailable"}]
}
```

- `applied`: the object runs. `activating`: an attempt is under way and none has failed (also
  before the first fetch, with no target). `retrying`: the last attempt failed and another is
  scheduled (`failure.retry_at`). `blocked`: the object can't run until core sends another, or has
  a file it lost again ([0150](0150-activation-budget-planner.md)); `failure.retry_at` is then the
  next check.
- `have.unfinished_attempt` says that what the edge serves was published by an attempt that hasn't
  completed, so it can still be undone. The status can't tell that: it describes the newest object,
  not the state served.
- A fetch that only confirms the object (304) doesn't touch it. `have.in_progress.config` is now
  set for every object being activated, config change or not, and `have.in_progress.bundles`
  keeps a bundle whose head moved while parts of the older one are still active.
- `steps` counts the bundles and verdict sets the attempt under way has to change. An attempt
  that follows a partly successful one counts only what is left. They are gone once the attempt
  is over, whichever way it ended.
- The part a failure names travels with the attempt's outcome (`Activation::Retry` and
  `Failed` carry the component), written while the activation still holds its lock: a
  follower's failure that lands right after can't be reported as the attempt's.
- **A failure's age survives new objects.** The object id covers the runtime fields, so every
  flush request, release offer or verdict-set head makes a new object. `failure.since` and
  `attempts` carry over for as long as the same component at the same head keeps failing, so a
  bundle stuck for an hour reads as stuck for an hour, and thresholds on its age can fire. For
  a failure of the config itself, `head` is the config's hash without its runtime fields.
- **Fetch-time refusals are reported**: an object that is too large or malformed gives
  `state: blocked`, `failure {component: config, stage: fetch}`, with the object's id as target
  when the reply carried one. The edge keeps working on the object it holds, but the refusal
  stays the status until a fetch brings an object it can take: an older object failing or
  going live says nothing about core's newest.
- **`not_loaded`** lists what the running object names but the edge hasn't loaded: a bundle's
  cold part or a verdict set, with `storage_unavailable` (no usable SSD), the follower's last
  failure for it, or `pending` (the follower hasn't got to it yet).

**Core's view.** Core bounds the block like the rest of `have` (ids that are ids, known
component names, text cut; nothing in it ends the session), shows it as
`EdgeStatusView.activation`, and derives `EdgeStatusView.rollout`: `config`, `bundles` and
`verdict_sets`, one item per version core names for the edge, with `published` and
`published_at`, `applied` and `applied_at`, `mixed` (the edge runs parts of two heads of the
bundle), a `state` (`applied`, `pending`, `failed`, `unconfirmed`), `pending_since`, a `reason`
and the failure's text in `detail`. The reasons: `offline`, `activating`,
`waiting_for_download` (a fetch, verify or store step that is retried), `over_budget`,
`retrying` (another step that is retried), `rejected` (blocked), `behind_failure` (another part
of the same object failed), `storage_unavailable` and `not_loaded` (the edge runs it without
its part on the SSD), `unknown` (an edge that says nothing about its activation).

- A bundle the edge reports active whose cold part is in `not_loaded` is
  `pending`/`storage_unavailable`, not `applied`.
- The config item says what the edge reports now, not that it ran the config once
  (`applied_at` keeps that time). An edge reports the id a config was first stored under, which
  isn't the named object's when only runtime fields changed since; the heartbeat that finds the
  two to be the same config remembers the reported id (`edge_named.active_as`), and the item
  is `applied` while the edge reports the object's id or that one.
- An edge core hasn't heard from on this run is `unconfirmed`/`offline` for what it didn't
  report running: core says what it last knew, not that the edge is behind.
- `failed` is only ever the edge's own word (`blocked` on that item), never an inference.
- Times an edge's clock put in the future are shown as now.
- `NamedVersion` gains `state` (`active`, `pending`) and separate `completed_lag_s` and
  `pending_age_s`, so a version that stays pending never reads as a measured lag.

## Consequences

- One object's bad head no longer leaves earlier bundles of that object updated and later ones
  not; a failure after the preflight still can, and says so.
- The status costs the edge a few hundred bytes in each heartbeat and nothing in the data path.
- A-3's per-edge block is `EdgeStatusView.rollout`; the fleet view (`GET /rollout`) is the same
  block per edge with its name, `online`, `last_seen` and `activation`, and reads only live
  state and `edge_named`. The build side of A-3 (what was built from which feed runs,
  `BundleDetail.edges`, the `effects` of a config write) belongs to the compiler and config
  store and is not part of this change.
- Bundles an object adds are loaded before bundles already running are updated. The order of
  `activated` events for one object follows.
- Size hints in heads, so the preflight could also refuse an object whose bases can't fit the
  budget before fetching them, were not added: they change the head format and the compiler
  that writes it. The budget is still checked before each part is loaded, from the sizes its
  manifest and delta list give.
