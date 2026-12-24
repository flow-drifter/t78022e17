# 0170: The whole-object planner (#153 step 4b)

Issue: #153 (plan revision 7.5, §3.3–§3.5, §3.7, §3.9, §5.2, §5.5, §8.2 step 4b). Follows 0150
and 0160.

## Context

Step 4a plans one bundle at a time (`plan::plan`), and step 5 attaches each bundle's layer at its
own head step. Step 6 turns the activation into phases and batches that a failed attempt can
undo. To do that the activation must run one plan of the whole object, so that the steps the
preflight checks are the steps it runs (§5.2). That plan has to cover the taint, the staged
group, the layers and unions with what they retain, the batches with their revert peaks, and
what happens when the object doesn't fit. Two step 4b carries from 0150 (overlay ordering and
staged-table growth) and three §5.5 edge tests step 4a left unwritten come with it.

## Decision

**One pure function** (`bundles/plan/object.rs`). `plan_object(&Start) -> ObjectPlan` reads only
these: the target, the running config, the active bundles, and heads by id (the target's, plus
those whose parts are active, whose hints cost an undo). It also reads the running verdict sets,
the target's set directories, the providers a changed secret reaches, whether cold parts can
load, and the bytes held outside the serving state, with the part of them readers hold. It fetches
nothing. It gives:
- every bundle's mode, which is one of: unchanged, fast path, layer, union, staged, added, dropped
  or evicted. The degraded split adds unprotected and whole step;
- the taint and its closure;
- the step sequence in phase order, and the steady state with the target's overlays;
- the batches, each with a journal entry and a revert peak;
- the outcome: normal, degraded (`headroom` or `after_degraded`), wait, or refused at stage
  `budget`.

No activation calls it yet: the preflight and `activate_bundle` still run step 4a's per-bundle
plans. Step 6 switches them over.

**Taint and closure** (`plan/taint.rs`, §3.3–§3.4).
- The safe-class table works from the role kinds a bundle holds in either config.
- Rules 1–3 come from serde field diffs. The never-taint fields of §3.4 are skipped: listeners'
  limits, `limits.client_qps` and `client_inflight`, a profile's `ttl`, `firewall`,
  `query_log`, `temporary_allows` and `admitted_sources` (which is global, under rule 1).
- Rule 4 is the table. Rule 5 reads each bundle's participating heads `V`: the active parts'
  heads, those its layer holds, and the target. Rule 6 is the layer's pattern and entity budget,
  from the heads' `overrides` entries alone.
- The closure is a fixed point over changing bundles only. It doesn't link a bundle back to what
  alone staged it: a profile isn't tainted by `Closure(b)` when it staged `b` itself, and a unit
  isn't staged by `Bundle(b)` when it staged `b` itself.
- A bundle stages for its own change, whatever its roles, when:
  - its action changes;
  - its seed or name changes;
  - its target's shard maps aren't valid (placement purity);
  - a head of `V` has no record of its overrides;
  - its answers digest differs across `V`;
  - its layer is over the pattern budget or refused for another reason.
- A bundle the running config names but that isn't loaded stages (`NotLoaded`).
- A bundle the target adds stays out of the closure, since no profile reads it until phase 3.

**The sequence** (§3.5). Each bundle's own steps come from step 4a's `plan_with`, built without
a layer:
- phase 1 builds every layer the plan attaches (each file's `ram`, the largest `scratch`, each
  tolerance), retained until phase 3, and puts the allow bundles in union mode. This follows the
  plan. Step 5's per-head-step attach stays until step 6 runs this plan;
- tier 1 is the allow bundles' steps, each replaced part retained and still in memory;
- tier 2 is the block and include-role bundles, in #119's bundle order;
- the added bundles load whole;
- the staged step comes last. It holds:
  - the staged parts (freed at the swap, never undone);
  - the changed verdict directories;
  - the frees of everything retained, of layers attached before this attempt, of dropped bundles
    and of dropped sets.

**Fitting** (§3.9, §5.2, 0150's order).
- The steady state must fit `bundle_budget_mib`, less what readers hold. The target's overlays
  must fit `overlay_budget_mib`, counted as a lower bound from heads (`overlay_floor`):
  - an unchanged part counts its overlay;
  - a continuation counts its `ram` less the base it shares;
  - a new base counts 0, since the hints don't split base from overlay. The built part's check
    catches the rest.
- When the sequence built without layers or unions fits at once (with the reserve, unless it is
  one part), the plan is one batch with nothing attached.
- Otherwise the first step over the budget goes, in this order:
  1. retried, when what readers and stuck queries hold is all that is in the way;
  2. when it is the staged step, replaced verdict directories are detached first, the largest
     first and only as many as it needs. The outcome is degraded (`headroom`), as 0150 reports
     it, and the staged step starts a batch of its own;
  3. the degraded split;
  4. refused, naming the step. A whole step that doesn't fit is refused this way.

  Another step over the budget drops layers only. When the staged step is then the first over
  it, the staged group splits too, re-planned from the normal modes, the normal plan's staged
  step reported. In the re-plan a sequence fits when it does with replaced directories detached
  before the staged step, so a split also detaches them when its staged step needs it (#1483).
  Detaching frees nothing before the staged step. The re-plan's refusal waits instead when it
  would fit, detaching so, once readers let go.
- **The degraded split** gives each staged bundle a mode:
  - a seed, action, not-loaded or placement reason makes it a whole step;
  - an allow bundle goes into union mode (tier 1);
  - an exclude-role bundle goes into union mode (tier 2);
  - any other bundle takes its layer with answers no longer refusing one (`layer_with(…, false)`).
    In this path an answer change is the accepted exposure (§3.9), and the layer protects the
    block-role allow items. A refused layer leaves the bundle unprotected.

  Every layer is tried at first. If the sequence doesn't fit with them all, they are dropped and
  then added back in bundle order while it still fits, and each one dropped is named. The order
  is then: added bundles, the transitional runtime (when the allow lists change), tier 1, tier 2,
  the config.
- A target head that can't be read now makes the plan wait.
- An attempt from a leftover is degraded, `after_degraded`, even when it fits.

**Batches** (`plan/batch.rs`, §3.5, §3.7).
- `BATCH_RESERVE` is 2% of the budget.
- A batch's first step only has to fit going forward. A further step joins while the forward peak
  plus the reserve fits, and so does the revert peak plus the reserve.
- The revert peak is the resident memory after the batch, plus each step's undo: O's `ram`,
  largest `scratch` and tolerance for every replaced part not still in memory, from O's hints by
  the part's own head label.
  - Parts still in memory cost nothing: union retains, cold previous halves, staged parts.
  - The settle's undo adds O's `rich.json` when the head step read another, capped at
    `MAX_RICH_MEMORY`.
  - An unknown head makes the undo uncostable (`u64::MAX`).
- A first step whose undo doesn't fit is taken alone, with `RevertHeadroom` (step, both peaks,
  headroom).
- A batch holding the staged step has no revert.
- Each batch has a journal entry: the replaced parts with whether each is still in memory, the
  parts built, what is attached and dropped (layers, unions, cold previous halves, the
  transitional runtime, detached directories), and the bundles whose `active.json` entry it
  rewrites. The lists of parts replaced and built and of what is dropped are the tests' (the
  `testkit` feature): a release build keeps only whether a step builds anything.
- `batch::replan` cuts the batches after the first `k` again, from that batch's end plus the
  bytes still held past `wait_freed`. A step that no longer fits returns the refusal the attempt
  fails with.

**Overlays are held to the target's steady state** (0150's carry). `overlay_room`, `fit_bytes`
and `fit` count each bundle the target names, the candidate included, at the smaller of what it
holds and its target head's floor (`target_overlays`). A config that adds `a` while compacting `b`
no longer fails `a` for good beside `b`'s old overlay. Nor does `b`'s own head step count the old
shards it is about to replace.

**Staged changes grow once per delta, exactly** (0150's carry). `KeyStage::reserve` makes room for
every key a delta brings that the staged changes don't hold. It charges the height of that first:
the table and arena it replaces, together with the ones it allocates. Staging then allocates
nothing more, and the charge comes back down to what the changes hold. `key_stage_bytes` still
bounds that height.

## Consequences

- Step 6 has one plan to run: modes, phases, batches with allowances, the journal, and the
  revert's peaks.
- §5.5's 4b items run on synthetic states (real bundles built from rules, with target hints set
  to each case's sizes):
  - batches by headroom, and a batch across the tier boundary;
  - revert peaks from O's hints, and old parts in memory costing nothing;
  - a larger O scratch or `rich.json` narrowing a batch, and `revert_headroom`;
  - the staged step degrading, and a plan over the budget refused with no batches;
  - taint and closure, with a provider's unit;
  - rule 6 from head fields alone, and placement purity;
  - the `wait_freed` re-plan.

  An edge at 60% of `overlay_budget_mib` plans a routine delta touching most shards as a normal
  activation (`activation.rs`).
- The §5.5 edge tests that were left unwritten now exist:
  - a held reader across a one-to-eight split and the merge back (counted once, within the
    budget);
  - retained snapshots counted, with the next step re-planned with them, stopping at stage
    `budget` and going once the reader lets go;
  - a config adding a bundle while compacting another.
- Left for step 6:
  - calling `plan_object` from the preflight and the activation;
  - publishing per batch, with `wait_freed` on one shared deadline per batch;
  - the journal and the revert, and `activation_unstaged` (`revert_headroom`, `headroom`,
    `after_degraded`);
  - union mode in the matcher, and the transitional runtime;
  - the staged build and phase 3, with `complete_head` at phase 3;
  - `BundleHave` reporting `R` and the held heads;
  - feeding `outside` with the old snapshot generations (clients, sets, tiers);
  - re-planning a multi-step batch that fails at its allowance as single steps.

  A whole step's undo is costed from the old head's hints alone. That is exact only when the
  head serves whole: a leftover's parts can come from several heads. Per-head answer keys
  (§3.4's refinement) aren't built.
- No deferred issue (#124, #143, #136, #138, #147, the rest of #130, #162) is claimed fixed here.
