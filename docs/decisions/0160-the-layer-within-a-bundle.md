# 0160: The layer within a bundle (#153 step 5)

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

Issue: #153 (plan revision 7.5, §3.1, §3.2, §3.8, §3.10, §3.11, §5.2, §5.4, §6.6–§6.8, §8.2
step 5). Follows 0150.

Since 0310 a block bundle publishes no `@@` rule: core works each one into its own feed's blocks. Its
`overrides.bin` holds only what `$dnsrewrite` rules need, and the parts below that carry exceptions
are those of a lookup-scope bundle.

## Context

An edge swaps a bundle's parts one at a time. A block and the exception that overrides it can sit
in different parts: a cold `||parent^` and a hot `@@||shop.parent^`, two hot shards, a key and a
pattern. Then some order of the swaps blocks a name that both the old and the new revision leave
unblocked (§3.1). In the reported case (a92d0bd `wire-publications.json`) the old cold block
survives the hot swap through the cold union until the settle. A cycle between two shards fails
in every order, so no safe order of whole parts exists.

## Decision

**Heads carry their allow items and what decides their answers** (format 5, §6.6).
- Every block and lookup-scope head names an `overrides.bin` in an `overrides` entry (`blob`,
  `size`, `ram`, `scratch`, `pattern_cost`, `entities`). An allow head has none. The file holds
  the head's allow items:
  - the allow keys, each with only its allow bits;
  - the allow-kind rich rules, with the entities they name;
  - the admitted allow patterns;
  - the IP allow runs.
- It is canonical, so a block-only edit leaves the file and its id unchanged. Equal ids mean
  equal allow sets.
- The reader refuses anything that could add more than an allow, an unlinked entity included.
  A rich rule with a block bit beside its allow bits (`A_EXACT|IMP_B_EXACT`, or `A_SUBS|B_EXACT`
  at the exact name) counts as a block, since its block bit decides wherever it is the higher
  level.
- The reader also holds a file to its head entry. The id, the size, `pattern_cost` and
  `entities` must match what it loads, or the file fails `verify`. The planner's `layer_fits`
  trusts those claims before anything is fetched. The writer takes the whole entry from the
  reader's own measure of the file, so the two can't disagree.
- The file has no cap of its own on keys or runs. Its keys load as one sorted table (an arena,
  the ends and the values) searched by bisection, not as an overlay, which holds at most 1 Mi
  entries. Each table is charged to the step's allowance before it is built, with no staging copy.
  A block bundle with more allow keys or IP runs than that still builds and publishes its head,
  and the `large_overrides` warning (below) reports it. An edge loads the file only within its
  allowance and `bundle_budget_mib`.
- The `overrides` fuzz target (`fuzz/bundle`) feeds the reader arbitrary bytes under their own id
  and hash seed, within a small allowance. Everything that loads must be allow-only: keys, runs,
  patterns, and rich rules with their `unless` suppressors' entities carried. Each file must also
  hold to its own claims and to no others.
- `answers_digest` hashes every answer rule (`$dnsrewrite`, `@@…$dnsrewrite`, host mappings) with
  its key, conditions and stored order. `has_answers` says a block head holds any answer item.
- Rewrite orders are stored as ranks among the bundle's answer rules (`order::ranked`), so a block
  line added above a rewrite shifts neither the order keys nor the digest.
- Pattern admission takes every `@@` pattern before any block pattern, each kind in bundle order.
  A new block pattern can't push an exception out (B1). The reference matcher, picket-bundle's
  compile and core's stepped admission all apply this rule.

**Core builds them from a side index** (§6.7).
- The index holds the previous head's keys and runs whose value has an allow bit or a rich set.
  An incremental build applies its masked changes (`BuildKeys::masked_changes`) and the new runs
  of the address shards it changes, so it never reads the whole key set.
- *Deviation from the plan:* the plan puts the index in a KV file beside the key-set files. Here
  it is a content blob (`compiler/side_index.rs`):
  - the head's version names it (`bundle_version_blobs`), so retention keeps it while it keeps the
    head;
  - its id is recorded in `BuildState.override_index`;
  - a previous head with no index, or whose blob is gone, gives a fresh build.

  A blob leaves the key-set files' commit and start-up checks untouched. It holds only the allow
  and answer items, which a large allowlist makes megabytes at most.
- The first build after the move to format 5 is fresh anyway, because every format-4 head is
  filtered out.
- Bundle stats and `stats_json` report `overrides_bytes`, the file's `ram` on an edge. Above
  16 MiB (`LARGE_OVERRIDES_BYTES`) a build raises a `bundle_guardrail` warning
  (`bundle_guardrail:{bundle}:large_overrides`), which resolves once the figure drops below. There
  is no budget preview.

**Versions, retention and replay** (§6.8).
- `BundleParts.transition` lists the heads whose overrides the layer holds.
- Retention (`versions_heads`) keeps those heads.
- `config/export.rs::running_heads` carries them for retention, but the restore's held heads skip
  them (`Hold.layer`). A transition head held under the bundle's key would otherwise replace the
  head the bundle serves.
- Replay counts a transition head's allow items, so an exception the layer decided is attributed:
  its key rows, the IP runs covering the address, the admitted pattern hits, minus `$badfilter`
  and rewrites.
- A main part's `$badfilter` doesn't cancel an exception a layer head without it still holds.
- Replay's admission cut follows the exception-first order.

**The matcher** (`Bundle`).
- A bundle keeps an activation layer, one `OverridesPart` per head.
- Layer allows are gathered in the hot stage, so a layer allow also keeps the cold stage from
  running.
- `PartId::Overrides(n)` names a layer part. Its block id part code is 5.
- `HeadMeta` records each participating head's overrides entry, digest and `has_answers`, kept
  while a part or the layer names that head.
- Under a layer the IPv4 fast path is off (§3.10).
- The layer counts in `memory_usage` and `layer_bytes`, not in `overlay_bytes`.

**The edge attaches the layer at the head step and drops it at the config swap** (§3.2).
- The planner's `layer_of` decides from what the bundle records. `V` is the heads whose parts are
  active, the heads the attached layer holds, and the target.
  - **None:**
    - an allow bundle (union mode is step 6);
    - any change of purpose (block to lookup scope included);
    - no head step (a retried attempt finds it done);
    - the fast path: every head whose parts are active and the target name one `overrides.bin`,
      with no layer attached.

    An answer change alone needs no layer either. A layer holds no answers, so the parts swap one
    by one as before, and step 6 stages them.
  - **Kept:** the attached layer already holds every file.
  - **Attach:** each file the layer lacks, under the first head naming it. One part per file
    keeps the probes and `transition` short, and equal files are equal allow sets.
  - **Refused** (no new layer; an attached one stays until the config swap):
    - a head of `V` holds answers (§3.2: a layer's exception can turn a host mapping into a
      pass);
    - a head of `V` has no record of its overrides;
    - the layer's patterns or entities pass the budget they share (`layer_fits`, counted once per
      file);
    - the plan with the layer peaks over `bundle_budget_mib`, in which case the steps are
      planned without it;
    - the attempt's preflight refused new layers for the whole config (below);
    - a lookup provider's `scope.exclude_bundles`, or a profile attachment's `exclude_bundles`,
      names the bundle, in the running config or the target. While its parts swap, a layer's
      exception would take a name out of the exclusion. Take an old `||n^$important` with
      `@@||n^` and a new `||n^`: once the new part swaps in, the layer's `@@||n^` makes `n` an
      exception, so `n` is no longer in the bundle and the provider can block it. Both revisions
      exclude `n`. An include list can only lose names this way (fewer lookups, failing open), so
      it attaches as before.
- **The layers count against the budget of the whole config** (§5.2). A layer stays resident
  until the config swap, under every later bundle's steps and the verdict directories. So the
  preflight (`plan_config`) plans the config with every layer its head steps need. If that plan
  would need more than unloading unused bundles, it plans again with every new layer refused.
  It does the same if the plan would replace a verdict directory degraded, or couldn't fit one,
  where the plan without layers wouldn't. Its decision (`LayerGate`) goes to each bundle's
  activation, so the steps do what the preflight checked.
- The head step builds the layer's files within its allowance (each `ram`, the largest
  `scratch`, each verify tolerance), and the layer stays resident in the plan's `end`.
  - The parts of heads the bundle records before the step attach before `with_head`. The target's
    part attaches after it, once `with_head` has added the target's record.
  - If a file may still be had (any failure but core's 404, a failed check included), the head
    step fails and is retried with its layer. So does a layered step that doesn't fit for now.
    A retried attempt finds the head step done and would never try the layer again.
  - If a file is gone (404), the layer is refused, or it is past the budget, the step runs
    without a layer.
- A step that runs without the layer its heads needed logs a warning (`no activation layer
  (…)`). Its `activated` event carries the reason as `no_layer`. This happens only when a layer
  would otherwise attach, meaning the heads' files differ.
- The config swap drops every layer and records the parts. A dropped layer counts as a lingering
  part until the queries still holding the bundle it was part of let it go, so the next
  activation plans with it.
- Until step 6, a failed attempt leaves the bundle part-way under its layer, as it was left
  part-way before.
- The layer counts in the peak of every budget check, not in its steady state: `fit`, a hot
  group's `fit_bytes`, `check_set_budget` (where it still takes room from retired directories),
  and the preflight plan.
- Every head activation (the head step, and a whole load) keeps the head's `overrides.bin` on
  disk (§3.8). A file that can't be had is reported and left, and the activation that needs it
  attaches no layer.
- Placement (`place_head`), a head's hot files, and GC keep the files of every head whose parts
  are active or whose overrides a layer holds. Placing `overrides.bin` on the SSD is best
  effort, like keeping it: a failure is logged, and nothing serving the head reads the file.
- `filter.rs::in_bundle` and `dns/explain.rs` call `Bundle::lookup_name`, which gathers the layer,
  so a scope match sees it without a change there.

## Consequences

- None of the within-bundle cases blocks a name both revisions leave unblocked, at any
  publication, while a layer attaches:
  - the reported case, both ways;
  - hot–hot;
  - a key against a pattern, each way;
  - the cycle;
  - a hot split carrying the exception's shard, and the merge back;
  - a start left mixed by a stuck activation;
  - a corrupt replacement retried.

  Without the layer, the reported, hot–hot, key/pattern, cycle and merge cases, and the extended
  property gate's first seed, each expose a name.
- What is given up (§3.10): while a layer is attached, one revision's allow can override another's
  block (a transient false allow). The matcher also probes the layer once per suffix, and the IPv4
  fast path is off.
- The pinned feeds have no `@@` lines, so their updates take the fast path and cost nothing.
- Format 5 needs the development database and the edges' caches rebuilt together, like format 4.
- Left for later:
  - the OpenAPI artifacts. `BundleParts.transition` and the `bundle_overrides_bytes` series change
    the document, so `web::openapi::the_uis_document_is_the_codes` fails until the lead runs
    `ui/scripts/update-openapi.sh` (§6.8);
  - UniFi's memory-only window keeping `overrides.bin` in RAM and counting it (§5.4). An edge that
    keeps no files keeps none now, and a later layer fetches the file from core, which keeps the
    blobs of the heads the edge reports in its versions;
  - step 6:
    - the answer rule and taint, which stage a bundle whose heads hold answers. Such a bundle
      attaches no layer now and activates as before; its intermediate check comes with step 6;
    - staging a bundle when a head of `V` lacks its record or file;
    - the revert of a failed attempt;
    - union mode for allow bundles, and `BundleParts.previous`;
    - the exclude role's union. A bundle an exclude list names attaches no layer now (above), and
      activates part by part as before;
    - `BundleHave` reporting `R` and the held heads;
  - step 4b: the whole-object planner, with layers in batches (0170);
  - the live job's real-feeds layer case (§3.11: HaGeZi plus the record-0013 AdGuard filter,
    with a failure half-way). It needs the live snapshot. The property gate runs 100 seeds under
    `PICKET_PARITY_LIVE=1` and 8 otherwise.
