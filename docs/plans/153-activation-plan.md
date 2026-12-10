# #153 build plan: exact membership, safe partial activation, budget preflight, formats

Status: steps 0 to 7 of **revision 7.5** are built. The decision records are
[0131, delivery channels](../decisions/0131-delivery-channels-and-secrets.md),
[0140, page separators](../decisions/0140-shortest-page-separators.md),
[0150, activation budget](../decisions/0150-activation-budget-planner.md),
[0160, bundle layers](../decisions/0160-the-layer-within-a-bundle.md),
[0170, whole-object planning](../decisions/0170-the-whole-object-planner.md),
[0180, activation and revert](../decisions/0180-object-level-activation-and-the-revert.md) and
[0190, exact membership and safe activation](../decisions/0190-exact-membership-and-safe-activation.md).

Revision 7.5 replaced revisions 1–7.4 and the base plan. Appendix A
lists the reviews and decisions it folds in, and what changed in this revision.

**Base.** d309166, where every line reference points. Main has moved since: PR #219 and #220
touched `bundles/mod.rs`, `dns/lookups.rs`, core `lookups/clients.rs` and the key-set files, a few
lines each. Each step rebases and rechecks the lines it touches.

**Evidence.**
- Measurement results: [`docs/benchmarks/plan153.md`](../benchmarks/plan153.md). The harness (`tools/plan153/`,
  `crates/picket-bundle/examples/plan153_formats.rs`) was removed once the measurements were done
  and is in git history at `15fde24e4ca3fa240399a6d4ca4b426e0e4cbd16`.
- Earlier evidence, measured at 4b93300: a92d0bd `tools/followup153/` and cb45817 `evidence.zip`,
  both fetched and read.

### Acceptance criteria

From the owner's comments on #153:
1. **Policy parity** (7289711376). If the reference matcher leaves a DNS query unblocked under both
   the old and the new feed revision, the loading change must never block it. The test runs the
   reference on each revision with the same policy settings and query context, and compares after
   a full load and after delta replay. The corpus includes unlisted names near stored keys,
   exact-only rules queried at a subdomain, exceptions and modifiers, and blocks a delta removes. A
   rule for `example.com` must never block `notexample.com`.
2. **Forced collisions** (7290283646). A test forces a blocked key and an unrelated, unlisted key
   onto one hash and checks that the unlisted key stays unblocked, on every path that uses a hash
   as identity, cold storage and the overlays included.

The plan meets criterion 2 fully. It meets criterion 1 on every normal activation: one whose
smallest safe steps (a part, or a staged group that must swap together) each fit the free budget
headroom. The edge swaps them in batches sized by that headroom, and every state it publishes, going
forward or in the automatic revert after a failure, is one the rules of §3.2–§3.4 prove safe for the
pair (old, new) (§3.5, §3.7). Over the headroom, when a required staged group doesn't fit, the owner
chose availability: the edge splits the group and finishes as a **degraded transition** (§3.9),
which can briefly false-block and false-allow, says so, and is checked by core (§4). Only a revert
that itself fails, or a restart that can't load the old revision from the store or core, leaves a
mixed state, which is alerted and labelled (§3.7).

The plan also fixes more than the reported case, because reading the code turned up more instances
of the same bug class (§3.1).

### Owner decisions

Settled, not reopened here (all 1 Dec 2026):
- **False allows** during an activation are accepted. A false block is not (10:16 UTC).
- **The staged bound** is the bundle budget's free headroom. Over it the edge falls back to per-part
  swaps, labelled a "degraded transition" in status, events and docs, and raises the operational
  event `activation_unstaged` (10:13 UTC). **A required staged group that doesn't fit**
  proceeds that way: "Proceed, alert on false blocks" (16:02 UTC). The owner accepts brief false
  blocks on this path only (§3.9).
- **Core replays every activation window** against both revisions, raising
  `transition_false_block` (operational) or `transition_false_allow` (security), never alerting
  indeterminate results (10:13 UTC).
- **A failed activation reverts automatically** (14:46 UTC, clarified at 16:00 UTC): the edge goes
  back to the last complete revision by reloading the old parts from its on-disk store, without
  waiting for an admin to act on an ops alert. It doesn't mean holding every old part in memory until
  the update finishes, as revisions 7.2 and 7.3 read it.
- **One applying logic** (16:00 UTC): forward, revert and the low-memory path are one per-part
  mechanism; the owner, the lead and Codex agree on part by part with an automatic revert from disk.
  D1 of the Fable check of 7.2 (build the whole object, revision 7.3) is withdrawn.
- **Batching by headroom** ("use up to the free headroom"): safety sets the smallest step; the free
  headroom, with a margin, sets how many steps go into one swap (§3.5).
- **A revert that can't run** raises the operational alert `recovery_unavailable` once and keeps
  serving; it retries, and a newer target that fits runs (15:12 UTC). Issue #56 covers an edge out
  of memory.
- **Adopted from Codex by the lead:** the revert undoes the completed swaps in reverse order, from
  the store (§3.7); core judges a forward attempt and its revert against the same pair (O, T) (§4).
- **Lead decision on the owner's precedent** (7.5; the owner may overrule it): a step whose forward
  peak fits but whose revert peak doesn't is taken with the ops event `activation_unstaged`
  (`revert_headroom`), as at 16:02; if its attempt fails, that revert step follows 15:12 (§3.5).

---

## 1. The code at d309166

### 1.1 What changed since the measurements (4b93300 → d309166)

| Area | Change | Effect on this plan |
|---|---|---|
| `crates/picket-bundle` | Only `PageError::Missing` / `from_read` (#120) | The evidence still describes the reader. |
| Edge activation | b3c4049 head preflight (#119, record 0033); 5107df6 a failure names its part; #120 page refetch, read gate, `dns/cold.rs` (record 0031) | The step order is unchanged, so the bug reproduces at d309166. Record 0033 left size hints out of heads, so the preflight needs a head format change. |
| #184, #167, #125 | Release and listener work | Doesn't touch bundles. |
| #187 (302921e) | Core's attribution self-check judges a key at its hot shard's head mid-activation | Whatever the edge does mid-activation, core's replay has to see it (§4, §6.8). |
| Core key sets (Merge B; records 0003 and 0060, section 8) | `PKKV0001` front-coded files keyed by **full key**; `bundle_key_hits` stays keyed by hash | Core can stream sorted keys straight into the new cold pages. A collision in `bundle_key_hits` only merges two keys' tier ranks and never decides membership, so it stays as it is. |
| `edge_cold_unchecked` | Counts fail-open cold reads | The new page format keeps the `PageError` taxonomy, so the alert and the refetch behave as before. |

### 1.2 Facts the plan relies on

All read at d309166:
- **Hash as identity** today:
  - `page::find_in_page` (by `u128` only);
  - `HashOverlay::get(h)` (hot, cold and verdict overlays);
  - `KeyStage` (keyed by hash);
  - `ColdShard::probe(h)`, which core's `logs/cold.rs` also calls;
  - verdict sets end to end: `verdict_sets.rs::diff_rows` collapses by `h.0`, deltas carry
    `"key":"<32 hex>"`, and base records are hash → record. Core's verdict-set reader uses
    `page::read_record`, so the legacy page codec stays alive until verdict sets move (step 2c).
- The hot base FST is already exact (`fst.get(key)`). Bundle deltas already carry full keys, so
  exact bundle overlays need no wire change.
- **Placement is a pure function of the item.** Domain keys route by extendible hashing with a
  per-bundle seed (`bundle_hash_seed(bundle)`). IP shards are a fixed partition
  (`IpShardId::V4(octet)`, `V6`). Only plain blocks go cold (`compiler/tier.rs`).
- **A shard number names one hash range** (`shard_dir.rs`), **except across a fresh build (X1)**: one
  (`build.rs:534`: no previous head, or a damaged key set) plans from `ShardDir::single(0)`,
  numbering from 1 (`assemble.rs:729–739, 815–819`), and the edge's hot swaps pair shards by number
  under the current directory (`mod.rs:1527–1562`): an existing false block (§3.1, step 0).
- **Activation order** (`bundles/mod.rs::activate_bundle`): the head; cold upserts (the new shard in
  front, the previous one behind it, the new value wins); hot swaps one at a time, each waiting
  for the replaced shard to be freed (`wait_freed`, at most `WAIT_FREED_MAX` = 120 s); split/merge
  groups, each swapped at once; IP shards; patterns; cold settle (`Bundle::drop_previous_cold`).
- **Live state outside the snapshot.** `activate_locked` configures the upstream pool, the resolver
  cache and the lookup registry, and attaches the prepared verdict sets, before the one
  `active.store` that publishes the config and the bundles (`mod.rs:1198–1216`). A query reads
  bundles, profile and runtime from one `ActiveState`, but the provider registry and the pool are
  live.
- **Actions and roles.** A head carries `action`: `block`, `allow` or `scope` (picket-rules
  `BundleAction`). Core's validation lets a profile's `allow` list name only allow bundles and its
  `block` list only block bundles (`config/validate.rs`, `wrong_action`). Lookup scopes (a
  provider's `scope.include_bundles` and `exclude_bundles`, an attachment's `include_bundles` and
  `exclude_bundles`) may name any bundle that isn't a warn bundle and can't have a cold part
  (`scope_bundles`). So an allow bundle is a legal scope.
- **The ladder** (`dns/filter.rs::ladder`): step 1 temporary allows; step 2 the `allow` bundles,
  where only `Outcome::Allow` stops; step 3 the `block` bundles, where Block, Rewrite and
  HostMapping stop, and Exception sets a flag and continues. An allow bundle answers Allow on any
  match (`matcher.rs` `decide`).
- **Scopes** (`filter.rs::in_bundle`): a name is in a bundle when the outcome is neither `None` nor
  `Exception`, so block, rewrite, mapping, allow and scope matches all count. It reads no cold part.
- **The query path** (`dns/pipeline.rs` `run`): local answers and forward zones come first, then the
  ladder. Lookups run only when the ladder didn't allow (`lookups_on = !allowed && …`). A lookup
  block wins over the response checks. Response checks run under `All` unless the query was
  temporarily allowed, and under `SkipAfterAllow` unless it was allowed or an exception matched
  (`pipeline.rs:846–848`). A host mapping is a block at the response stage, and at the query stage
  unless `host_mapping_rewrites(qtype, ips, null_ip)` holds.
- **Profile choice** (`dns/profiles.rs`): the profile named in the DoH path or DoT name; else the
  client listing the device's MAC, then the clients whose `source_ips` hold the address, most
  specific first; else `default_profile`. A profile whose `allowed_sources` don't admit the device
  is skipped. These tables live in `DnsRuntime`.

---

## 2. Exact membership

**Decision.** No path uses a hash as identity any more:
- a hash only places data (shard, page) or pre-filters it (the bf8 filters);
- every hit compares the complete normalized key: the reversed name for bundles, the log-text name
  for verdict sets;
- two stored keys with the same hash are legal everywhere.

| Path | Today | Change |
|---|---|---|
| Hot and cold overlays (`overlay.rs` `HashOverlay<V>`) | Robin Hood table keyed by hash: 24-byte slot (low64, keyed mix, value) | Same table and probing. Slot = keyed mix `u64`, value `u64`, arena offset `u32`, key length `u16` (still 24 B), plus one key arena. A mix match is checked against the arena key. Tombstones carry keys too, so a tombstone can't hide a colliding listed key. The table stores `hash_seed` and mixes `KeyHash::of(seed, key)`, so the test kit's forced hashes reach verdict overlays too. |
| Staging (`KeyStage`, the cold mid phase) | `BTreeMap`/`HashMap` by hash | Keyed by the key. `KeyStage` and `KeyDelta` keep keys in one arena (offset and length), not `Box<[u8]>`. `KeyStage` uses a small open-addressing table over the arena, so no new dependency. |
| Cold base pages (`page.rs`) | Hash-placed records `(u128, len, u64)`; the writer refuses `DuplicateHash` and can `Overflow` on low-64 collisions | Front-coded sorted pages (§6.3). Membership is exact by construction, and neither refusal can happen. |
| Core's historical cold lookup (`logs/cold.rs`) | `ColdShard::probe(h)` | `probe(key, h)`, reading `cold.idx`. |
| Verdict sets (picket-bundle `verdict.rs`, core `lookups/verdict_sets.rs`, edge `bundles/verdicts.rs`, picket-lookup RAM tier) | Records, overlay, deltas, RAM invalidation and core's `Diff` / `verdict_set_overlay` keyed by hash | Keyed by name end to end. The base uses the front-coded page codec with a length-prefixed record value. Deltas carry names (§6.4). `Diff.index`, `touched` and `verdict_set_overlay` are keyed by name: the `hash BLOB` column becomes `name TEXT`, edited in place in `db/schema.rs` with a schema version bump and no migration. `rebuild_base` sorts by name. `activate_set_delta` takes names and invalidates the RAM tier by name. |
| Overlay accounting (core `commit.rs`, `assemble.rs`, `verdict_sets::measure_overlay`) | Flat `KEY_OVERLAY_BYTES_PER_ENTRY = 30`; `measure_overlay` builds a hash-keyed table | `overlay::table_bytes(len, key_bytes)`: the reader's own allocation rule, `max(8, len + len/4 + 1)` slots × 24 B plus the key arena at its allocated size. The reader builds its table through the same function, so core's figure and the charged figure can't drift. `measure_overlay` builds the name-keyed table. |

**Cost** ([overlays](../benchmarks/plan153.md#overlays), real HaGeZi keys):
- Today's table costs **30.0 B per entry at every size**: capacity is `len + len/4 + 1` slots of
  24 B, not a power of two. The real diff (4,100 entries, mean key 17.4 B) measures 30.0 B today
  and 47.5 B exact (+58%).
- The harness's 50,000 and 250,000 rows (29.7 → 48.7 and 24.2 → 42.8) are invalid: both key pools
  extend from the start of the old-key list and the deletes repeat old keys, so the overlay held
  fewer than n entries. They rerun with unique keys and assert `overlay.len() == n` (§7).
- Until the rerun, the expected figure is about 48.6 B per entry (30 B plus a mean key of about
  18.6 B): **+62%**, all of it key bytes.
- The overlay budget is fixed in MiB, so it holds about 38% fewer entries and core compacts about
  1.6× as often. Each base rebuild writes 67% fewer bytes (§6.3), so total rebuild writes still fall
  by about half (0.33 × 1.6).
- Rejected: the prototype's sorted arena with binary search (a92d0bd `followup_overlay.rs`). Every
  query probes every hot overlay once per suffix, and almost every probe misses. Robin Hood stops a
  miss after about 3 slots; binary search needs about log₂ n key comparisons.
- Rejected: keys only for upserts and only in cold overlays (§9 item 5).

**Forced-collision test.**
- picket-bundle gets a `testkit` feature, following core's `fail_next_build` precedent (record
  0004). Without the feature the hook isn't compiled. Edge and core integration tests turn it on
  through their dev-dependencies.
- `hash::testkit::force(seed, &[names], h)` makes `KeyHash::of` and `verdict::name_hash` return `h`
  for those names under that seed, and returns a guard that removes them when dropped.
- The table is process-wide and keyed by `(seed, name)`, not `thread_local!`: the edge's tokio
  workers run on other threads. Each test uses its own bundle and provider names, so its own seed,
  and parallel tests don't collide. Core's integration tests also run one process per test under
  nextest.

For every path in the table, the test runs both cases and checks each name on its own:
- a blocked key and an unlisted key share a hash: the unlisted key stays unblocked;
- two stored keys share a hash and have different values: one is updated, the other deleted.

The checks run on full load, on delta replay, at the cold mid phase (upserts applied, deletes
pending) and after settling. They also run in:
- core's `logs::cold::check`: the unlisted name is `ok`, and the listed key is still a missed block;
- the verdict sets: core's diff, the base, the overlay, and the RAM tier (a colliding name's newer
  clean RAM verdict survives an update of the other name);
- the set checksum: a base with two colliding records' values swapped fails it.

Every check fails on d309166 and passes after the change. The evidence already shows the cold and
verdict failures (a92d0bd `results/parity.json`).

---

## 3. Activation safety

### 3.1 The bug class is wider than the reported case

Any order of part swaps can expose a name both revisions leave unblocked, because a block and the
exception overriding it can live in different parts. Read off the code, every row fails on d309166;
the gate (§3.11) proves each.

| Case | Old → new | Exposed at |
|---|---|---|
| Reported (a92d0bd `wire-publications.json`) | cold `\|\|parent^` + hot `@@\|\|shop.parent^` → both removed | After the hot swap: the old cold block survives through the union until settle |
| Addition direction | none → cold `\|\|parent^` + hot `@@\|\|shop.parent^` | After the cold upsert, before the hot swap |
| Hot–hot | parent block in shard A, child exception in shard B, both removed | When shard B is swapped first |
| Hot–patterns | key block + pattern exception, or the reverse | The patterns step against the hot steps |
| Cycle | shard 1: −block(x-parent) +block(y-parent); shard 2: −exc(x) +exc(y) | Every order fails |
| Allow bundle internal | an allow moves from shard 1 (key a₁) to shard 2 (key a₂) | Between the two swaps, while a block bundle blocks the name |
| Cross-bundle | the allow bundle drops its allow and the block bundle drops its block, in one object | Whichever of the two updates first |
| Ladder stop | A (earlier) keeps a mapping of `q` and adds `@@q`; B drops its block of `q` | A's new allow with B's old part |
| Rewrite order | rewrite a, then self-CNAME b, for `q` in two parts, beside `\|\|q^`; block lines added above a | Between a's swap and b's: b keeps O's raw `seq` and sorts first (§3.2) |
| Fresh renumbering (X1) | a fresh rebuild, even of the same revision, numbering from 1 | After a hot swap: a new shard serves its number's old range, hiding `@@\|\|safe.except.test^` while `\|\|except.test^` serves (7 of 200 seeds) |

The cycle case is why the fix isn't "a safe order of whole parts". The rows apply backwards to a
revert, swapping the same parts the other way (§3.7).

### 3.2 Inside one bundle: evidence model, lemma and theorem

**Evidence model.** Read off `matcher.rs::decide` and the cold stage, for one block bundle and a query
`q` (a name or an address, plus its context):
- **block items** `blk`: block bits at the position they apply (`B_*`, `IMP_B_*`), block-kind rich
  rules whose conditions hold, block patterns, cold keys, IP block values;
- **allow items** `ovr`: `A_*` and `IMP_A_*` bits, allow-kind rich rules, allow patterns, IP allow
  values;
- **answer items** `ans`: `$dnsrewrite` rules (`@@…$dnsrewrite` included) with their stored order
  keys, and host mappings.

A scope bundle has the same model, "in scope" for "blocks" (`finish()` maps Block, Rewrite and
Mapping to InScope). An allow bundle has only allow items: any match allows.

**Lemma (decision).** The bundle blocks `q` iff it has no effective rewrite and either:
- the lowest level among the hot items matching `q` is a block level (IMP_A 1 < IMP_B 2 < A 3 < B 4,
  lower wins; allow and block never share a level); or
- no hot item matches, and a cold key matches.

Host mappings never prevent a block inside the bundle: hot blocks decide before mappings, and a cold
block beats a mapping. A mapping is answered as a block when `host_mapping_rewrites(qtype, ips,
null_ip)` is false (an AAAA query against an IPv4-only mapping, other query types, any block
response but `NullIp`), and always at the response stage. So for a given query type and block
response a mapping is an answer, which stops the ladder, or a block; either way an allow item
suppresses it and a block item replaces it. With `ans` fixed, "blocks" only grows with `blk` and
only shrinks as `ovr` grows, at both stages.

**Invariant** (block and scope bundles; allow bundles rely on §3.5's tier rule). Let `V` be the
bundle's participating heads since the last completed config swap: those in `R` (whose parts are
active when the attempt starts), the current target, and every head whose items a layer or union of
the bundle still holds; `BundleParts` reports them all (§6.8). Every published state `S` satisfies:
1. `blk(S) ⊆ ⋃_{H∈V} blk(H)`;
2. `ovr(S) ⊇ ⋃_{H∈V} ovr(H)`;
3. `ans(S) = ans(H)` for every `H ∈ V`.

**Theorem (bundle).** If the invariant holds and every head in `V` leaves `q` unblocked, so does
`S`. Proof: suppose `S` blocks `q`.
- By (3), `q`'s rewrite candidates are the same in `S` and every `H`, so no `H` has an effective
  rewrite either.
- **Case A.** `S`'s lowest hot level is a block item β. By (1), β belongs to some `H` and matches
  `q` there. `H` doesn't block `q`, so its lowest level is an allow α with level(α) < level(β). By
  (2), α ∈ `ovr(S)`, so `S`'s lowest level is below β. Contradiction.
- **Case B.** No hot item matches in `S`, and a cold key κ does. By (1), κ belongs to some `H`,
  which doesn't block `q`, so `H` has a hot item matching `q`, the lowest an allow α. By (2), α
  matches in `S`. Contradiction. ∎

**How each publication keeps the invariant** (layer mode):
- **Phase 1** attaches the layer `L = L_existing ∪ ⋃_{H∈R∪{new}} overrides(H)`, reading `R` from
  each part's `head`. `S` is the current parts plus `L`, so (1) holds and `L` gives (2). `L` doesn't
  change until phase 3, so it covers every head in `V`.
- **Every later step** (§3.5): the head step (unchanged parts relabelled), a part or split/merge
  group swapped, an IP shard removed, a cold shard put in front of its previous one, or the cold
  settle. Each item in `S` belongs to one version of its part, so to a head in `V`; the cold union's
  new-wins rule picks a new value. (1) and (2) don't depend on where an item lives: a key moving
  between shards or tiers can briefly be in two places or neither, which only shrinks `blk(S)`, and
  `ovr(S) ⊇ L` regardless.
- (3) does, since a rewrite in neither part would let a block through. It holds because placement is
  a pure function of the item and step 0 keeps numbers to one range (§1.2): equal answer sets mean
  every part, and every split/merge group (swapped at once), holds the same answer items in each
  head. The planner asserts it (equal `hash_seed` across `V`, the same shard map apart from
  split/merge groups), else the bundle stages.
- (3) also needs equal order keys. A rewrite candidate carries the `order` of its own part's head's
  `rich.json` (`rich.rs:18`, `mod.rs:1383–1401`), and `sequence` compares raw `seq` across parts
  (`order.rs:222, 224, 250`), which a block-only edit shifts (`order.rs:68`). So core stores ranks
  among answer rules (§6.6), and equal `answers_digest` means equal keys in every head.
- **A batch** publishes the state after its last step, **a revert publication** the state after an
  earlier step (§3.5, §3.7): both keep the invariant.
- **Phase 3** (the config swap) drops `L`; after a failure, the revert's last publication does.

**Fast path.** Every head in `R ∪ {new}` has the same `overrides` blob id and `answers_digest`, and
no layer is attached: none is needed. By placement purity every part and group holds the same allow
items in each head, so `ovr(S) = ovr(H)` at every step. The pinned HaGeZi lists have no `@@` lines,
so their updates take it at no cost.

**Answers aren't monotone.** `merge_rewrites` takes the first CNAME, and a self-CNAME falls through to
the block levels, so a union of both revisions' rewrites isn't safe. An answer change stages (§3.3);
modelling the merge order and putting answers in the layer was judged unsafe.

**Allow bundles** use union mode instead of a layer: a lookup matches if the current parts or any
retained version match. A tier 1 swap keeps the replaced part as a retained version until phase 3,
or until a revert puts it back (§3.7): the one kind of replaced part not freed after its batch. With
overlays the bases are shared, so a retained version mostly holds old overlays; a base replacement
retains the old base, which the planner counts.

**What the bundle theorem doesn't cover: ladder stops.** The profile ladder returns on a bundle's
Block, Rewrite or HostMapping and continues past an Exception or nothing. An allow item suppresses a
mapping, so adding `ovr` to a bundle holding mappings can turn a stop into a continue with `ans`
unchanged: harmless for the bundle's own outcome, unsafe once something else decides `q`:
- **Across bundles:** old A maps `q` (stop), new A keeps the mapping and adds `@@q` (continue), and
  B drops its block of `q`. Both revisions leave `q` unblocked; A's layer with B's old part blocks
  it.
- **At the response stage, in one bundle:** with `response_checks: all`, old A maps `q` and holds
  `||t^`, `t` being `q`'s CNAME target upstream; new A keeps the mapping, adds `@@||q^` and drops
  `||t^`. Old answers `q` locally; new forwards it and `t` passes. With A's layer attached first, `q`
  gets Exception, is forwarded, and the response check finds `||t^` in A's old part.

In step 6 the answer rule (§3.4) stages such a bundle. Step 5 has no taint, so there a bundle with
`has_answers` in any head of `V` gets no new layer; one already attached stays until the config
swap, since dropping it brings the reported case back (§8.2).

### 3.3 Across bundles: the client-visible decision and the safe class

**The decision** (`pipeline.rs` `run`, `run_lookups`, `lookup_block`, `response_checks`;
`filter.rs::ladder`). Local answers (managed names, local zones, private reverse, forward zones) come
first and never block. Then a query in profile `P` is blocked when, in order:
1. **QB**: ladder step 3 returns Block (a block, or a mapping answered as a block);
2. **PB**: the ladder neither allowed `q` (`A`: step 1 or 2) nor answered it (`ANS`: a rewrite, or a
   mapping answered as an answer), and a lookup blocks: a provider attached `sync` to `P` has `q` in
   scope (no exclude bundle matches; every non-empty include list has a match) and its outcome
   blocks under its `fail_mode`. It is evaluated only when not `A`;
3. **RB**: otherwise, `chk` holds and a response check blocks a CNAME, address or SVCB target of the
   upstream answer. `chk` is "not temporarily allowed" under `All`, and "neither `A` nor the
   exception flag `X`" under `SkipAfterAllow`.

What decides for `P`: its bundles in ladder and scope roles, its own settings, the client tables,
the providers' settings and verdict sets, the upstream answer (its upstream group and resolver
settings), and the temporary allows.

**The safe class.** A change swaps part by part, under §3.5's protections, only where this table
allows. **Everything else is staged**, so an interaction found later defaults to staging, not to a
false block.

| Bundle action | Role, in the old or the new config | Part by part | Staged |
|---|---|---|---|
| block | `block` lists only | block items; allow items with the layer, unless the answer rule (§3.4) taints | answer items (`answers_digest` differs) |
| allow | `allow` lists only | every item, in union mode, unless the answer rule taints | – |
| block or scope | include lists only, single-list, and the provider unit not staged | block and scope items; allow items with the layer | answer items |
| allow | any scope role | – | every change: in a scope its items add provider blocks |
| any | any exclude list | – | every change |
| any | two role kinds | – | every change |
| any | no role in either config | – | every change (no profile reads it; staging is the default) |

Any bundle also stages on an `action` or `hash_seed` change, a layer over the pattern and entity
budget (§5.2), or a head in `V` missing override metadata (§3.8).

- **Role kinds:** the `allow` list, the `block` list, include (a provider's `scope.include_bundles`
  or an attachment's `include_bundles`) and exclude (the two `exclude_bundles`), from both configs.
  Validation refuses the other pairings (a block bundle in an `allow` list, an allow or scope bundle
  in a `block` list).
- **Single-list:** for every attachment of the provider, the changing include-role bundles sit in
  one of its two include lists only (the provider's or the attachment's). Within a list any match
  counts, so per-part changes stay inside the union of the revisions; across lists all must match,
  so changes in two lists can give a state neither revision has.
- **An allow bundle in a scope role** stages: tier 1 (§3.5) treats allow bundles as loosening, but in
  a scope every item puts names in scope, so as an include scope beside an allow-list bundle adding
  the same name it gives "in scope, not yet allowed" if it swaps first.
- **Exclude-role bundles** stage, with no per-part tier: a per-part exclusion would need union mode
  for a rare case. The degraded fallback uses union mode (§3.9).
- **Two role kinds** stage: a bundle can't both complete first in union mode and swap later with a
  layer, and the safe-class argument is per role.

**The provider unit.** Each provider has a unit, which stages whole or not at all.
- **Members:** its settings (`lookup_providers[id]`: `module`, `config`, `cache_generation`, and
  `settings`: timeouts, `fail_mode`, retries, recheck, the scope lists, `qtypes`, cache TTLs,
  limits, breaker), the `secrets` they reference, its verdict-set head, and every **changing**
  scope bundle of the provider: in its `scope.include_bundles` and `scope.exclude_bundles`, and in
  every attachment's `include_bundles` and `exclude_bundles` for it, in every profile, in the old or
  the new config.
- **Triggers:** a change in its settings, a referenced secret or its set head; a member scope bundle
  staging for its own reason (the table, or the closure); a tainted profile attaching the provider
  `sync`, in the old or the new config (§3.4).
- **With a trigger,** the whole unit stages: settings, set and every changing scope bundle swap
  together at phase 3. **Without one,** single-list include changes swap part by part (row 3), and
  settings and set don't change.
- A staged unit taints no profile.

Why that is enough: PB reads only `q`, the client, the provider's settings, set and scope bundles,
and the profile's attachment. An untainted profile's client tables and attachment don't change
(§3.4 rules 1, 2), and a staged unit keeps the rest until phase 3, so case (b) below holds. Tainting
every attached profile on a set change would make staging the norm wherever providers are used:
core publishes a verdict-set delta, a new object, every `lookups.verdict_delta_s` (default 300 s)
while rows change and at once on a Block (`lookups/verdict_sets.rs`). The argument rests on §3.6's
per-query snapshot (step 6 builds both); derived by reading, it is covered by the property gate
(§3.11) before step 6 relies on it.

**Theorem (profile).** Let `K = {old, new}`: an attempt not labelled degraded (§3.9) starts from the
last complete revision, or resumes its own step sequence (§3.7). For an untainted profile `P`, if
both revisions leave `q` unblocked, every published state `S` does: the owner's criterion. Tainted
profiles: §3.4.

The premises, each enforced where named:
- one snapshot per query (§3.6);
- every published state is a state of the plan's step sequence: batches skip states, the revert
  retraces them, a resume continues them (§3.5, §3.7);
- nothing outside the safe class differs for `P` (taint, §3.4);
- for every bundle of `P`: block items within the union of `K`; allow items a superset of every
  revision whose block items can be live (additive layers, allow unions keeping the replaced parts,
  allow bundles complete before block-side swaps start: §3.5);
- answer items, with their order keys, equal across `K`, placement pure, and no allow change next
  to an answer (§3.4, §6.6);
- every block has a single witness, with no AND across two changing parts (multi-list includes,
  exclude scopes and allow-bundle scopes stage);
- the staged swap is one publication (§3.5);
- temporary allows never lead to a block: one skips the lookups and all response checks
  (`pipeline.rs:832, 847`).

Proof. Suppose `S` blocks `q`, and take the term that holds.
- **(a) QB.** Let B be the bundle where `S`'s step 3 stops with Block. Every earlier bundle passed,
  and step 2 didn't allow. By the bundle theorem, B blocks `q` at some `k ∈ K` whose block item is
  live in `S`. In `k`, step 2 doesn't allow `q`: every allow bundle's union in `S` holds `k`'s
  version (old's from the start, new's once tier 1 completes, before any block-side swap), and
  `S`'s step 2 didn't allow. Each earlier bundle C passes `q` in `k`: if C blocked there, `k` would
  block `q`; if C answered there, C has answers, so by the answer rule its allow and answer items
  are equal across `K`, and C in `S` would rewrite (rewrites answer before plain allows and blocks)
  or map (it has no allow item `k` lacks). But C passed in `S`. So `k` reaches B and blocks `q`.
  Contradiction.
- **(b) PB.** `S`'s ladder neither allowed nor answered `q`, and a provider has `q` in scope in `S`
  and blocks it. If its unit is staged, `S` has old's settings, set and scope parts: take
  `k = old`. Otherwise only single-list include changes are in flight, so `q` is in scope at some
  `k ∈ K` with the same settings, set and exclusions. `k`'s ladder doesn't allow, answer or block
  `q` (as in a), so `k` blocks. Contradiction.
- **(c) RB.** `S`'s ladder neither blocked nor answered `q`, `chk` held, PB didn't, and the ladder
  blocks a target `t` of the answer. By (a) for `t`, some `k ∈ K` blocks `t`. `k`'s query-stage
  ladder doesn't block or answer `q` (as in a). `k`'s allow and exception flags imply `S`'s (unions
  and layers are supersets), so `chk` holds in `k`. If `k`'s PB holds, `k` blocks `q`; otherwise
  `k` reaches the response checks with the same upstream answer (an untainted profile's upstream
  group and resolver settings are unchanged) and blocks at `t`. Contradiction. ∎

### 3.4 Taint and closure

**The mode is per profile.** An untainted profile's changing bundles swap part by part with §3.5's
protections (fast path or layer per bundle, union mode for allow bundles). A tainted profile's are
**staged**: built while the old ones serve and published at phase 3 with the config, with no early
layer, union or transitional allow list; the units of providers it attaches `sync` stage with them
(closure, below).

A profile is **tainted** when any of these holds:
1. **A global field changed.** That taints every profile: `clients` (any entry: MACs, source ranges,
   profile, tags, names), `default_profile`, any profile's `allowed_sources`, a profile added or
   removed, `listeners` except their `limits` (DoH paths and DoT names choose profiles, and listener
   addresses feed managed answers), `cache`, `limits.max_rrset_records`, and any field not named
   here. Devices can't be enumerated (ranges, unknown devices), so a client-table change can
   move any device between profiles: if the new config adds client `tablet → kids` while `ads`,
   used only by the default profile `home`, adds `||game.example^`, the tablet runs under `home`
   until phase 3, where a per-part swap of `ads` could block a name both revisions allow.
2. **One of its own fields changed**, other than the never-taint fields below: `allow`, `block`,
   `forward_zones`, `private_reverse`, `lookup_providers` (each attachment's provider, mode,
   include and exclude lists), `sync_lookup_budget_ms`, `upstream`, `block_response`,
   `response_checks`.
3. **An upstream it reaches changed:** its `upstream` group, the group of a forward zone it lists,
   an upstream in either group, or a listed forward zone's definition.
4. **A changing bundle in its ladder** (old or new config) is outside the safe class (§3.3).
5. **The answer rule:** in its ladder, in the old or the new config, some bundle has an **allow
   change** and some bundle has `has_answers` in any of its participating heads `V` (§3.2). An
   allow change is a block bundle whose `overrides` blob id differs across its `V`, or an allow
   bundle whose head id does. `V` includes the heads a layer or union still holds, a leftover's
   included.
6. **A layer doesn't fit:** a changing bundle in its ladder needs a layer over the cumulative
   pattern and entity budget (§5.2), counted at preflight from each head's `overrides` entry
   (`pattern_cost`, `entities`, §6.6). Dropping a pattern from the layer would break the invariant,
   so the bundle stages (§3.3) whatever its role; for an include role the closure stages its unit.
7. **Closure:** a changing bundle in its ladder is staged because of another profile or a provider
   unit.

**Fields that never taint** enter no query's block decision, or act on live state of neither
revision:
- `edge` (id, name, platform), `release`, `lanca_root`;
- `logging`, `checks`, and each profile's `log`;
- `memory` (the budget; §5.2 says which value governs);
- `listeners[].limits` (connections, idle timeout, UDP payload);
- `limits.client_qps` and `limits.client_inflight` (REFUSED before a profile is chosen);
- `firewall`, `unifi` and each profile's `firewall`: they act on the served answer after the
  decision, and a firewall refusal is SERVFAIL, a non-bundle outcome for §4;
- each profile's `ttl`;
- `flush`, `granted_allows`, `revoked_allows` and each profile's `bypass`: live caches and temporary
  allows, in neither revision. A revocation can block a name at once: the operator's act, not a
  transition.

Provider fields (`lookup_providers`, `verdict_sets`, the `secrets` they reference) taint no profile
but stage the provider unit (§3.3). `bundles` (the head ids) feed the safe-class table.

**Why this answer rule.** An overlap of changed allows and answers computed by core per head pair
has no carrier: a head has no predecessor field, and core's pair isn't the one an edge crosses when
it skips an object or starts mixed (at O receiving T2, where T1 dropped A's exception next to A's
mapping and T2 only adds a block to B, it would attach a layer holding O's exception and block a
name O forwards and T2 maps). The rule reads only per-head fields the edge stores for every head it
ran (§3.8), so it works against any `V`: a leftover, a start from disk, a skipped head. Any added
**or removed** allow item changes the blob id, so it misses none, and being profile-wide it needs no
reasoning about which ladder positions an allow reaches. It stages a profile mixing an
answer-carrying bundle (a safe-search `$dnsrewrite` list) with an exception-carrying feed on every
exception change; step 6's taint count (§7) shows the rate, and per-head answer keys are the
refinement if it is too high.

**What `has_answers` is for:** the answer rule, and in step 5, before taint, the rule that such a
bundle gets no layer (§3.2). Core sets it on a block-bundle head holding any answer item (a
`$dnsrewrite` rule, an `@@…$dnsrewrite` rule or a host mapping); allow heads hold none, and scope
heads are in no ladder (`finish` maps their answers to InScope, `matcher.rs:1325`), though their
`answers_digest` is computed, since table row 3 stages their answer items. `answers_digest` says
whether answers changed (which stages the bundle); `has_answers`, whether an allow change could
bypass an answer.

**Closure.** The staged group is the fixed point of these links:
- a tainted profile stages its changing ladder bundles and the unit of every provider it attaches
  `sync`, in the old or the new config;
- a staged bundle taints every profile that has it in a ladder role, and stages the unit of every
  provider that has it in a scope role;
- a staged provider unit stages all its changing scope bundles.

The closure runs only through **changing** bundles; an unchanged shared bundle links nothing. "Old"
always means the running config and the parts active, never core's previous object.

**Theorem (tainted profile).** On the staged path, for a tainted profile `P`, every state published
before phase 3 decides each query for `P` as the attempt's start state does, and phase 3 publishes
the target. The start state is old, or for a resume a state of the same sequence, which decides for
`P` as old does; an attempt from a leftover is `after_degraded`, outside the theorem (§3.7). Proof:
each input that decides for `P` (§3.3) stays as the attempt found it until phase 3:
- its ladder bundles: the changing ones are staged (closure), and the others don't move;
- the providers it attaches `sync`: their units are staged (closure), so their settings, sets and
  changing scope bundles swap at phase 3;
- its own settings, the client tables, its upstreams and resolver settings: part of the config,
  which swaps at phase 3;
- temporary allows: live state, which never leads to a block (§3.3).

Each query reads one snapshot (§3.6), so it sees all the start inputs or all the target inputs. ∎

The provider link costs little: scope bundles are small with no cold part, and rule 1 already stages
everything on a client-table edit. A block-only feed update changes no `overrides` blob or answers,
so it taints nothing and takes the fast path; a verdict-set delta arriving with it stages only that
provider's unit.

### 3.5 Phases and batches

The plan is a **step sequence** in phase order. A step is the smallest unit safety allows: the
**head step** (head id, `head_layout`, the fast-path set, `Cold::NotLoaded` when T adds a cold part,
unchanged parts relabelled to the new head, cold base included: `mod.rs:1367–1425`), one part (an
IP shard removal included, `mod.rs:1620–1636`), one split/merge group, one cold settle, or the
staged step (the staged group with the config, at phase 3). §3.2–§3.4's theorems cover every state
the sequence reaches. The edge publishes it in **batches** sized by the free headroom: one
mechanism, forward, in a revert (§3.7) and in the low-memory fallback (§3.9).

**Phase 0, preflight** (§5). From heads alone the edge computes `R` per bundle, the taint, the staged
group, the step sequence and the batches. A staged step over the free headroom makes the activation
a degraded transition (§3.9); one part over it is refused at stage `budget`, nothing fetched.

**Batches.** A batch is a run of consecutive steps: the edge builds their new parts unpublished, then
publishes the state after the last in one `active.store`.
- **Size.** A batch takes steps while its peak (the resident state, its new parts, their largest
  `scratch`, and what stays retained) and the peak of undoing it fit the headroom with a margin
  (§5.2). Its first step only has to fit going forward, as one part does today.
- **A step whose undo doesn't fit** is still taken (lead decision; see Owner decisions), with
  `activation_unstaged` (`revert_headroom`) naming the step, both peaks and the headroom. The
  attempt stays normal, held to the gate; a revert reaching that step without room follows 15:12
  (§3.7). Only pinned parts, or an O `scratch` or `rich.json` larger than T's by more than the
  margin, cause it.
- **Freeing.** After the publication, the batch's replaced parts are freed once the queries holding
  them finish (`wait_freed`), on one shared deadline for the batch, not `WAIT_FREED_MAX` per part:
  one stuck query pins every part of a batch. A part past the deadline stays counted, and the next
  batch is planned with it.
- **Why it is safe.** Every published state is a state of the step sequence; batching only skips
  states, needing no argument of its own.
- **All at once.** When everything fits, the sequence is one batch: the attempt publishes only the
  target, through the same code, with no layer or union, at a peak of the resident state plus every
  new part.

**Phase 1** is the first batch's first step. `converged` is cleared before live state changes, so a
rollback to the previous object re-runs the activation instead of reporting it applied. Every
per-part bundle with an allow change gets its layer `L`; every per-part allow bundle enters union
mode. `activation_started` is emitted (§4) and the journal starts (§3.7). Tainted profiles get
nothing. Residents no config names are unloaded first, as `fit` does today (`mod.rs:909–923`).
Bundles the target adds load as steps of their own before phase 3 (in the degraded fallback first,
§3.9); no profile refers to them until then (record 0033).

**Phase 2, per-part steps, in tiers.** A failure at any step starts the revert (§3.7).
1. Allow bundles in union mode, each until all its parts are at the target. Union mode gives
   `⊇ old`, not `⊇ new`, until the bundle has swapped, so no block-side part may change before the
   tier ends. A batch may span the end of tier 1 and the start of tier 2: its publication has every
   allow bundle at the target.
2. Block bundles and include-role bundles, with their layers, in #119's per-bundle order (§1.2).

Each per-part bundle publishes its **cold settle** as its last phase 2 step, under any layer,
as `activate_bundle` does today (`mod.rs:1661–1687`): the cold union without its `previous`
(`ColdPart::settled`), or, for a head with no cold part, no cold part at all
(`Bundle::drop_previous_cold`). So no old cold item, which would bring the reported case back, is
reachable when phase 3 drops the layer. The cold previous is freed after the settle's batch, after
`cold_base.remove`.

The staged step comes last, so its memory adds to no other phase 2 step; its batch may hold the last
ones.

**Phase 3, one `active.store`,** the last publication, holding the staged group's parts, the target
config and its `DnsRuntime` (profiles, clients, zones, managed answers), and the lookup registry,
provider settings, verdict sets and upstream pool with its generation (§3.6). It drops every layer,
every union's retained versions and, in the degraded fallback only, the transitional runtime.
`complete` is written here for every bundle of the target, by no earlier writer (§3.7), with the
partless `ACTIVATED` event, so `previous` stays the last complete head until then. Then
`activation_completed` is emitted, `converged` is set and the journal is dropped. Phase 3 is the
commit point: nothing after it reverts. The retained versions and the staged group's replaced parts
are then freed, on one shared deadline.

Every publication runs `swap`'s side effects (`versions`, `publish_not_loaded`, `cold.health.sync`,
`mod.rs:591–612`) under the activation lock and rewrites `active.json`. An object with nothing to
protect still emits both boundaries.

### 3.6 Snapshots

A query takes one `ActiveState` snapshot at its start and reads only it.
- **Immutable per snapshot:** bundles, profile, scope, provider settings, the verdict-set `Arc` (base
  plus overlay, never mutated after publication), the upstream group and its generation, the
  cache-key generation, and the resolver settings that affect answers. The new registry and sets are
  built first and published in the config's `active.store`.
- **Shared:** the provider RAM tier and admission limits, keyed by `(provider, set generation)`; an
  in-flight call stores its result only if its generation is still current (today's `epoch` rule,
  extended to generations), so an old call can't land in the new tier. RAM invalidation
  (`activate_set_delta`) runs per generation, on the snapshot's client.
- **Upstreams:** cache lookup and dispatch take the snapshot's group and generation; a cache-miss
  query held across the swap uses the old upstream throughout.
- **Reclaim:** an old generation's clients, sets and tiers drop with the last snapshot holding them;
  the planner counts them until then.
- **Logging:** each query record carries its snapshot's ids (attempt id, publication id) for §4.

### 3.7 Failure and the automatic revert

A failed activation goes back to the last complete revision O by itself, reloading the old parts
from the edge's store (owner decision); no admin acts on an alert first.

**The journal.** From phase 1 to phase 3 the edge records per published batch: the parts replaced
(head and part, and whether the old part is still in memory: an allow union's retained version, a
cold previous half, a part past its deadline), the parts built, what was attached or dropped
(layers, union modes and retained versions, the transitional runtime, cold previous halves a settle
dropped) and the `active.json` entries rewritten. It holds ids, not parts, in `BundleManager` under
the activation lock, surviving a supervisor restart of the convergence task (`run_refetch`,
`mod.rs:2539–2544`). From it the edge rebuilds every published state exactly, relabelling a reloaded
cold previous half as the head step does (`mod.rs:1405–1419`; the labels feed `versions`,
`matcher.rs:846`). Live state of neither revision (temporary allows, `flush`, the provider RAM tier,
the resolver cache) isn't reverted.

**A failure** is any error before phase 3: a fetch, a `verify`, an allowance, a `wait_freed` re-plan
that no longer fits, the staged build. A failing batch publishes nothing (a multi-step one failing
at its allowance is first re-planned as single steps), so the edge serves the state after the last
published batch, k. Then:
- it emits `activation_failed` (the existing kind, with §4's window fields), reports `reverting`,
  and drops the failed batch's parts;
- **it undoes the published batches in reverse order,** k down to phase 1, each republishing the
  state before it: replaced parts come back, reused if still in memory, else reloaded from the
  store, with the attachments as they were;
- every state it publishes is a state of the attempt's step sequence, proven safe for (O, T) going
  forward, so **the revert needs no ordering logic of its own**;
- it is batched by headroom too: it may undo several batches at once or, with less headroom than
  forward, stop at a step state between two forward publications;
- its last publication is O exactly: the edge emits `activation_reverted`, clears `reverting`, frees
  the target's parts on one shared deadline, drops the journal and sets `converged` back to O;
- core is only a fallback, for a stored blob that fails `verify` or is missing, and for what O
  fetched in UniFi's memory-only window (10 minutes after start, `store.rs`), which keeps nothing.

A failure before the first publication has nothing to undo. Either way the loop retries the target
on its backoff (`retry_at`).

**Memory during the revert.** Undoing batch k builds O's parts over the state after it, so its peak
is batch k's forward peak with O's `scratch` and `rich.json` (§5.2) for T's; old parts still in
memory cost nothing. A revert that fit at preflight fits again unless memory changed or the step was
taken with `revert_headroom` (§3.5). It uses its forward attempt's budget, retracing states within
it.

**A newer target waits.** Neither a running attempt nor its revert is interrupted (today's loop
fetches only between rounds, `convergence.rs:742–775`); a newer target then runs normally, from O. A
target equal to O during a pending revert is that revert.

**A revert that fails** (owner decision, 15:12 UTC) publishes nothing either, so the edge still
serves a step state: safe for (O, T), but a **leftover**, and still `reverting`.
- A permanent failure (refused at `budget`, or a stored blob failing `verify` with an HTTP 404 from
  core, §5.3), or three failed tries, raises `recovery_unavailable` once, an operational alert. The
  edge keeps serving.
- A `budget` shortfall within the bytes stuck queries pin (parts past their deadline) isn't
  permanent: the revert waits one more shared `wait_freed` deadline, re-plans, and alerts only if
  the step still doesn't fit.
- It retries on the loop's backoff after a transient failure (a network error or a 5xx on the
  fallback fetch) and after a `budget` refusal, then also whenever the headroom grows. A `verify`
  failure with a 404 stops it.
- Until the alert a newer target waits. After it, each retry tries the revert first; if that still
  can't run, the loop's target runs if it fits: T itself **resumes**, a newer target runs
  `after_degraded`, one that doesn't fit waits.
- **A resume** runs T's own plan on from the serving state, with the same pair (O, T) and journal and
  a new attempt id. With the journal pending (no restart since) it publishes only step states of T's
  sequence, so it is a normal attempt held to the gate, unless T's was degraded. If it fails, its
  revert continues towards O.
- An edge out of memory (detection, restarts after a kill mid-attempt, freeing RAM, a controlled
  reboot): issue #56, decision record 0230.

**Leftovers.** A leftover is a served state that isn't a complete revision while no attempt or
revert runs: what a failed revert leaves, or a `start_from_disk` fallback. Every attempt from one,
but a resume, is degraded with reason `after_degraded`, even when it fits: it raises
`activation_unstaged`, status and events call it degraded, and the gate holds it only to its end
state. Its journal continues the pending one: if it fails, its revert undoes its own batches and
goes on towards O; with none pending (`start_from_disk`) it stops at the leftover. The next
completed config swap ends the leftover, the label and the journal. `transition_open` is set while
layers or unions are attached: in an attempt, a revert, or under a leftover.

**Other writers.** While a journal is pending (phase 1 until phase 3 or `activation_reverted`, a
leftover's too), only it publishes bundles and only phase 3 writes `complete`. `follow_locations`
(`mod.rs:1952–2032`; `complete_head` at 2020) and `unload_for_placement` (`mod.rs:2574–2591`) leave
bundles alone until it drops (`follow_now`); a cold part whose storage went away fails open
meanwhile (fewer blocks, never more), and verdict-set placement goes on. `activate_bundle`'s early
return (`mod.rs:1286–1296`) writes nothing. So the SSD returning under a leftover can't mark T's
head complete, nor a later `start_head` push O's head out of `previous`.

**Restart.** `start_from_disk` (`convergence.rs:593–628`) runs the newest stored config, O: T's is
persisted only once it runs (`convergence.rs:1021–1023`), and `disk_config` takes heads from
`Record::maps_for` (`mod.rs:959–968`), pushed at the config swap (`mod.rs:1253`). Each bundle loads
whole from the store, else from core; nothing resumes (the journal is in memory). d309166's fallback
(`mod.rs:1117–1124`) needs `active == h`, so never applies mid-attempt. Step 6 replaces it: a bundle
whose O head loads from neither serves the record's `active` head, whole from the store, else is
left out, like a bundle the edge doesn't hold today (`filter.rs:348, 363, 409`). Either is a mixed
state that can false-block: it raises `activation_unstaged` (`start_from_disk`) naming bundles and
heads, serves a leftover, and core judges it (§4). O's config ran before, so a restart never refuses
every query; an older stored config runs only when O's can't (today's loop), with the same event.
A restart after the kernel killed the edge mid-attempt doesn't retry T at once and forever: the
edge counts attempts on T's config and heads it didn't live through, waits, runs the next step by
step, and refuses T after three (issue #56, decision record 0230).

**Store retention.** **O's blobs stay on disk until a later revision completes** (a completed
config swap), as do those of every head a journaled state holds. At d309166 `gc` runs only after a
completed config swap (`mod.rs:1262–1263`), keeping each bundle's `active` and `previous` heads
(`mod.rs:2375–2401`), and `start_head` makes the old head `previous` only if it was complete
(`record.rs:161`). But `complete_head` runs at the end of each bundle's steps (`mod.rs:1705`),
before the swap: after a failed attempt that completed bundle B, a newer target makes B's failed
head `previous`, and O's head drops out of what `gc`, `prune_heads` and `heads_to_keep`
(`mod.rs:2179`) keep. Step 6:
- moves `complete_head` to phase 3, so a changed bundle's `previous` stays O's head across a
  failure, a revert, a retry and a resume;
- rewrites `active.json` at each revert publication, the last setting each bundle back to O's head,
  `complete`;
- gives `BundleRecord` `held`: when `start_head` replaces an incomplete head whose parts still serve
  (an `after_degraded` attempt), that head moves there; `gc`, `prune_heads`, `heads_to_keep` (as
  needed) and `BundleHave` keep it, and the config swap clears it;
- runs no `gc` after a revert, so the failed target's files stay for the retry;
- leaves `maps_for`, `disk_config` and verdict-set records alone (sets change only at phase 3,
  `mod.rs:1846`). Core keeps O's blobs as is: a version stays in use while an edge's config names it
  or the edge lists it (`compiler/retention.rs`).

**Cleanup.** `drop_refused`, `fit_bytes`, `prune_heads` and `gc` keep every bundle and part the
serving state references and every part a batch is building, which `fit`, the second check, counts.
A target failing preflight permanently leaves the serving state alone.

**Events.** `activation_started` and `activation_completed` enter `picket_api::logs::event_kind` and
core's `known_event` (`logs/ingest.rs`) in step 6b; `activation_reverted`, `activation_unstaged` and
`recovery_unavailable` in step 6. Boundary events (those two, `activation_failed`,
`activation_reverted`) go out once per attempt, never deduplicated, since each retry has its own
window (`Convergence::fail`'s dedupe, `convergence.rs:1058–1080`, keys on the attempt id). Only the
alerts dedupe: `activation_unstaged` per attempt and reason, `recovery_unavailable` per leftover.

### 3.8 Edge-local override metadata

Fast-path activations need no `overrides.bin`, and core may drop an old head's blob before an
offline edge returns, so on **every** head activation the edge fetches and keeps `overrides.bin`
(small) and stores `(head id, overrides id, answers_digest, has_answers)` on `Bundle` beside
`head_fast_paths`, not only in `HeadCache`. Core keeps the overrides blobs of every head an online
edge reports in `have`. If a head in `V` lacks its metadata or its blob (a start from disk with lost
files), the bundle stages.

### 3.9 The degraded transition

When a required staged step doesn't fit the free headroom, the activation is a **degraded
transition** (owner decision, 16:02 UTC: "Proceed, alert on false blocks"):
- The edge splits the staged group: its bundles swap part by part, in §3.5's tiers and #119's
  per-bundle order, batched by headroom, with the per-part protections that fit:
  - layers for the block-role allow items;
  - allow unions;
  - exclude-role bundles in union mode (`filter::excluded_by` matches if either version does;
    `previous` drops at phase 3). Union mode protects only the allow list and the exclude role: a
    bundle that is also in a block list or an include scope swaps there with no protection, like
    any bundle with two role kinds (below);
  - the **transitional runtime**: each profile's allow list as the old list ∪ the new list,
    published in the journal by the step after the target's new bundles load. Only this fallback
    uses it: on the staged path it can bypass an answer (with `response_checks: all`, an allow-list
    bundle the new config adds lets `q` past an old rewrite to the response checks, where an old
    block on the CNAME target blocks it).
- The group's provider units swap with the config at phase 3, their changing scope bundles part by
  part with the rest.
- It emits `activation_unstaged` (reason `headroom`) with the bundles, parts, taint reasons, planned
  peak, headroom and any protection dropped. Status, events and docs call it a degraded transition.
- The config still swaps at phase 3, where every protection drops.
- If one part doesn't fit, or a whole-head change doesn't fit as one step (a `hash_seed` change or a
  fresh head, loaded whole, `mod.rs:1307–1361`; an action flip, at the head step), the activation is
  refused at stage `budget`, with no payload fetched and no `activation_unstaged`. The reason names
  the step, the part and the peak against the budget (record 0033's "report which part blocks
  progress"); `edges/status` maps it to the rollout reason `over_budget` (`rollout.rs` already maps
  stage `budget` to `OverBudget`).

**What it can do,** plainly: while the split group swaps, it can **block a name both revisions
allow** (`transition_false_block`, alerted) and false-allow, in the staged cases: answer changes,
action flips, ladder and profile changes, client-table changes, scope changes with their provider
unit, and bundles with two role kinds. The owner accepts this for this path only. Profiles with no split bundle in their
ladder and no attached provider whose unit was split keep the guarantee, and **the normal path keeps
the never-false-block guarantee**. Core's check (§4) measures every window.

**Its revert.** A failed degraded attempt reverts like any other (§3.7), but retraces degraded
states, so the revert has the same exposure until it completes and is labelled degraded too, as is
an attempt from a leftover (`after_degraded`, §3.7).

**How often.** Part by part, the normal peak is one batch over the resident state, so only a staged
group too big for the headroom degrades. The staged cases stage, and core must rebuild a base when
the chain reaches `MAX_CHAIN_DELTAS`, a delta exceeds `MAX_OPS`, the overlay would pass
`MAX_OVERLAY_ENTRIES`, the base passes the age backstop, or a shard has no previous base
(`assemble.rs`); a rebuild in a staged bundle makes its group large. Offline edges jump to the
latest object, and `overlay_budget_mib` can force compaction. Step 6 counts `activation_unstaged` by
reason (§7), which shows how often.

### 3.10 What is given up

- **Transient false allows** through the activation and its revert, from layers, unions and (in the
  fallback) the transitional runtime: one revision's allow can override another's block. Accepted by
  the owner; §4 measures them. Rule moves between block bundles stay as record 0033 accepted: a
  possible false allow, never a false block.
- **An extra probe.** While a layer is attached the matcher probes it, small and filtered, once per
  suffix, and the IPv4 fast path is off (`refresh_fast_path` returns false): the layer can hold
  allows that defeat a set hit.
- **Memory** (§3.5): one batch over the resident state, within the headroom, as is the staged group;
  retained versions and layers until phase 3.
- **Time and disk** (§3.7): a revert takes about as long again, while a newer target waits; O's and
  the failed target's blobs stay until the next completed config swap.

<!-- split -->
### 3.11 The parity gate

**Reference.** `picket_rules::matcher::BundleMatcher` runs directly on each revision's parsed rules,
with the same policy settings and `QueryCtx`. It is pinned to the Go oracle by the parity baseline
(record 0013, #151).

**Observation point.** Under `testkit`, `BundleTuning.observe` receives every `Arc<Bundle>` `publish`
or `swap` installs, and every publication of an object takes a whole `ActiveState` snapshot.

**Assertions.**
- **At every complete revision** (full load from disk, delta replay, after an activation or a revert
  completes), the edge's result **equals** the revision's reference for every corpus query: block,
  exception, pass, host mapping with its addresses, and rewrite answer. A reader that loses a
  genuine block fails here.
- **At every intermediate publication of a normal activation, forward and in its revert:** if every
  participating complete revision (`K`) leaves the query unblocked, so does the edge's
  client-visible result. The check runs on the DNS pipeline, not on `Outcome`: a scripted upstream
  answers each query with a fixed CNAME chain and addresses, so the response stage runs, and a host
  mapping on a CNAME target or an answer address counts as a block there. Provider lookups use fixed
  cached verdicts, except where a case changes one on purpose.
- **Every step state:** each case runs once with one step per batch, so every state is published and
  checked, and once with the planner's batches. Each revert publication equals the forward state at
  the same step (parts by head, attachments, `versions`), and the last equals O.
- **Rewrites are gated:** at an intermediate publication an answer must be one of the participating
  revisions' answers, or none, which catches an `answers_digest` omission; at every complete revision
  `has_answers` is true on every head the reference answers for.
- **Degraded transitions** (`after_degraded` attempts included) and their reverts aren't held to the
  intermediate assertion; their cases assert the fallback happened, `activation_unstaged` was
  raised, and the completed state equals the target (or O after a revert).

**Corpus per case,** generated from both revisions' keys:
- every key `k`, plus `sub.k`;
- a near miss with the label glued on (`notexample.com` against `example.com`), `k` with its last
  byte dropped, and `k`'s parent;
- exact-only rules queried at a subdomain;
- names under every exception, including `$important`, in `$client`, `$ctag`, `$dnstype` and
  `$denyallow` contexts;
- the blocks a delta removes;
- the forced-collision names.

**X1** (step 0, then step 1's gate): fresh rebuilds of the same and of a changed revision, with
`@@||safe.except.test^` and `||except.test^` in different shards, and a head reusing a number for
another range, leave `safe.except.test` unblocked at every publication; the reproducing seeds stay
as fixed cases.

**Within-bundle cases** (step 5): §3.1's first five rows (reported, addition, hot–hot, hot–patterns,
cycle); a split carrying an exception between shards, and a merge; hot → cold and cold → hot moves,
never in neither (the existing test stays); a start state left mixed by a stuck earlier activation;
a request held across a swap (the existing scripted hold); a corrupt or wrong-base replacement after
an earlier swap, where the layer stays, then a valid retry completes with the correct head ids;
§3.2's response-stage case, with no layer in step 5 and the intermediate assertion from step 6;
§3.1's rewrite-order row on the fast path, both directions.

**Object-level cases** (step 6), each both ways with ample headroom unless stated. First, **the
ladder stop** (A keeps a mapping of `q` and adds `@@q`, B drops its block of
`q`; B's swap delayed and A's held). Then:
- the rest of §3.1; an allow bundle added with a block it covers; allow and block removal and
  addition in one object; an allow moving to a new allow bundle;
- `SkipAfterAllow`: B0 adds `||bad` while B1's `@@q` is staged; an action flip; a `block_response`
  change with a mapping removal; an answer change in bundle 1 with a block change in bundle 2
  (staged, rewrites gated); an allow bundle adds `q` past an unchanged mapping while a CNAME-target
  block is removed; §3.2's response-stage case, which the answer rule stages;
- an include scope adds `q` while the set goes from block to clean (one unit); an exclusion moving
  from E1 to E2; a verdict-set delta with a block-only feed update (feed per part, set at phase 3);
- a query held across the swap whose profile and verdict change; a cache-miss query held across it
  uses the old upstream throughout; the client table (`tablet → kids` while `ads` adds a block, a
  `/32` inside a `/24`, a MAC entry matched by range, `allowed_sources` widened, `profile: None`);
- **a tainted profile's provider scope:** P has `allow = [W]`, `block = [B]` and provider Π attached
  `sync`; Π's `scope.include_bundles = [X]`, and Π's set holds Block for `q` and doesn't change. W
  and X both add `q`, and P is tainted by a field change. Π's unit stages with P, and `q` is
  unblocked at every publication. Variants: B adds a mapping or rewrite for `q`; a client entry
  moves a device from `home` (which attaches Π) to `kids`; the attachment's own include list changes;
- a skipped head (O → T2, T1 having dropped A's exception next to A's mapping); a tainted profile's
  allow list gaining an unchanged W next to an old rewrite; an allow bundle as an include scope
  beside an allow-list bundle adding the same name; a layer over the pattern budget; an old head's
  `overrides.bin` gone;
- **batches:** ample headroom gives one publication, equal to the target; headroom for one step
  publishes every step; in between, a batch spans the tier boundary;
- **a failure reverts:** W adds `q` and B adds `||q^`; after W and B's shard swap, a later part
  fails. Every revert publication leaves `q` unblocked and equals the forward state at that step; the
  last equals O's reference with nothing fetched from core, memory returns to the start figure, and
  a rollback to O is already applied. Also: a failure in tier 1, in the staged build and before the
  first publication; a restart mid-attempt and mid-revert loads O, or, with O's head lost and core
  unreachable, the record's head or nothing for that bundle, labelled `start_from_disk`; a newer
  target mid-revert waits, then runs from O; a larger O `scratch` narrows the batch; a step whose
  undo can't fit raises `revert_headroom`;
- **a revert that fails:** refused at `budget`, it raises `recovery_unavailable` once and serves a
  step state, `q` unblocked (a shortfall within pinned bytes first waits a deadline, unalerted); T2
  waits until the alert, then runs `after_degraded` if it fits; T resumes as a normal attempt,
  checked at every publication; the SSD returning publishes nothing and keeps O's head `previous`;
  retries open their own windows; freed memory lets the revert complete; a `verify` failure with a
  404 stops it, a transient one retries; with core unreachable it completes from the store; a failed
  `after_degraded` attempt undoes its own batches and continues to O, the earlier target's blobs
  kept as `held`;
- a target that fails preflight permanently: O keeps serving and `transition_open` is clear;
- **over the bound:** a staged group over the headroom is split, raises `activation_unstaged`
  (`headroom`) and reaches the target; a degraded attempt that fails retraces to O, labelled
  degraded; a single part that doesn't fit is refused at `budget` with 0 payload bytes fetched and
  no `activation_unstaged`.

**Property-based gate.** Random old and new rule sets from the parity corpus vocabulary, random shard
caps (1–64 keys) and random hot/cold placement, with every publication checked. It runs on every
`cargo test` with a fixed seed, and with more seeds under the existing `PICKET_PARITY_LIVE` switch.
Step 1 runs it on block-only transitions, fresh rebuilds included, which the lemma says are safe
once step 0 is in. **Step 6's first commit extends it**, expected-fail until step 6's code passes,
to object-level transitions with config changes (client table, allow and block lists, provider sets
and scopes, a tainted profile with an attached provider), random headroom (so random batches), a
failure at a random step with every revert publication checked, then a second target or the
rollback, and a skipped object, each checked against every participating complete revision. It
would have found the client-table, retained-version and skipped-head cases.

**Real feeds.**
- The pinned HaGeZi Ultimate revisions ab2e0f4 → fa79f66 (965 added, 3,135 removed) exercise the fast
  path, in one batch and in many.
- The layer needs override changes: HaGeZi ab2e0f4 plus the record-0013 AdGuard DNS filter (`@@` and
  `$important` rules; bytes recorded by the manifest, no upstream commit) minus a seeded 10% of its
  rules, against fa79f66 plus the whole filter, both directions, with a failure injected half-way.
- Both run in the live job; without the snapshot the test prints "NOT COMPARED" (record 0013).

---

## 4. The transition replay check

Core checks every activation window by replay (`logs/transition_check.rs`, new, beside
`logs/attribution.rs`): cheap (minutes of one edge's queries against two revisions), it measures the
false allows the design accepts and the false blocks a degraded transition can cause.

**Windows come from edge boundaries, not heartbeats.**
- The edge emits `activation_started`, then `activation_completed`, or `activation_failed` and
  later `activation_reverted`, each with `(attempt id, previous complete object id, target object
  id, boot, seq range)`, fast path included. Before step 6 a window runs from the first part swap to
  the config swap, and a failed one stays open until the next `activation_started`.
- **The window of attempt (O, T)** runs from `activation_started` to `activation_completed`, or
  through the failure and the whole revert (`reverting`) to `activation_reverted`; a failure before
  the first publication ends it at `activation_failed`. Every publication from phase 1 but the last
  carries the attempt's id; the last, a complete revision (phase 3's T, the revert's O), carries
  none, and its queries belong to no window. So core judges the attempt and its revert against the
  same pair: a block only T introduced is consistent with T, not a false block.
- **A failed revert keeps the window open** until a later try ends with `activation_reverted`, or
  the next `activation_started` (a resume or an `after_degraded` attempt); so does a
  `start_from_disk` leftover. A start from disk emits no boundary event: a new `boot` closes every
  window of the earlier boot at its last record.
- Windows persist in an activation-window table, so spooled, late and partition-straddling logs
  still match.
- Each query record carries the ids of the snapshot it acquired (§3.6). Core selects a window's
  records by attempt id; the seq range only bounds the scan, so a held query logged inside the next
  window's seq range is still judged by its own attempt.
- Core pins a window's previous complete and target revisions (heads, `feed_runs`,
  `bundle_versions`) and both endpoints' verdict-set heads until the window is checked or its logs
  pass retention. A revision a leftover still holds parts of stays pinned, with its set heads, until
  the window of the attempt ending the leftover is checked. A revision core no longer holds makes the
  check `unavailable`, as attribution does.

**Replay inputs.**
- Each logged query in the window is replayed from the activating edge against the attempt's
  previous complete revision and its target with the existing machinery: `replay::BundleAt` at each
  revision's heads, response-stage evidence from the referenced answer.
- Provider verdicts from verdict sets are replayed from **each endpoint's set head**, not from the
  logged verdict.
- `PublishedConfig` deserializes bundles, provider scopes, forward zones and listeners, so the
  replay sees roles and profile choice.
- Attribution's ladder includes the layers' heads (`BundleParts.transition`), the retained union
  versions (`BundleParts.previous`) and, in a degraded transition, the transitional allow bundles
  `Versions` records (§6.8).

**Three results per query:**
- **determined and equal:** nothing raised;
- **determined and different:** an alert:
  - the edge blocked a query both revisions leave unblocked: operational alert
    `transition_false_block`, with the records as evidence;
  - the edge let through, rewrote or mapped a query both revisions block, or answered with a rewrite
    neither revision gives: security alert `transition_false_allow` (`AlertType::Security` exists,
    and security alerts keep evidence);
- **indeterminate**, never alerted: the evidence doesn't fix both endpoint decisions. This covers:
  - query-stage blocks without upstream or lookup evidence (the block returns before the upstream
    request and the lookups);
  - a live provider verdict the query didn't log;
  - response-stage temporary allows (the record gains a `temp_allowed` marker);
  - `cold_unchecked` reads, through attribution's edge view;
  - non-bundle outcomes: forward, local, temporary allow, SERVFAIL (a firewall refusal included),
    refused, ANY;
  - truncated or missing answers (`truncated`, `answer_missing`).

**Leftovers.** Only a leftover gives a mixed window (§3.7); a resume is judged against (O, T). An
`after_degraded` attempt reports against its pair (O, T2) and a **mixed-state** classification
across every revision that took part: a block the pair leaves unblocked but a failed target still
active gives is raised as `transition_false_block` with `mixed_state` set and that revision named.
Each query is judged by the attempt it started under, so a later target can't hide an earlier
attempt's false block. Before any attempt, a `start_from_disk` leftover's queries carry its
`activation_unstaged` event's id and are judged against O, classified the same way for the heads it
serves from other revisions.

**Reporting.** Each window reports checked, determined and indeterminate counts; the alert says how
many were checked. The alert docs state the limits: only logged queries are seen (a
profile with logging off or sampled is checked as far as its records go), and a `LogLevel::Blocked`
profile reports allow-side coverage as zero. (Superseded by decision record 0043: the replay gets
every query of a window whatever the query log keeps.)

**Evidence.** A one-shot snapshot of the window's records goes into `alert_evidence`, not a standing
`EvidenceRule` (which would backfill 72 h of the domain across all edges). The catalogue lets
`transition_false_block` keep record evidence, and its counting test is updated.

**Tests** (step 6b, on scripted windows):
- a degraded window raises `transition_false_block` for the ladder-stop case; a seeded
  allow-both-block record raises `transition_false_allow`; a clean window raises nothing; a window
  of only indeterminate records raises nothing and reports them separately;
- a held query logged in the next window's seq range is judged by its own attempt;
- a reverted attempt: a block only T gives, logged during the revert, raises nothing, and queries
  after `activation_reverted` belong to no window;
- a failed revert: the window stays open until the next start; the `after_degraded` attempt from it
  reports the mixed-state classification, with the failed target and its set heads pinned;
- a retry opens its own window; a new boot closes the old boot's; a `start_from_disk` leftover is
  judged against O;
- spooled and late logs match their window after a restart.

## 5. Budget preflight and accounting

### 5.1 Head metadata

Core writes it; the edge treats it as a claim and enforces it while decoding (§5.3).
- Every `ShardRef`, `IpShardRef`, segment and `overrides` entry gets `ram`, the bytes the built part
  holds, and `scratch`, the transient peak while it is built.
- Every `DeltaRef` gets `ops` and `raw` (decompressed bytes).

**Where the figures come from.** Each reader allocates through an allocation function in
picket-bundle, and core computes `ram` by calling the same function on counts it already knows.
File size is no proxy, except where it is what the reader holds:
- IP bases: a new `ips::alloc_bytes(...)`, from the v4 area length, the v4 side-table count at 16 B per
  native tuple and the 256-entry directory, and the v6 run count at **48 B** per native
  `(u128, u128, u64)` tuple (40 B on disk); the reader allocates exactly these counts
  (`Vec::with_capacity`);
- overlays: `overlay::table_bytes(len, key_bytes)` (§2), including the 8-slot minimum, with
  `table_bytes(0) = 0`; overlays are built with exact capacity (or `shrink_to_fit`);
- IP overlays: 16 B per IPv4 run and 48 B per IPv6 run; a delete inside a run adds 2 runs;
- verdict overlays: `slots × slot size of VerdictRecord` plus key bytes plus the allocated reason
  bytes (`OverlayValue` already reports the value's heap);
- FSTs: the file size, which the mapped or loaded FST holds; the filter size follows from the bf8
  size;
- rich: `charge.rs`'s charged bytes on the actual `rich.json`;
- patterns: `PatternSegment::memory_usage` of the built segment;
- verdict `base_idx`: its directory bytes (0.3–4.8 MiB at 1 M records).

**Exact counts in core.** Core keeps each shard's overlay entry count and key bytes in
`bundle_shards` (a new `overlay_key_bytes` column in step 2a, beside `overlay_entries`). In step 2a
both are cumulative over ops, an upper bound, safe for the overlay budget. In step 4a they become
live figures after overwrites and deletes, computed from the chain when a delta is written, so `ram`
equals what the edge builds.

A core test builds each part kind at boundary sizes (empty, one entry, a capacity step) and checks
`ram` against the edge's `memory_usage`. `compiler/budget.rs` already estimates per-head sizes and is
reused.

### 5.2 The planner

`apps/picket-edge/src/bundles/plan.rs` (new): one pure function that both the preflight and the
activation call, so the steps checked are the steps run; the activation executes the plan rather
than re-deriving it.
- **Per bundle** (step 4a): `plan(current: &Bundle, target: &Head, cfg) -> Plan`, §3.5's steps, each
  with the parts it replaces, the parts it builds and what stays retained. Parts pair by directory
  entry, and groups are closed under range overlap, so a split or merge is always one step; a number
  naming another range (step 0's guard) makes the hot part one group. Step 4b adds the bundle's mode
  (fast path, layer, union or staged).
- **Whole object** (step 4b): the whole `ActivationTarget`: taint and closure, every bundle's steps
  in phase order, the staged step, layers, unions and what they retain, the overlay budget, the
  batches with their revert checks and journal entries (§3.7), and the degraded re-plan.

**Per-batch peak:**
- `resident`: the actual `memory_usage` of every bundle the serving state or the target names. It
  already holds each cold `previous` (`ColdPart::memory_usage`, `matcher.rs:290`), every union's
  retained versions and every layer, which `Bundle::memory_usage` gains, so each counts once.
  Bundles the target drops stay until after the config swap (#70). Both `RichSegment`s count while
  parts still use the old one;
- plus the `ram` of every new part of the batch's steps, and the largest `scratch` among them;
- plus what holds memory outside the serving state: parts past their `wait_freed` deadline (until
  freed), and old snapshot generations (clients, sets, tiers) until their last snapshot drops;
- plus, for the staged step, every staged part.

**Revert peak.** The planner also computes the peak of undoing each batch: the resident state after
it, plus O's `ram` of each replaced part not still in memory, O's `rich.json` (up to
`MAX_RICH_MEMORY`, 96 MiB, `rich.rs:60`) when no part in memory reads it, the largest O `scratch`
among them, and what is held outside the serving state, from O's `head.json` (§5.1). A batch is cut
so both peaks fit; a single step whose revert peak doesn't is taken with `revert_headroom` (§3.5,
§3.7).

Shared allocations count once, deduplicated at the **inner** `Arc` level (`KeyFilter`, the `cold.idx`
directory, FST, IP base, patterns, rich). This fixes today's double count of unchanged cold shards in
`ColdPart::memory_usage`.

**The bound and the margin.** The free headroom is the budget minus the resident memory of the state
a batch starts from. A batch's first step must fit it, as one part does today; a further step joins
only while the peak plus the margin fits. The margin is the `verify` tolerance of the batch's parts
(`max(ram / 100, 4 KiB)` each, §5.3) plus `BATCH_RESERVE`, 2% of `bundle_budget_mib` (§7 item 1).
Over the headroom, §3.5's phase 0 applies.

**Overlay budget.** `overlay_budget_mib` stays a steady-state limit on the target, as today
(`fit_bytes`, `mod.rs:855–904`): the target's bundle overlays, the other named bundles and the
target's verdict sets. Old overlays held meanwhile (a cold previous, a union's retained versions, a
layer) count against the bundle headroom, in `memory_usage`, not here: `Bundle::overlay_bytes`
(`matcher.rs:927`) leaves the layer and retained versions out, or `fit`'s overlay check
(`mod.rs:895–904`) would count them. Core compacts against the same figure, so a routine delta
touching most shards stays routine on an edge above half its overlay budget.

**Pattern and entity budget.** A layer's `OverridesPart`s, one per head, share one cumulative budget,
counted from each head's `overrides` entry (§6.6); a layer over it stages the bundle (§3.3).

**Whole-head loads** (a fresh bundle, a start from disk): the sum of `ram` plus the largest
`scratch`, plus the version it replaces if the running config names it (#70).

**Which `memory` applies.** From preflight on, the target config's `bundle_budget_mib` and
`overlay_budget_mib` govern: the operator's latest statement of what the device holds, which core's
budget checks already use. A lowered budget applies at once; since everything the running config
names stays resident until the config swap (#70), a policy change shipped with a budget cut is more
likely to degrade, so the edge docs (step 7) advise shipping a cut on its own. A revert uses its
forward attempt's budget (§3.7).

### 5.3 Behaviour

- `preflight()` computes the plan after the head check, from `head.json` and the edge's stored
  override metadata alone (`overrides` carries `size`, `ram`, `pattern_cost` and `entities`).
  **Nothing is fetched on refusal.**
- Over the headroom: degraded re-plan, or refusal at stage `budget` (§3.9). The per-step `fit()` on
  actual sizes stays as a second check, counting the parts a batch is building, which the published
  map doesn't show.
- **Enforced while decoding.** Each batch's build gets an allowance: the budget minus the planned
  resident and retained bytes. The readers take it as a `Charge` (`charge.rs`'s pattern) and fail
  with `verify` as soon as an allocation would pass it, so a wrong claim can't raise the peak past
  the budget. A built part within the allowance but over its `ram` by more than
  `max(ram / 100, 4 KiB)` is also a `verify` failure, so wrong hints show up in tests.
- The allowance covers fetch buffers, compressed input, decompression, staging maps, overlay
  construction, verification, retained snapshots and publication, and transient spikes
  (`AhoCorasick::build`, `HashOverlay::with_changes`, `RangeStage::finish`, gzip inflate,
  `dense_ok`), each charged when allocated.
- **Streamed reads.** Blobs stream to the store on disk and are read back in bounded chunks.
  `apply_chain` holds at most one delta's compressed and decompressed bytes at a time. `store.rs`
  stops reading whole bundle and verdict blobs into memory, and the revert reads O's that way.
- `fetch_bytes` is bounded by `min(caps.file, remaining allowance)`, and a 404 is a distinct
  permanent error, telling a lost blob from a network fault (§3.7, §3.8).
- The guarantee is stated as **accounted bundle memory**; process RSS is reported beside it.
- Step 4a keeps #119's one part at a time; batches arrive with step 6 (§3.5).

### 5.4 Paths that must go through the planner

Each of these steps outside the planner today and is closed in step 4a, unless marked step 6:
- `cold_base` keeps at most one `previous`; its cap keeps the old previous until the hot↔cold moves
  of both transitions have settled, rather than dropping one;
- `prune_heads` and `Bundle::versions()` walk cold shards and `previous`;
- the split and merge step becomes one swap per group, with an intermediate `ShardDir` and
  `wait_freed`; cold split/merge goes per group too;
- `wait_freed` for hot, IP and pattern swaps, per part as today; from step 6, after each batch on
  one shared deadline, skipping parts a union's retained version pins (retained until phase 3), and
  for cold after the settle's batch and `cold_base.remove`;
- the loader's `NeedBase` fallback re-plans before it fetches, as does `verdicts.rs`'s own, whose
  double decode `CHAIN_RUN` bounds;
- `from_disk`: the preflight and its `prev` fallback, with no leaks across retries;
- the step-local `rich` `Arc`;
- cold loads; fresh and `hash_seed` replacement; post-swap drops, with `wait_freed`;
- `follow_locations` and `unload_for_placement` admit loads through the planner (`cold_base` leaked
  there); from step 6 they wait while a journal is pending (§3.7).

**GC and reporting.**
- Core's `a.named` and the edge's `place_hot_files` and `place_head` include `overrides.bin`, which
  UniFi's memory-only window keeps in RAM and counts.
- Verdict manifests (`base.pages`, `base_idx`) are kept by the edge's `gc` and its page-file
  retention, and pinned by core's `verdict_sets.rs`.
- `BundleHave` reports every head in `R` and the `held` heads (§3.7), not just two. `BundleParts`
  omits per-shard maps while the parts still match the head, keeping the versions JSON under
  256 KiB.
- The verdict `base_idx` gets a `bundle_budget_mib` path in core (`publish.rs`) and an edge
  `memory_usage`.

### 5.5 Tests

Edge integration tests, with `ManualTime` and completion signals (record 0004):
- a head its metadata shows can't fit is refused with **0 payload bytes** fetched, counted by the
  mock core (today 1,055,136 bytes are fetched first: a92d0bd `results/README.md`);
- a held reader keeps a replaced shard through a one-to-eight split and a merge; the observed peak
  stays within the plan, and shared `Arc`s count once; the fits-alone refusal stays green;
- a wrong `ram` hint gives a `verify` failure; an understated hint for a large part fails mid-decode
  with the observed peak within the budget;
- understated metadata with an oversized compressed input fails within the allowance;
- retained provider and bundle snapshots are counted;
- a `wait_freed` past its deadline re-plans the next batch with the part retained; if that no
  longer fits, the attempt fails there and reverts (§3.7);
- a core test that the hints equal the edge's `memory_usage` for built parts, at boundary sizes;
- (4b, on synthetic states) batches by headroom: one when everything fits, one step each at the
  least, one across the tier boundary; revert peaks from O's hints, old parts in memory free, a
  larger O `scratch` or `rich.json` narrowing the batch, a step whose undo can't fit taken with
  `revert_headroom`; the staged step over the headroom degrades, and a plan over the budget is
  refused with nothing fetched; taint and closure, a tainted profile staging its providers' units;
  rule 6 from head fields alone; an edge at 60% of `overlay_budget_mib` plans a routine delta
  touching most shards as a normal activation.

---

## 6. Formats and codecs

Priorities, in order: edge RAM, then disk writes, disk space and CPU.

### 6.1 Versions

Each incompatible representation gets its own version. `FORMAT` (`picket_bundle::FORMAT`, today 1)
is the version of the JSON schemas (`head.json`, the base `manifest.json`, the verdict head) and moves
only when one of them changes. Each move makes core's incremental reuse gate (`build.rs`,
`prev.head.format == FORMAT`) rebuild from scratch. There are no installs, so nothing migrates; each
step resets the artifacts it names.

| Step | Version change | Why | Reset |
|---|---|---|---|
| 2a | core.db schema +1 | `bundle_shards.overlay_key_bytes` | dev core databases |
| 2b | page codec 2, for cold page files only. The page header's `format` field becomes the page codec version (its own constant); verdict-set page files stay on codec 1. `FORMAT` unchanged | front-coded cold pages; `cold.idx` is a new entry in the manifest's existing `files` map | core bundle stores, edge bundle caches, golden page files |
| 2c | verdict-set page files move to codec 2, and codec 1 is deleted; `FORMAT` 1 → 2; core.db schema +1 | the verdict head gains its manifest with `base_idx`; verdict deltas carry names; `verdict_set_overlay.hash BLOB` → `name TEXT` | dev core databases, edge verdict caches, verdict fixtures |
| 3 | delta codec 2, a version field in the binary header (JSON lines had none), for key, cold and verdict deltas; `FORMAT` 2 → 3 | binary deltas; `DeltaRef` gains `ops` and `raw` | caches, golden deltas |
| 4a | `FORMAT` 3 → 4 | `ram` and `scratch` on part references | caches, head fixtures |
| 5 | `FORMAT` 4 → 5 | `overrides` (with `pattern_cost` and `entities`), `answers_digest`, `has_answers`; answer-rule order keys become ranks (§6.6) | caches, head fixtures |
| 6b | core.db schema +1 | the activation-window table | dev core databases |

Tests that pin a version change in the step that moves it. `rich.json` keeps its own `"format": 1`:
binary rich rules are deferred (§6.2).

### 6.2 Candidates

| Candidate | Verdict | Evidence |
|---|---|---|
| Front-coded full-key cold pages | **Adopt**, with restart points every 16 rows and no row cap | §6.3 |
| Full-key hash pages ("hashfull") | Reject (control) | 69 B/key: 1.9× legacy and 5.8× front-coded ([cold pages](../benchmarks/plan153.md#cold-pages)). The evidence agrees: 9,199,616 B against 2,998,272 B at 141,561 keys. |
| SQLite cold control | Reject for the edge | 30.5 B/key at 141k keys (a92d0bd `results/README.md`). It adds a page cache per open database (2 MiB per shard in the control) and statement preparation on every lookup, and is a new edge dependency outside record 0031's per-page checksum and refetch contract. Exact lookup p99 is 24.6 µs locally, against 1.8 µs for the page primitive (evidence `components.csv`, scale13). |
| gzip binary deltas | **Adopt** for key, cold and verdict deltas, keys front-coded, if the step 3 gate passes | §6.4 |
| IP range deltas in binary | Measure separately; keep today's JSON lines unless binary wins on its own | §6.4 |
| Binary rich rules | **Keep current** (`rich.json` and the charged deserializer); defer | No comparison exists. Rich sets hold custom and modifier rules: small, but with a large format surface and parity risk. §7 item 5 would decide. |
| FST validator | **Keep current** | The node-once validator took 40.9 s / 490 MiB, against 5.2 s / 137 MiB for the current one, at 13.9M keys locally; cloud 19.9 s / 491 MiB against 2.8 s / 138 MiB (evidence `components.csv`, `dag` against `fst`). |
| Exact overlays | **Adopt** | §2 |
| Fixed partitions, retiring overlays, whole-base replacement by default | Reject | Measured against churn: each writes several times what incremental overlays at `max_shard_keys` do (decision record 0190, #118). |


<!-- split -->
### 6.3 Cold pages

Measured on real keys ([cold pages](../benchmarks/plan153.md#cold-pages)): HaGeZi TIF ∪ Ultimate, 1,091,390 keys, mean 17.6
B, one shard. Rows per probe are in-page comparisons after the single 4 KiB read every layout makes.

| Layout | B/key on disk | Pages | RAM directory | Rows per probe (hit / miss) |
|---|---:|---:|---:|---:|
| Legacy hash pages (today) | 36.67 | 9,770 | 0 | 56.4 / 55.5 |
| Hash-routed full-key pages, no stored hash | 27.60 | 7,354 | 0 | 75.2 / 76.0 |
| Front-coded, 200-row cap (a92d0bd prototype) | 20.51 | 5,463 | 118 KB | 100.4 / 95.3 |
| **Front-coded, restart every 16, no cap** | **11.92** | **3,174** | **76 KB (0.07 B/key)** | **13.5 / 13.5** |

The result holds across shard sizes: at 1,024-key shards on 282k keys, 23.8 against 38.8 B/key.

**Format.**
- Keys are sorted. Each page starts with a whole key; within a page every 16th row is a restart,
  with a `u16` offset table at the end of the page.
- A domain row is `prefix u8, tail u8, flags u8, tail`. A cold value is a plain block, so its flags
  fit in one byte, and cold page flags are validated as plain blocks. Domain keys are at most 253
  bytes, so `u8` lengths suffice.
- The per-page xxh3, seeded by identity and page number, is kept, and so is the header page.
- The new header bounds `record_count` by the front-coded minimum row size, not
  `PAGE_PAYLOAD / 18`. `page.rs` accepts `page_count == 0`: an empty base is 0 pages with an empty
  directory.
- The RAM directory holds each page's first key in one arena with `u32` offsets. It ships as a
  `cold.idx` blob in the manifest, BLAKE3-verified like `cold.bf8`.
- **Reader checks:** the directory is strictly increasing, its lengths bounded and its page count
  equal to the header's; restart offsets are in bounds and ordered; `prefix <= previous key length`;
  reconstructed keys stay within bounds. The pages fuzz target corrupts prefix lengths and restart
  offsets.
- The `PageError` taxonomy is unchanged, so `edge_cold_unchecked` and record 0031's refetch behave
  as before. The edge's `pages.rs` still takes the file length from the manifest.

**What it gives:** disk −67% against today, and the same cut for base-replacement writes; edge RAM
+6% on the cold part (0.07 B/key on top of the filter's 1.13 B/key); core writes straight from the
sorted key-set view with no per-shard sort; and two writer failure modes go (`DuplicateHash`,
`Overflow`).

### 6.4 Deltas

Measured on real keys ([deltas](../benchmarks/plan153.md#prototype)). Decode times are medians of 15 runs with the
[min–max] range, on a shared 4-CPU machine; other columns are counts. Allocation counts include
reallocations.

| Case | Encoding | Wire B | Allocations | Bytes allocated | Decode ms |
|---|---|---:|---:|---:|---|
| Real HaGeZi diff, 4,100 ops | gzip JSON lines (today) | 35,503 | 8,210 | 1,467,923 | 1.445 [1.406–1.742] |
| | gzip binary | 37,533 | 9 | 272,885 | 0.521 [0.507–0.654] |
| | gzip binary, keys front-coded | 34,321 | – | – | – |
| 100k real-key ops | gzip JSON lines (today) | 780,946 | 200,010 | 31,718,161 | 34.7 [27.2–39.9] |
| | gzip binary | 830,526 | 9 | 3,773,365 | 10.3 [9.4–12.8] |
| | gzip binary, keys front-coded | 732,447 | – | – | – |

On real keys plain binary is **6% larger** on the wire than today; only front-coded keys make it
smaller (−3% and −6%). The evidence's synthetic sequential keys had suggested otherwise. Decode
scratch falls by 81–88% and decode CPU by about 3×, both measured on plain binary; the front-coded
decoder adds one prefix copy per key, which isn't measured yet.

**Format (delta codec 2).**
- gzip of a binary header with fixed fields and no JSON: the codec version, `upsert_count u32`,
  `delete_count u32` and `key_bytes u32`. The counts replace a per-op tag.
- Upserts, then deletes, each sorted; the front coding restarts at the deletes. A domain upsert is
  `prefix u8, tail u8, tail, value varint`, and a delete has no value. A verdict op uses varint
  prefix and tail lengths, and a verdict upsert carries a `VerdictRecord`.
- The reader bounds the counts, lengths and total before allocating; decompression is bounded by
  `min(DeltaRef.raw, MAX_DELTA_BYTES)`; it checks strictly ascending keys, no duplicates and
  `prefix <= previous key length`. It streams from `GzDecoder` into an arena sized from `key_bytes`,
  and decodes keys straight into it.
- The JSON-lines key and verdict paths go (`KeyOpLine`, `VerdictOpLine`, and their line readers and
  writers). `read_lines` and `RangeOpLine` stay for IP range deltas, which get their own
  measurement; if binary wins there, their format is specified on its own.

**The gate** (step 3 starts with it and deletes nothing until it passes):
- extend `plan153_formats` with the front-coded decoder that would ship, and record its **peak live
  memory**, allocations and decode time against JSON lines and plain binary, all three at the same
  replay boundary, on the same real-key cases;
- add a live replay run (§7 item 1, deltas only).

JSON lines are removed only if the front-coded decoder keeps the 81–88% scratch saving within 10%
and isn't slower than plain binary by more than 20%. Otherwise plain binary, or JSON lines, stays,
and the decision record says which.

### 6.5 Verdict sets

- Verdict keys are log-text names, capped at 1,100 B to match `MAX_NAME` at ingest
  (`logs/decode.rs`). Verdict pages and deltas use **varint** prefix and tail lengths.
- The base uses page codec 2 with a length-prefixed record value, so pages hold fewer rows; a set
  has at most 1 M records. `rebuild_base` sorts by name.
- The checksum's `record_entry(name, value)` length-prefixes the name.
- The verdict head gains a manifest with `base_idx` (the page directory), carried through
  `verdict_set_blobs`, the edge's `verdicts.rs` and core's `DiffBase`. Its RAM (0.3–4.8 MiB at 1 M
  records) is budgeted in core's `publish.rs` and in the plan. `Manifest::from_bytes` accepts an
  empty base.
- Verdict overlay slots are sized from `VerdictRecord` plus the reason's capacity, and
  `measure_overlay` is updated to the name-keyed table.

### 6.6 `overrides.bin`, `answers_digest` and `has_answers`

Per head, core compiles the bundle's allow items into one small segment, `overrides.bin`, listed in
the head as `overrides: {blob, size, ram, pattern_cost, entities}`. `pattern_cost` is the cost of its
admitted patterns against `patterns::DEFAULT_BUDGET`, and `entities` the size of its entity table,
so the planner can count a layer's pattern and entity budget from heads alone (§5.2). It holds:
- the allow keys, each with only its allow bits and its rich index;
- the allow-kind rich rules, in the `rich.json` form, with the entity table their rules and
  `unless` clauses use; an unlinked entity is a `verify` refusal, since reading it as `rich.rs`
  does, matching nothing, would drop an allow from `L`;
- the admitted allow patterns only (`Free` or `Resident`);
- the IP allow runs; `lookup_ip` probes all three sub-parts.

It excludes `@@…$dnsrewrite` (answer-side) and keeps `NameSemantics`. It reuses the existing writers
(an exact key table, the rich and pattern subsets, an IP side table), and the edge loads it with the
same bounded readers. The blob id is the BLAKE3 of the canonical content: equal ids, equal override
sets.

**`answers_digest`** is the BLAKE3 of everything that decides an answer:
- the rewrite and mapping rules, domain and IP-run, with their keys, patterns and conditions;
- their stored `MatchOrder`, whose `seq` core sets to the rule's rank among all the bundle's answer
  rules in bundle order (global, not per gram, as `sequence` compares across slices, `order.rs:250`;
  `rank_orders`, `compile.rs:382`, already ranks rewrites that can't overlap). A raw seq counts
  every rule (`order.rs:68`), so a block-only edit would shift it across heads (§3.2). Within a head
  ranks order as raw seqs do, so the matcher is unchanged, and its duplicate check
  (`x.rule == c.rule`) sees one rule read from two heads as one;
- the `$denyallow` entity table they use, and every `unless` suppressor that can switch an answer
  rule. Conditional `$badfilter` compiles to `RichRule.unless` at runtime, so it counts here.

It is computed over the compiled answer rules after admission and entity refusal, pattern mappings
and IP-literal rewrites included; **`has_answers`** (§3.4) comes from the same pass, over the same
rules. The gated rewrite check (§3.11) catches a digest omission or a missing `has_answers`.

**In the layer:** each head's overrides stay a distinct `OverridesPart` (new) inside `L`; they are not
merged, so a reason names the head. `PartId` gains `Overrides(u16)`, a layer index, and stays
`Copy`. `Reason::key_text` indexes the part that matched (layer or retained version).

### 6.7 Core compiler

- **Side index.** A KV file beside the key-set files records the allow and answer keys (the
  `HAS_RICH`-based classes), maintained incrementally beside `counts.rich`, so an incremental build
  writes `overrides.bin`, `answers_digest` and `has_answers` without scanning all 10M+ keys.
- **Pattern admission.** Allow patterns are admitted before block patterns within `DEFAULT_BUDGET`, so
  a new block pattern can't push out an allow.
- **Placement.** It is pure only for allow and answer items, which are always hot; plain blocks tier
  by key hits.
- **Rewrite order.** The order pass (`build.rs`, `OrderPass`) turns the raw seqs it collects into
  ranks (§6.6), with one `order.rs` helper that picket-bundle's `compile_rules` also uses.
- **Warnings.** When a block bundle takes in a large allowlist feed, core warns and shows
  `overrides_bytes` in bundle stats and `stats_json`; there is no budget-preview endpoint.

### 6.8 Logs, versions and retention

- `BundleParts` (per bundle) gains `transition: [heads]`, the heads whose overrides the layer holds,
  and `previous`, an allow union's retained versions (in the fallback, an exclude-role union's
  too), per part (part → heads) like `shards`, since a retained version can be mixed. Core's
  attribution and the transition check replay both.
- `Versions` records the transitional allow bundles in a degraded transition.
- Query records carry the snapshot ids (§3.6).
- `compiler/retention.rs::versions_heads` keeps `transition` and `previous` heads, and
  `config/export.rs::running_heads` carries them.
- `logs/cold.rs` reads `cold.idx`.
- The lead regenerates the OpenAPI artifacts for the `versions` changes.

### 6.9 Test kit

- picket-bundle's `testkit` feature (§2): the forced-hash table and its guard, a reference
  comparison and a corpus generator in `tests/common`.
- Edge: `BundleTuning.observe` (testkit only) and `tests/support`.
- The only dependency change: the `testkit` feature is turned on in the edge and core
  dev-dependencies.

---

## 7. Measurements

**Done** (the sources for every figure above): [overlay cost](../benchmarks/plan153.md#overlays)
(§2); [cold pages](../benchmarks/plan153.md#cold-pages) (§6.3); [deltas](../benchmarks/plan153.md#prototype) (§6.4); the reported false block, the
zero-fetch figure and the collision failures, a92d0bd `results/` and `wire-publications.json`; the
SQLite control and the FST validator, cb45817 `evidence.zip` (`components.csv`).

**Before anything gates on them:**
- **Overlay rerun with unique keys** (beside step 2a): the 50k and 250k rows, asserting
  `overlay.len() == n`. The owner's criterion requires exactness whatever the figure; the rerun only
  fixes §2's cost and the compaction estimate.
- **The step 3 delta gate** (§6.4): the front-coded decoder's peak live memory, allocations and time
  against JSON lines and plain binary at the same replay boundary.

**For a quiet machine** (the Codex run):
1. **Live update window.** The a92d0bd `followup153_live` harness with exact overlays, front-coded
   restart pages and binary deltas, and a layer attached with an `@@` fixture. Record against
   d309166 edge peak RSS, CPU over the window and DNS p99, with sample counts, 3+ repeats and
   ranges, and whether `BATCH_RESERVE` (§5.2) covers accounted memory against RSS.
2. **Physical SSD writes** for cold base replacement and compaction under real churn, front-coded
   against legacy, and how much more often compaction runs with exact overlay entries.
3. **ARM (UniFi-class) cold probe CPU:** in-page decode with 16-row restarts, with an OS cold cache,
   against legacy pages.
4. **IP range deltas:** wire size, allocations and decode time, JSON lines against binary.
5. **Rich-rule cost:** `rich.json` bytes, charged bytes, parse CPU and peak allocations for the
   AdGuard DNS filter and a 10k-rule custom list with modifiers. Binary rich rules pay only if the
   parse exceeds about 5% of activation CPU, or the charged RAM 2× the JSON bytes.
6. **`overrides.bin` size** for realistic block bundles and the layer's RAM; for a delta update and
   for a base replacement on a UniFi-class budget, the number of batches, the peak per batch, and
   the time to revert from the store.

**Once step 6 runs:** status counts activations by mode (one batch, several, staged, degraded,
refused), batches per activation, taints by reason (global field, profile field, upstream, bundle
class, answer rule, pattern budget, closure; they show what to narrow, §9 item 3), reverts
(completed, failed, time `reverting`),
resumes, `recovery_unavailable`, and `activation_unstaged` by reason (`headroom`,
`revert_headroom`, `after_degraded`, `start_from_disk`).

---

## 8. Build steps

### 8.1 Order of work

- **Can go ahead now:** step 0 (X1, an existing false block), before or beside step 1, whose gate
  needs it; step 1, then 2a, 2b, 2c (2c uses 2b's page codec); none depends on the
  activation design. Step 3 starts with its gate and deletes nothing until it passes. Step 4a can
  start once 2c is merged, beside step 3, and merges after it (it uses `DeltaRef.raw`).
- **After this revision is reviewed,** in this order:
  - step 5, the layer within a bundle, which uses 4a's `plan.rs`;
  - step 4b, the whole-object plan as a pure function, which counts layers from step 5's
    `overrides` entry;
  - step 6b, the boundary events, the per-query snapshot ids and core's check, so the first
    object-level activations are measured from the start; it may run beside 4b;
  - step 6, the executor and the revert. Its first commit extends the property gate (§3.11).

The order is 0 → 1 → 2a → 2b → 2c → 3 → 4a → 5 → 4b → 6b → 6 → 7, with 0 allowed beside 1, 4a beside
3 and 6b beside 4b. Rechecked for 7.5: B1's fix is in step 5, X1's in step 0; step 6 needs 4b's
batches and revert peaks, 6b's windows and 5's layer; nothing before step 6 needs the revert.

Each step merges on its own with its tests green.

### 8.2 Steps

**Step 0: shard numbering (X1).**
- Fix (§1.2): a fresh build continues the previous head's numbering. With a previous head it plans
  from that head's directories and next numbers, so new shards take unused numbers and the same
  revision keeps its directory (core `build.rs:575–595`, `assemble.rs:729–739, 815–819`; the
  `shard_dir.rs` doc). Edge guard, for a head built without one (a lost head blob, a bundle
  recreated under its id): a hot shard swaps alone only if its directory entry is unchanged, as the
  head step checks (`mod.rs:1376–1381`), else it joins the group swap (`mod.rs:1531, 1570`).
- Not chosen: range matching at the edge alone leaves numbers naming two ranges, which an
  intermediate directory can't hold (`DirError::DuplicateShard`), so 4a's groups would chain into the
  whole hot part.
- Deleted: nothing. Tests: core, fresh rebuilds keep the directory and take only unused numbers, and
  over random build sequences with damage no number names two ranges; edge, §3.11's X1 cases.

**Step 1: test kit.**
- Files: picket-bundle `Cargo.toml` (feature `testkit`), `src/hash.rs` (forced table and guard),
  `tests/common` (reference comparison, corpus generator); edge `bundles/mod.rs`
  (`BundleTuning.observe`, testkit only), `tests/support`.
- Deleted: nothing.
- Tests: self-tests of the hook (a forced name collides, an unforced one doesn't, the guard
  removes it); the parity gate over block-only random transitions at every publication.

**Step 2a: exact overlays and staging.**
- Files: `overlay.rs` (key arena, keyed tombstones, `hash_seed`, `table_bytes`), `reader.rs` (hot and
  cold `get` / `probe(key, h)`), `matcher.rs`; core `commit.rs`, `assemble.rs` (`table_bytes` on the
  persisted counts), `store.rs`, `db/schema.rs` (`bundle_shards.overlay_key_bytes`).
- Verdict overlays move to the keyed table here with the 16-byte hash as their key, so their identity
  doesn't change until 2c switches them to names.
- Deleted: hash-keyed `HashOverlay::get(h)`, `iter()` yielding hashes, `KEY_OVERLAY_BYTES_PER_ENTRY`.
- Tests: forced collisions for the hot overlay, the cold overlay and staging (both cases of §2); a
  golden overlay size; the filter-evaluation alloc test stays at 0 allocations.

**Step 2b: front-coded cold pages.**
- Files: `page.rs` (codec 2, `cold.idx`, the per-kind codec check), `writer.rs` (`ColdBaseWriter`
  streaming sorted keys), `reader.rs`, `head.rs` (`cold.idx` in the cold manifest's `files`); core
  `assemble.rs`, `logs/cold.rs`; edge `pages.rs`; `fuzz/bundle/fuzz_targets/pages.rs`.
- Deleted: the cold use of the legacy hash pages. The legacy codec itself stays for verdict sets
  until 2c.
- Tests: forced collisions on cold base pages and in core's historical check; corruption tests (a
  bad page; a directory out of order or over-long; a bad restart offset or prefix length; a short
  file gives `Missing`); a golden page file; the empty base; record 0031's refetch and still-bad
  tests unchanged and green.

**Step 2c: verdict sets by name.**
- Files: `verdict.rs` (names, manifest with `base_idx`, varint lengths), `checksum.rs`
  (`record_entry(name, value)`), `page.rs` (verdict kind on codec 2); picket-lookup
  `client/mod.rs` (`activate_set_delta` takes names and invalidates by name); core
  `lookups/verdict_sets.rs` (`Diff`, `DiffBase`, `measure_overlay`, `rebuild_base`), `publish.rs`
  (`base_idx` budget), `db/schema.rs` (`verdict_set_overlay` in place); edge `bundles/verdicts.rs`.
- Deleted: hash-keyed `Diff` and overlay, `lookup_hash`, hex-hash delta keys, hash-keyed RAM
  invalidation, and the legacy page codec (`page_for`, `find_in_page`, `read_record`,
  `PageWriteError::DuplicateHash`, `Overflow`).
- Tests: an unlisted name never inherits a verdict; two stored colliding names are updated and
  deleted separately; a colliding name's newer clean RAM verdict survives an update of the other;
  a base with two colliding records' values swapped fails its checksum; an empty base; core delta
  and compaction tests with maximum-length names (1,100 B) and reasons.

**Step 3: binary deltas** (gate first, §6.4).
- Files: `plan153_formats` (the gate); `delta.rs`, `verdict.rs`, `head.rs` (`DeltaRef.ops`, `raw`);
  core `assemble.rs` (key and cold deltas), `verdict_sets.rs`; edge `load.rs` (`apply_chain` bound
  by `raw`); `fuzz/bundle/fuzz_targets/deltas.rs`, `verdicts.rs`.
- Deleted, only if the gate passes: the JSON-lines key and verdict delta paths (`KeyOpLine`,
  `VerdictOpLine` and their writers). IP range deltas keep `read_lines` and `RangeOpLine`.
- Tests: round trip; bounds (count, lengths, truncation, wrong base, too many ops, keys out of order,
  duplicates, a prefix past the previous key); a golden delta; an alloc test (≤ 16 allocations for
  a 100k-op decode).

**Step 4a: hints, allowance and streamed reads.**
- Files: `head.rs` (`ram`, `scratch`); picket-bundle readers (`Charge` allowance); core
  `assemble.rs` (live overlay counts), `budget.rs`; edge new `bundles/plan.rs` (per-bundle
  planner), `mod.rs` (`preflight`; `activate_bundle` takes its steps from the plan), `load.rs`
  (whole-head admission), `store.rs` (streamed reads, 404 as permanent), `verdicts.rs`.
- Also: inner-`Arc` dedup, the paths of §5.4 not marked step 6, and GC of `base_idx`.
- Deleted: the whole-head "check after each part" as the gate (the actual check stays as a guard).
- Tests: §5.5 except the 4b items.

**Step 5: the layer within a bundle.**
- Ships on its own: `overrides.bin`, `answers_digest` and `has_answers` in heads, answer-rule order
  keys stored as ranks (§6.6); the edge-local override metadata (§3.8); the layer for a bundle's own
  exceptions, attached at the head step and dropped at the config swap (until step 6 a failure
  leaves the bundle part-way under its layer, as today); `PartId::Overrides`; the IPv4 fast path off
  under a layer. It decides nothing across bundles, and an answer change still swaps part by part.
  A layer that doesn't fit the budget or the pattern budget, or a head of `V` with `has_answers`,
  attaches no new layer and the bundle activates as today; an attached one stays (§3.2). The warning
  is logged only when a layer would otherwise attach (its `overrides` id differs).
- Files: core `assemble.rs` (`overrides.bin` with `pattern_cost` and `entities`, `answers_digest`,
  `has_answers`), `build.rs` (`OrderPass` ranks), bundle stats and `stats_json` (`overrides_bytes`
  and its warning), the side-index KV file, `compile.rs` pattern admission (allow first);
  picket-rules `order.rs` (rank helper); picket-bundle `compile.rs` (ranks), `writer.rs`, `head.rs`,
  `matcher.rs` (`Bundle::with_overrides`, new: layer allows gathered in the hot stage, so a layer
  allow also suppresses the cold stage; `PartId::Overrides`; `Reason::key_text`;
  `refresh_fast_path`; the layer in `memory_usage`, not `overlay_bytes`); edge `plan.rs`, `mod.rs`,
  `record.rs`, `filter.rs::in_bundle` and its caller `dns/explain.rs` (a scope match sees the
  layer); core `logs/attribution.rs`, `logs/replay.rs`, `compiler/retention.rs`,
  `config/export.rs`; api `BundleParts.transition`.
- Deleted: nothing.
- Tests: §3.11's within-bundle cases, first the owner's bug fixture both ways, and the
  response-stage case with no layer; the property gate with exceptions, `$important` and modifiers;
  core replay of a layer-decided exception; overrides and digest golden files, a routine block edit
  leaving digest and order keys unchanged (overlapping rewrites too); `has_answers` on every head the
  reference answers for; an unlinked entity refused.

**Focused review: done in revision 7.5** (the Opus review of 7.4), over the safe-class table, taint
rules 1–7, the closure, the provider unit, the answer rule, the tiers and the batch and revert
arguments, against `pipeline.rs`, `filter.rs`, `matcher.rs` and `lookups.rs` with scenarios; its
findings (B1, S1–S7, n1–n13) are resolved here.

**Step 4b: the whole-object planner** (after step 5).
- Ships a pure function over heads, configs and active parts, unit-tested on synthetic states; no
  activation calls it until step 6.
- Files: edge `plan.rs` (whole `ActivationTarget`, the bundle mode, taint and closure, the staged
  step, the head step and IP removals, whole-head steps, layers, unions and retained versions,
  tiers, batches with `BATCH_RESERVE` and their revert peaks and `revert_headroom`, the journal entry
  per batch, the degraded re-plan, the placement-purity assertion).
- Deleted: nothing.
- Tests: the 4b items of §5.5.

**Step 6b: core's transition check.**
- Files: core `logs/transition_check.rs` (new), the activation-window table (`db/schema.rs`),
  `logs/ingest.rs` (`known_event` for the two boundary kinds, window records),
  `logs/attribution.rs`, `logs/replay.rs` (`PublishedConfig` gains bundles, provider scopes,
  forward zones and listeners), the pins of §4 (`compiler/retention.rs`, `lookups/verdict_sets.rs`),
  alert kinds and their catalogue (`transition_false_block`, `transition_false_allow`),
  `logs/evidence.rs` (one-shot snapshot); edge `bundles/mod.rs` (the boundary events, once per
  attempt, `activation_failed` gaining the window fields), `convergence.rs` (`fail`'s dedupe keyed
  on the attempt id) and `dns/pipeline.rs` (the snapshot ids of the `ActiveState` each query loads,
  written to its record); api `event_kind` (`activation_started`, `activation_completed`), the query
  snapshot ids and the `temp_allowed` record marker.
- Core's window rules cover `activation_reverted`, resumes, boots and `start_from_disk` leftovers
  from the start, on scripted windows; the edge emits them from step 6. Deleted: nothing. Tests: §4.

**Step 6: object-level activation and the revert.**
- Files: edge `mod.rs::activate_locked` (executes 4b's plan: phases, tiers, batches and deadlines,
  the staged swap, unions, the journal in `BundleManager` and the reverse-order revert from the
  store, the degraded split and `activation_unstaged`, `converged`; 6b's events at the phase
  boundaries; the early return writing nothing; §3.7's from-disk fallback), `follow_locations` and
  `unload_for_placement` (waiting on a pending journal), `convergence.rs` (a pending revert first,
  its retries and pin wait, `recovery_unavailable`, the resume, `after_degraded`), `record.rs`,
  `gc`, `prune_heads`, `heads_to_keep` and `BundleHave` (§3.7's retention changes); `dns/pipeline.rs`,
  `dns/lookups.rs` and picket-lookup (one snapshot per query, generations), `bundles/verdicts.rs`;
  `filter.rs::in_bundle` (role-aware; exclude unions only in the fallback) and its caller
  `dns/explain.rs`; `matcher.rs` (`Bundle::with_previous`, new, counted like the layer); api
  `event_kind` (`activation_reverted`, `activation_unstaged`, `recovery_unavailable`), the
  activation state `reverting`, `BundleParts.previous`, `Versions` (the transitional allow
  bundles); core `logs/ingest.rs` (`known_event`), `edges/status.rs` (`reverting`), the
  `recovery_unavailable` alert kind, `compiler/retention.rs` and `config/export.rs` (`previous`
  heads), `logs/attribution.rs` and `logs/transition_check.rs` (replaying `previous` and the
  transitional bundles); the status counts of §7.
- Deleted: nothing.
- Tests: §3.11's object-level cases, ladder stop first; the extended property gate, landing as the
  step's first commit, expected-fail, and passing before the step merges.

**Step 7: decision record and docs.**
- `docs/decisions/0130-exact-membership-and-safe-activation.md` (0100–0120 are kept for the Codex
  streams); README and bundles notes; alert docs for the transition alerts, their limits and
  `recovery_unavailable`; edge docs for batches, the revert and the degraded transition, with the
  advice to ship a budget cut on its own (§5.2).

### 8.3 Rough estimate

Two different units; don't mix them:
- **This rework (agents, one at a time, including review and fix rounds):** steps 5, 4b, 6b and 6
  take about **1.5–2 days** of elapsed time, and step 0 a few hours; the review is done, and its
  fixes add about what it took.
- **For comparison, one human engineer:** about 10.25–11.75 weeks, against 9.5–11.5 for 7.4 and 9–11
  for 7.2: step 0 about 0.25 week, step 5 2–2.25, 4b 2–2.5, 6b 1.5–2 and step 6 4.5–4.75. The figure
  is useful only to compare revisions by size.

The figures are rough, as before.

---

## 9. Risks and open questions

Please challenge these hardest.

1. **The theorems' premises** (bundle §3.2, profile §3.3, tainted profile §3.4).
   - Is the decision lemma complete for `matcher.rs`? Check `$denyallow`, conditional `$badfilter`
     (`RichRule.unless`), the IP path where a set hit blocks at once unless `ip_pattern_classes` say
     otherwise, and rich rules with `HAS_RICH` on cold-eligible keys (core says there are none).
   - Host mappings count as answers across bundles and never prevent a block inside one.
   - Placement purity is asserted (§3.2): a future per-base seed would stage bundles, and a number
     naming two ranges (X1) groups the hot part. Equal answers need equal order keys (§6.6): any
     other per-head numbering an answer reads reopens B1.
   - The provider-unit argument (§3.3) is derived by reading; the property gate must cover it before
     step 6 relies on it, else a provider change taints every attached profile.
   - Batches, the revert and a resume add no premise if every published state is a step state and
     the revert rebuilds each exactly (§3.5, §3.7); the gate checks both.
2. **The ordering rules carry the guarantee on every update.** Every review round found a hole; the
   focused review (7.5) found the rules sound and one a level down, in premise (3) (B1).
   Mitigations: the gate at every publication and step state (§3.11), core's replay (§4), staging as
   the default.
3. **Conservative rules cost staging, and a staged group must fit one step.** The answer rule, the
   two-role rule and the global-field list stage more than a precise rule would; over the headroom
   the group splits and can false-block (§3.9). Step 6's counts (§7) show which to narrow. 7.2's
   core deferral of non-mandatory compaction next to an answer change kept staged groups small; no
   safety rule reads it, so it is left out, to return if the `headroom` rate is high.
4. **The revert.** Its peak passes the forward one when O's `scratch` or `rich.json` exceeds T's; a
   step whose undo doesn't fit is taken with an alert (lead decision, §3.5; refusing it at `budget`
   is one planner branch). It takes about as long as the forward pass, while T's blocks serve and a
   newer target waits, and needs O's blobs kept (§3.7).
5. **Exact overlays cost about +62% per entry.** Keys only for upserts and only in cold overlays,
   where a tombstone collision can only false-allow, would save about a quarter of the cold overlay
   on the real diff (76% deletes). In hot overlays and allow bundles a keyless tombstone could hide
   an exception, a false block. Full exactness was chosen for uniformity and because the owner's
   test updates one colliding stored key and deletes the other.
6. **The planner as single source of truth.** The preflight is only as good as `plan.rs` matching the
   activation, and the revert as the journal matching what was published. Does anything in `mod.rs`
   step outside them beyond §5.4 and §3.7's other writers?
7. **Layer size.** A block bundle absorbing a big allowlist feed gets a large layer, so its profile
   may stage or degrade; core warns (§6.7). Should core steer such feeds to allow bundles?
8. **Fast-path test by blob id.** A head without an `overrides` field (none exist, with no installs)
   counts as "not equal", and missing metadata stages.
9. **Mixed-state alerts** name a failed target whose block a leftover serves, under a later pair (§4).
10. **Live provider verdicts** can't be modelled by the reference matcher: the gate uses fixed cached
    verdicts, and the replay treats an unlogged live verdict as indeterminate.
11. **A restart without O** (store lost, core unreachable) can false-block until O loads, labelled
    and judged (§3.7, §4); refusing every query instead would be an outage.

---

## Appendix A. Review history

**Folded in:** the reviews of revisions 1–6 (into revisions 2–6; comment 7307077098 for revision 2);
the Fable review of revision 6 (C1–C5, S1, S2, S5, S6, I1–I4, N1–N5: revision 7); the Fable check of
revision 7 (B1, SF1–SF8, N1–N9: 7.1); the owner decision of 14:46 UTC, read as holding the start
state (7.2); the focused Fable check of 7.2 (D1, R1, O1, L1, S1, n1–n5) and the 15:12 decision
(7.3); the owner's clarification of 16:00 UTC, Codex's reverse-order revert and replay pair as
adopted by the lead, the 16:02 decision and batching by headroom (7.4); the 10:13 and 10:16
decisions throughout. **This text, 7.5:** the focused Opus review of 7.4 (B1, S1–S7, n1–n13), each
claim checked at d309166, the lead decision on its S1, and X1 from the step 1 review. It keeps 7.2's
numbering of §3.

**What changed in revision 7.5:**
- **B1:** answer-rule order keys are global ranks among the bundle's answer rules, stored by core and
  hashed by `answers_digest` (§3.2, §6.6, §6.7, step 5 with its `FORMAT` bump; a §3.1 row, a §3.11
  case); why it is the simplest correct fix: §6.6.
- **S1** (lead decision on 16:02 and 15:12): a step whose undo doesn't fit is taken with
  `revert_headroom` (§3.5, §5.2). In §3.7: **S2**, other writers wait on a pending journal and only
  phase 3 writes `complete`; **S3**, the restart path and fallback (also §4); **S4**, boundary events
  never deduplicated; **S5**, T resumes from a leftover as a normal attempt; **S6**, pinned bytes
  delay the alert one deadline. **S7:** O's `rich.json` in the revert peak; the head step and IP
  removals are steps (§3.5, §5.2).
- **n1–n13** taken (§3.4, §3.7, §3.9, §4, §5.2, §6.6, step 5).
- **X1** (the step 1 review): fresh builds renumber shards, an existing false block; step 0 continues
  the numbering, with an edge guard (§1.2, §3.1, §3.11, §5.2, §8).
- §8: the review is done, estimate updated; §9 items 1, 2, 4, 6, 11.

**Earlier, in brief:** 7.4 withdrew D1 (16:00) and brought back 7.2's per-part machinery without the
held start state, with batches by headroom, the revert from the store and §3.9's split staged group
(16:02); 7.3 built the whole object and 7.2 held the start state (both withdrawn); 7.1 fixed B1 and
SF1–SF8; revision 7 made one normative text and answered C1–C5, S1–S6 and I1–I4. The full lists are
in those revisions' comments.
