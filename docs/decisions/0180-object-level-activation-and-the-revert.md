# 0180: Object-level activation and the revert (#153 step 6)

Issue: #153 (plan revision 7.5; safety invariant summarised in
[0190](0190-exact-membership-and-safe-activation.md)). Follows 0170, whose "left for step 6" list is this step's
checklist. Work in progress: this record says what is done and what is next at each commit, so
any commit is a handoff point.

## Status

Done:
- **The object-level parity gate** (§3.11), step 6's first commit
  (`object_transitions_never_block_what_every_revision_allows` in `tests/activation.rs`, helpers
  in `tests/support/objects.rs`). No longer ignored: it passes since the executor below runs the
  batches as planned. Its objects fit at once, so each goes live in the config's publication and
  a failed attempt publishes nothing. Its `step_by_step` variant
  (`object_transitions_step_by_step_never_block_what_every_revision_allows`) publishes every step
  state before the swap, so a failure lands after published batches and the journal's undo is
  held to the gate, each of its publications and its last one O. See "The gate" below.

- **The executor** (`activate_locked`, `run_plan`). The attempt runs `plan_object`'s batches in
  order (§3.5):
  - each step of a batch builds while the versions serving stay (`Publish::Batch`: the candidate
    is held in `BundleManager.pending`, counted in every later step's peak by `staged_bytes`, and
    a later step of the same batch counts the serving version's replaced parts beside it,
    `fit_staged`); the batch goes out in one swap (`publish_pending`), its `activated` events
    after it, and the parts its steps replaced are waited for together against one `wait_freed`
    deadline;
  - parts still held past it re-plan the rest, from the step after the batch, from the resident
    memory with them (`batch::replan`); a step that no longer fits fails the attempt;
  - phase 1 puts every allow bundle with a change into union mode with the first batch's
    publication (`Bundle::with_previous`: the version it ran is retained until phase 3, the
    ladder's allow step asks it when the new version doesn't allow, and its unshared parts count
    in the peak only, like a layer);
  - phase 1 also attaches every layer the plan gives (below), so each bundle's head step keeps
    it (`plan_given` with `Layer::Kept`), or runs with none when phase 1 couldn't attach it; a
    `WholeStep` loads the head whole in one step; the staged group builds beside the old versions
    (`BundleManager.staged`);
  - the batch holding the staged step is published by phase 3 with the config, with what the
    batch built; phase 3 drops every layer and retained version (each counted as lingering until
    the queries holding it end), frees the replaced versions on one shared deadline, and only
    then writes `complete` with the partless `activated` of every bundle of the target
    (`complete_heads`). A plan that fits at once is that one batch: nothing serves before the
    config swap.

  Every attempt is admitted by that plan (below), a start from disk too (its plan of the stored
  config, below).

- **The executed record and its test** (the owner's addition). `BundleManager` keeps the attempt's
  record (`bundles::executed::Executed`, with the `testkit` feature only since #2037; a release
  build counts the publications and still reports an unexplained step; testkit accessor
  `BundleManager::executed`): the batches
  the preflight approved as their steps' names (phase, bundle, part; phase 1 as `begin`, then
  ` unions=…` and ` layers=…`, a step only when it attaches something; a head step with
  `layer=kept` or `no layer`; the
  staged step's bundles, then ` detach=…` for the running verdict sets detached before it), the
  batches it was to run after any re-plan, each publication it made named the same way from what
  actually ran (recorded as it goes out, a batch with nothing to publish not at all, an eviction
  ahead of a step as `unload <bundle>`), and every departure from the approved plan with why (a
  re-plan after a held
  reader, a layer phase 1 couldn't attach and the head step then running without it, a bundle
  whose steps from what runs now aren't the approved ones, a transitional runtime that couldn't
  be built, a verdict set detached at its load where the plan didn't detach it). A step whose
  name differs with no reason recorded is itself recorded as `unexplained`. A plan that waits or
  refuses is recorded too (`wait: …`, `refused: …`), nothing approved or run. The tests in
  `tests/activation.rs` (`*_executes_what_the_preflight_approved`,
  `a_batch_held_past_wait_freed_records_its_replan`) check, live, that what ran equals what was
  approved, publication by publication, with no departure: at once; a `FastPath` bundle; a
  layered bundle (`begin layers=b` in a publication of its own, O's head under the layer of O's
  and T's files, then `tier2 b head layer=kept`); a staged bundle published last with the config;
  a degraded split of the staged group into two batches (the first published and waited for
  before the second goes out with the config). With a reader holding the serving state past
  `wait_freed`, what ran equals what was re-planned and each re-plan is recorded with its reason.
  A revert (`a_failed_attempt_reverts_what_it_published`): the batches approved up to the failure,
  then each of them undone, the last first (`revert <step>`, phase 1's `revert begin layers=b`
  last), the last publication O exactly (`assert_o_exactly`: O's versions and head, every part
  O's, no layer, no retained version, no record of T's head), then the retry completes T.

- **The journal** (`bundles/journal.rs`, `BundleManager.journal`). From the attempt's start
  until phase 3 every publication of bundles (`swap`, so a batch, phase 1's unions, a whole head,
  a bundle the target adds, and each bundle step alike) records, per bundle it changed,
  what that bundle was: ids and weak references, never parts (its `versions`, head, hash seed,
  layer heads, retained version, hot directory, each hot, IP and patterns part it replaced or
  relabelled with its content id, its cold part with its shards and previous half). A batch's
  entry is named after its steps (`name_next`). Phase 3 drops it; a pending revert keeps it, and
  an attempt from the leftover appends to it, so its revert goes on towards O (§3.7).

- **The revert** (`reverted`, `revert`, `undo`, `rebuild`; always on; the testkit's
  `BundleTuning::revert` turns it off).
  A failure before phase 3 (a bundle step, a re-plan that no longer fits, a verdict set, the set
  budget, the firewall) undoes the journal's publications in reverse order, each republishing
  the state before it: every bundle it changed is rebuilt from the version serving now with the
  head it ran, each part taken back (the part itself while anything holds it: a union's retained
  version, a cold previous half, a stuck query; else the same content serving under another
  head, relabelled back, as the head step's relabelled parts are; else reloaded from the head it
  came from, from the store or core, `journal::Source`), its cold part, layer
  (`Bundle::keeping_layer`) and retained version as they were; a whole-head step's bundle is
  reloaded whole; a bundle the publication added leaves. The rebuilt version must have the
  `versions` entry recorded, else the undo fails. Each undo is checked against the budget beside
  what serves (`fit_step`), goes out in one publication, and its replaced versions are waited for
  together. So every state the revert publishes is a state of the attempt's step sequence (one
  it published, or, after a split, one its batch skipped), or the state it started from, and the
  last is O exactly; the record of the bundles' heads is then put back as it was. It emits
  `activation_reverted` `{object, target}` (new in `event_kind`, stored by core's
  `known_event`). How many of the attempt's publications one undo takes back, and when the revert
  waits or stops, is below ("The revert batched by headroom"). A divergence (#261 item 25): a
  cold shard that was mid-move (`moving_from`) is taken back only while something holds it; once
  it is gone the undo fails as a retry (`was mid-move and is gone`), so the revert stays pending
  and, past its tries, raises `recovery_unavailable`.

- **The revert's convergence** (`RevertPending`, `revert_failed`, `pending_revert`). A revert that
  stops leaves a leftover and stays pending; each later attempt tries it first, before planning.
  A budget shortfall within what stuck queries pin waits one more `wait_freed` deadline
  (`wait_lingering`; below, "The revert batched by headroom"). A permanent failure (a budget
  refusal past that wait, a file core no longer has) or the third failure (`REVERT_TRIES`) emits
  `recovery_unavailable`
  `{target, reason, tries}` once per leftover (new in `event_kind`, stored by core). Until then a
  pending revert that still fails makes the attempt a retry at stage `revert`; after it, the
  attempt runs from the leftover: the failed target resumes, a newer one plans from the leftover
  (`Start::leftover`, so `after_degraded`). A resume keeps the failed attempt's journal (the
  journal isn't cleared while a revert is pending, so its own revert continues towards O) and
  pair (its `activation_started` names O as `previous_object`, the object still live, and
  `mode: resume`); it plans T's sequence again from the serving state, and runs `after_degraded`
  when the failed attempt's plan was degraded (`RevertPending::degraded`, #261 item 25). Phase 3
  completing clears the pending revert. Core raises the `recovery_unavailable` alert from the
  event (below). A divergence (#261 item 25): §3.7 retries the revert "whenever the headroom
  grows" as well as on the loop's backoff; it retries on the backoff only (at most
  `retry_max` apart), as nothing tells the edge its headroom grew.

  Core going back to O while a revert is pending is that revert ("a target equal to O during a
  pending revert is that revert", §3.7). Its manifest is O's again, so the object id is the one
  the edge last converged on, and `converge` took that to mean the object runs: it reported it
  applied and returned, and the fetch of a changed object had cleared `retry_at`, so the edge
  stayed on the leftover until another object came. Now `converged` means the object runs only
  while no revert is pending (`BundleManager::has_pending_revert`); with one pending the
  activation runs, which tries the revert first (`pending_revert`). When the revert completes
  and the target is the object it went back to (the config unchanged, no detached verdict set
  waiting, which an attempt reloads), the activation ends there, `Active`, with no attempt of
  its own; `converged` stays O throughout, where the plan clears it at phase 1 and sets it back
  (§3.5 "Phase 1"), to the same effect. Still failing, the revert retries on the loop's backoff,
  as for any target; past `recovery_unavailable` the attempt at O runs from the leftover.

  Tests: `a_failed_attempt_reverts_what_it_published` (above), and
  `a_revert_that_cant_run_raises_recovery_unavailable_and_the_target_resumes` (O's files for the
  swapped shards gone from the store and core: three failed reverts, one `recovery_unavailable`,
  no `activation_reverted`, then T resumes and completes once its file is back). Of the eight
  tests that checked step 5's part-way state, two moved to the revert:
  `a_corrupt_replacement_keeps_the_layer_until_a_valid_retry_completes` (its `until_stuck` now
  waits for the revert and checks O whole again) and
  `a_failure_after_the_preflight_reverts_the_swaps_made_and_names_the_stuck_bundle` (renamed). The
  other six check a step state itself, which the revert no longer leaves between attempts; they
  set `revert = false` to hold it, standing in for a leftover:
  `a_start_left_mixed_by_a_stuck_activation_keeps_its_layer_into_the_next`,
  `a_shard_number_naming_another_range_swaps_with_the_new_directory`,
  `interrupted_cold_phases_keep_one_previous_half`,
  `restart_mid_activation_then_an_offline_start_from_disk`,
  `a_part_held_past_its_deadline_is_counted_and_the_next_step_planned_with_it` and
  `moving_to_the_ssd_keeps_the_running_configs_heads`. Core going back to O:
  `core_going_back_to_o_finishes_a_pending_revert` (the revert stops at the first batch, O's
  file gone; core serves it again and sends O's own object, with no retry due for five minutes:
  one `activation_reverted`, no `activation_started` for O, `applied`, O exactly; without the
  `converge` change it times out).

- **Core's `recovery_unavailable` alert** (`alerts/kinds.rs`; `logs/ingest.rs`
  `recovery_unavailable_spec`, `resolve_recovery_in`; `edges/status.rs` `on_hello`). Operational,
  System health, warning, raised when the event arrives (no delay), not from query records, no
  evidence: the plan calls it an operational alert (§3.7), and it is `edge_activation_failed`'s
  sibling. That alert is a warning too: the edge keeps filtering and goes on by itself (later
  attempts try the revert first, then the target resumes or a newer one runs from the leftover),
  and what it may need from an admin is memory or the files the revert couldn't load. One alert
  per edge (`recovery_unavailable:<edge>`): an edge has at most one revert pending and logs the
  event once per leftover, so each leftover raises or reopens it once, and a duplicate record
  (same boot and seq) is dropped by `edge_events` before it raises. Its title names the manifest
  ("Edge <name>: a failed activation can't be undone (manifest <short id>)"); its details are
  `target` (the full id of the edge's manifest that the logged object id names, else null with
  the claim in `claimed_target` when it is a hex id at all), `reason` (escaped, at most 512
  bytes), `tries` and `boot`.

  It resolves (`Resolves::Event`) when the leftover ends, matching the plan's "the next completed
  config swap ends the leftover":
  - on that boot's next `activation_completed` (phase 3 clears the pending revert before
    emitting it) or `activation_reverted` (only emitted once the revert reached the state it
    started from, the pending revert taken). This covers the failed target resuming, a newer
    target completing `after_degraded`, and the revert eventually succeeding. A failed
    `after_degraded` attempt whose own revert reaches O emits `activation_reverted` naming the
    newer target, so the rule is per edge, not per target. An event of another boot resolves
    nothing: one boot's logs arrive in order, and another boot's may be late;
  - on a hello from another boot than the one in `details.boot`. The pending revert lives in
    the edge's memory and a start from disk runs the stored config (§3.7 Restart), so a restart
    ends the leftover. What a start from disk serves otherwise is reported by its own
    `activation_unstaged` (`start_from_disk`). A start from disk emits no
    `activation_completed`, so without this rule an edge that restarted and then had nothing new
    to activate would keep the alert open;
  - a `recovery_unavailable` of a boot that a later hello replaced (core heard that boot's hello,
    then marked it superseded in `edge_boots`) raises nothing, so a spooled event from before a
    restart can't reopen it. A boot core never heard a hello from still raises, since its
    records may run ahead of its own hello.

  Test: `a_revert_that_cant_run_raises_recovery_unavailable_until_its_leftover_ends`
  (`tests/edges/protocol/conditions.rs`): raised once with its title and details, unchanged by the same
  record again and by other events (a new attempt, its failure, another boot's completion);
  resolved by `activation_completed`, reopened by the next leftover and resolved by
  `activation_reverted`; kept by a hello of the same boot, resolved by one from a new boot; a
  late event of the replaced boot raises nothing; and a target core never published is named as
  claimed, or as "an unknown manifest" when it isn't an id. The UI got the kind's label
  (`lib/terms.ts`), its effect and what the edge does next (`features/attention`), the captured
  catalogue entry (`test/fixtures/alert-kinds.json`) and the count in
  `features/alerts/kinds.test.ts`; the OpenAPI document and `schema.d.ts` were regenerated.

- **What the records say of a union's retained version and the transitional runtime** (§6.8).
  - `BundleParts.previous` (picket-api, new): in union mode, the version the bundle ran before,
    as its own `versions` entry (`Bundle::versions` of the retained version: a plain head, or its
    parts when it was mixed). A divergence in form from the plan's "per part (part → heads) like
    `shards`": a retained version is a whole version, with its own head, directory, cold part and
    layer, and the nested entry carries all of that in the type that already describes one, where
    a part → heads map beside the bundle's own would need its head and directory again. A bundle
    in union mode is never reported plain (as with a layer). The edge retains one level
    (`Bundle::with_previous`), so a nested entry has no `previous` of its own; core ignores one.
  - `Versions.transitional` (new): profile → the allow list the degraded transition's
    transitional runtime serves, for each profile whose served list differs from the published
    config's (`dns::runtime::served_allows`). Every publication sets it from the runtime and
    config it publishes (`swap_inner`), so it is empty outside the transitional runtime: the
    config swap and a revert's `revert transitional` clear it.
  - Core replays both. `attribution::ladder` (and with it `cold.rs`'s walk) takes the profile's
    allow list from the record's `transitional` when it has one, else from the config, and asks
    each allow bundle's retained version right after the bundle (`BundleAt.previous`, resolved
    from the record), as the edge's step 2 does; a block bundle's retained version isn't asked
    (the edge's step 3 doesn't). The retained version's candidates are cached apart from the
    bundle's (`CandKey.retained`): both have the bundle's name and the record's versions. A
    bundle the record's list repeats is asked once. `logs/transition_check.rs` needs nothing,
    though the plan's file list names it: it replays each endpoint at that revision's own heads,
    never at the record's `versions`. `compiler/retention.rs::versions_heads` keeps the retained
    version's heads, and `config/export.rs::running_heads` carries them (a restore keeps them and
    holds none, as with the layer's).
  - The OpenAPI document and `schema.d.ts` were regenerated (`BundleParts.previous`; `Versions`
    has no schema).
  - Tests: `a_degraded_transition_allows_by_both_allow_lists_until_the_swap` checks each
    publication's `versions.transitional` (the served list under O's object while the
    transitional runtime serves, else empty, and empty after the swap, forward and after a
    revert); `an_excluded_bundle_split_by_a_degraded_transition_keeps_its_names_excluded` that
    the records name O's version of `e` under `previous` while it swaps in union mode, only O's,
    and none after the swap. Core (`tests/logs/attribution.rs`):
    `a_union_modes_allow_is_replayed_from_the_retained_version` (an allow only the retained head
    gives is attributed and passes the self-check; one record asks the bundle and its retained
    version for the same value, so a shared cache entry would fail it; without `previous` the
    same record is a mismatch) and
    `a_transitional_allow_list_is_replayed_from_the_records_versions` (an allow by a bundle only
    the record's transitional list names passes; without it, a mismatch).

- **The activation state `reverting`** (§3.7; picket-api `ActivationState::Reverting`, new).
  `have.activation` reports it from the failure until the edge is back (`activation_reverted`),
  and on while a revert that stopped is pending, until a later attempt completes from the
  leftover (a resume, or a newer target `after_degraded`) or a restart ends it, as the plan's
  "still `reverting`" has it; also while the edge waits for verdict sets an attempt detached
  before it emits a deferred `activation_reverted`. `since` is when the revert began, kept
  through the tries that run it again; `failure` is the last failure. The convergence loop
  learns of a failure only once `activate` returns, after the revert ran or stopped, so the
  state isn't the loop's: `report::have` takes it from the bundle manager
  (`HaveProvider::reverting`, `BundleManager::reverting`: a revert running, `revert_pending` or
  `detached_revert`; `since` set when one begins with none under way or pending). Core's rollout
  gives every part not running the reason `reverting` (the part that failed with the edge's
  words as `detail`); the UI got its term (`ROLLOUT_REASON.reverting`), and the OpenAPI document
  and `schema.d.ts` were regenerated (`ActivationState`, `Reason`).
  Tests: `a_failed_attempt_reverts_what_it_published` (`have` reports `reverting` at each of the
  revert's publications, read by an observer at each publication, and not once the edge is back),
  `unrecoverable_revert`'s three tests (`reverting` while the stopped revert is pending, the same
  `since` after a newer target failed from the leftover and its revert stopped there again,
  `applied` once a later attempt completes), and core's
  `rollout::tests::what_the_edge_runs_is_applied_and_the_rest_says_why_not`'s new case.

- **The status counts of §7** (`bundles/counts.rs`, new; `status.activations`). Per boot, in
  memory, no core metrics series (the coordinator's reading of "status counts"): attempts by how
  their plan runs (`by_mode`: `one_batch`, `several`, `staged`, `degraded`, `refused`; an attempt
  whose plan waits isn't counted, a start from disk planned again without a head counts once),
  completed activations by the publications they made (`batches`: `1`, `2`, `3-4`, `5-8`, `9-16`,
  `17+`), the counted attempts' tainted profiles by reason (`taints`: one per taint, by §3.3's
  rule), `reverts` (`completed`, each `activation_reverted`; `failed`, each try that stopped;
  `reverting_ms`, the time spent `reverting` by ended reverts), `resumes`,
  `recovery_unavailable`, and `activation_unstaged` by reason (`unstaged`; a reason the edge
  doesn't know is counted as `other`). `reverting_ms` closes when `reverting` ends: at
  `activation_reverted`, at a completion from the leftover, or when a later attempt's
  publication supersedes a deferred detached-set revert. `BundleManager::counts` reads them;
  the status command puts them under `activations`.
  Tests: `counts::tests::publications_fall_in_buckets_and_unknown_reasons_in_one`;
  `a_failed_attempt_reverts_what_it_published` (a revert completed, none failed, at least three
  attempts counted, two completions, the status JSON's `activations.reverts.completed`);
  `unrecoverable_revert` (at least three failed tries, no completed revert, one
  `recovery_unavailable`; T resumed, or the newer target counted `after_degraded`, each of its
  attempts when the first fails);
  `a_degraded_transition_allows_by_both_allow_lists_until_the_swap` (each attempt `degraded`,
  one `headroom` each, and the global and profile-field taints).

- **The revert batched by headroom** (§3.7, cut as §3.5 and §5.2 cut the attempt's batches;
  `journal::Cost`, `journal::cut`, `Entry.cost` and `Entry.steps`, `step_mark` / `step_done`,
  `revert`, `rebuild_run`, `split_last`).
  - What a journal entry knows. Its undo's cost: the sum of its steps' `Undo` from the plan (ram,
    scratch, margin); unknown for a publication no plan step made. And its steps, as entries of
    their own: each step's diff against the state before it (`step_mark` before the step,
    `step_done` after: the versions it left pending, else the serving one). The steps are kept
    when the batch had several and they add up to the publication (`journal::compose`: the first
    step that changed each bundle found the version the publication replaced, none changed a
    bundle the publication didn't, one replaced the runtime if the publication did). What an undo
    costs now (`cost_now`) leaves out a step that builds nothing: one whose bundles were absent
    before (an add), or whose replaced versions are all still in memory (`VersionWas::in_memory`:
    the whole version, or every part it replaced, alive: a stuck query, a retained version).
  - The next publication (`journal::cut`), from the journal's end, the peak of an undo being
    what is resident plus its ram, scratch and margin:
    - `Undo(n)`: the last entry fits `bundle_budget_mib` on its own; each entry before it joins
      while the peak of undoing them all, plus the batch reserve (2 % of the budget,
      `batch::reserve`), still fits. One publication undoes the n entries
      (`rebuild_run`: newest first, each bundle rebuilt from what the newer undos left pending,
      each checked by `fit_step`; the runtime the oldest replaced comes back), named after their
      steps, newest entry first. An entry of unknown cost is never joined: taken alone, or, of
      several steps, split as below; an undo that builds nothing is taken over a passed budget,
      as it can only free.
    - `Wait`: the last entry is short by no more than what stuck queries pin (replaced parts held
      past their deadline): one more `wait_freed` deadline (`wait_lingering`), once until an undo
      goes through.
    - `Split`: still short, an entry of several steps gives way to them (`split_last`), undone one
      at a time. The states between are states of the step sequence the attempt's batch skipped,
      which §3.5 makes safe; every other state the revert publishes is one the attempt published,
      or O.
    - `Refuse`: a single step still short: the revert stops (15:12) before fetching anything, as a
      forward step whose planned peak no longer fits does: "undoing <names> would peak at <n> MiB,
      over bundle_budget_mib <m>", permanent, so `recovery_unavailable`.
  - When an undo fails anyway: a publication undoing several gives way to the last alone (until
    one goes through); a budget refusal of one entry within what stuck queries pin waits one more
    deadline and tries it again; a budget refusal of an entry with steps splits it; anything else
    stops the revert, a budget refusal permanently. For an entry with a cost, memory doesn't reach
    the budget refusals: the cut's peak (the plan's figures, the verify tolerance as margin) is at
    least what `fit_step` finds for the built version, so the cut waits, splits or refuses first
    (and a loader allowance short of memory fails at `verify`, not `budget`). They stand for the
    entries of unknown cost; a file that can't be had reaches the first (the test below).
  - The budget: the attempt's `bundle_budget_mib`, which the journal records when the attempt
    starts (`Journal::budget_mib`): the attempt's batches were cut within it and its start state
    fit it (§3.7, §5.2). When an attempt from the leftover continues a pending revert's journal,
    the newest attempt's budget applies (the coordinator's rule). Everything else, the
    `overlay_budget_mib` with it, is the running config's (`revert_config`).
  - `step_by_step` never joins entries, so its tests still see one undo per publication.
  - Undoing k batches at once peaks at about what the k batches would have together going
    forward, which their own cut didn't fit; so with memory and the budget unchanged the cut
    undoes the attempt's batches about as they went out, and merges and splits come from memory
    or a budget that changed since (a part freed or still pinned, a revert continued under a newer
    attempt's budget). The tests change the budget with a testkit-only knob,
    `BundleTuning::revert_budget_mib` (an `AtomicU32` in MiB, 0 off: no field or branch outside
    the `testkit` feature, like `observe`). Every other revert test runs with it off, on the
    journal's budget.
  Tests: `journal::tests::a_revert_undoes_entries_together_while_they_fit_and_splits_one_that_doesnt`
  (joins, the reserve, one at a time, `Wait` within what is pinned and `Refuse` past it, `Split`),
  `an_unknown_cost_is_never_joined_and_what_is_in_memory_costs_nothing`,
  `steps_are_kept_only_when_they_add_up_to_their_publication`. In `activation.rs`, on
  `Headroom`'s O and T (16 shards of about 235 KiB, T swapping more than eight, its last swapped
  shard unavailable), one per rung:
  `a_revert_with_room_undoes_the_attempts_batches_in_one_publication` (the knob at 256 MiB: three
  batches undone in one publication, to O exactly);
  `a_revert_that_cant_undo_batches_together_undoes_them_one_at_a_time` (O's file for the shard
  T's first batch replaces gone from the store and core: each publication reaching that batch
  fails, the batches after it are undone one by one, the revert stops at it, `reverting`; once
  the file is back, a newer config naming O's head, a new object, finishes the revert first);
  `a_revert_short_of_a_batchs_room_undoes_its_steps_over_several_publications` (an observer sets
  the knob at each forward publication to what is resident plus 400 KiB: each step undone once,
  the last first, over more publications than the attempt made);
  `a_revert_without_room_for_a_step_stops_and_completes_within_its_attempts_budget` (the knob at
  1 MiB: `recovery_unavailable` naming it, nothing undone; the knob off, the next try completes on
  the journal's budget); and on `StuckQuery` (T swaps `s`'s shards step by step, adds `big` and
  fails adding `late`; a reader holds the state with `big`, so once `big` is undone it lingers and
  `s`'s last step fits only without it): `a_revert_short_by_what_a_stuck_query_pins_waits_for_it`
  (no publication between `big`'s deadline and the reader's end, then it completes with no failed
  try; with the cut's lingering bytes forced to 0 it refuses instead, so the test reaches `Wait`)
  and `a_revert_short_by_what_a_stuck_query_pins_stops_after_one_more_deadline` (the reader never
  ends: no `recovery_unavailable` before the second deadline, one after it, nothing more undone).
  Core going back to O itself while a revert is pending: above, "The revert's convergence".

- **`step_by_step`** (testkit tuning, `BundleTuning`): every step its own batch, never at once
  (`batch::single`). The tests of single steps (layers, unions, cold phases, held readers) run
  with it, so each step's publication is still seen; the object gate and the executed-plan tests
  run the batches as planned.

- **Phase 1 attaching the layers** (§3.2, §3.5; `attach_layers`, `attach_layer`). After
  `enter_union`, each `Attachment::Layer` of the `Begin` step whose planned layer is
  `Layer::Attach(files)` attaches with the first batch's publication, before any part of the
  bundle swaps: the files load with a `Loader` on T's `HeadInfo` (`Loader::layer`, from the store,
  else core) within what the budget leaves (`allowance_for`, the generalised `step_allowance`, at
  `Layer::cost`), join the version the batch built for the bundle, else the one serving
  (`Bundle::with_layer_of`, new in picket-bundle: it records T's `HeadMeta` first, since
  `with_overrides` takes only parts of heads the bundle records and T's head step hasn't run), are
  checked by `fit` (not beside: phase 1 is its batch's first step) and pended. `run_plan` keeps
  what each head step then runs with (`given`): `Layer::Kept`, so the head step attaches nothing
  and is named `layer=kept`; or, when phase 1 couldn't attach the layer, `Layer::Refused(why)`.
  - A permanent load error (core's 404 for a file never kept here), a permanent budget refusal
    from `fit`, or `with_layer_of` refusing leaves the bundle unlayered: divergence
    `bundle b: phase 1 attached no layer: <why>`, and its head step runs with
    `Layer::Refused(why)`, logging `no activation layer`, its `activated` event carrying
    `no_layer`, and recording `bundle b head: ran without its layer: <why>`.
  - A transient error (a 503, an allowance that doesn't fit for now) fails the attempt at the
    bundle's `overrides` (`bundle_failed`), nothing published (the batch's pends are dropped), so
    the retry attaches it. So does T's head failing to read, as it fails the head step's
    `prepare_bundle`.
  - The journal needed no change: phase 1's publication is journaled like any other, and its undo
    rebuilds the version from the one serving with `keeping_layer` of the heads it had, whose
    `refresh_fast_path` drops T's record (no part or layer part names it) and recomputes the IPv4
    fast path.
  - A layer phase 1 didn't attach (it attaches every one the plan gives, the `Begin` step being
    every plan's first) would still attach at the head step from the plan's `Attach`, the name
    then differing from the approved `layer=kept` and recorded as `unexplained`: a guard, not a
    path.
  - Tests: `phase_one_attaches_the_targets_file_before_the_head_step` (picket-bundle:
    `with_layer_of`, the head step keeping the layer, `keeping_layer(&[])` back to the bundle as
    it was, the record dropped when no part of T's file joins, another bundle's head refused);
    `a_layered_head_step_executes_what_the_preflight_approved` (`begin layers=b` alone, an
    observer seeing O's head under the layer `[O, T]`, then `tier2 b head layer=kept`);
    `a_failed_attempt_reverts_what_it_published` (`revert begin layers=b` last, O exactly);
    `a_failure_after_phase_1_takes_its_layer_back_to_o_exactly` (T's `overrides.bin` at 503:
    `activation_failed` at `overrides`, nothing published or reverted, O exactly; then T's
    `rich.json` at 503 fails the head step right after phase 1's publication: the record is
    `[begin layers=b], [revert begin layers=b]`, O exactly; then T completes as approved);
    `a_layer_file_core_no_longer_has_leaves_the_bundle_unlayered_and_says_why` (T's file 404:
    phase 1 publishes nothing, and `tier2 b head no layer` in place of the approved name, both
    departures recorded with the file's 404, the empty batch recorded too, `no_layer` on the
    head's `activated`). Renamed:
    `a_layer_file_unavailable_for_now_fails_the_head_step_for_a_retry_with_it` is now
    `a_layer_file_unavailable_for_now_fails_phase_1_for_a_retry_with_it` (its failure is at
    `overrides`, not `head`).

  A staged build takes no layer (`Choice::Given(Layer::None)`, as the object's plan costs it):
  the config swap that publishes it drops every layer.

- **Admission by `plan_object`** (§5.3; `activate_locked`, `admission`, `refusal_error`,
  `evict_for`, `detach_planned`). Phase 0 is the object's plan alone: `plan_config`, its
  `LayerGate`, `plan_items`, `ConfigPlan`, `excluded_bundles`, `plan::peak_fit` (with
  `PeakFit`) and `plan::plan`'s `refuse` argument are gone.
  - The plan's reader (`BundleManager::plan_object`) reads every head the config names, from the
    cache, else disk or core. One it can't read fails the attempt at that bundle's `head` with
    the read's own error, as the preflight does, rather than reaching the planner's `Wait` for an
    unread head (a divergence from `plan_object`'s own handling, which stays for its callers in
    tests). An old head it can't read is still left out (that undo can't be costed).
  - `Normal` and `Degraded` run (`run_plan`). `Wait` is a retry at stage `budget` and `Refused` a
    failure at stage `budget`, nothing fetched or changed. Each names a component
    (`plan::object::At`, new on `Refusal` and `Wait`): a bundle step's bundle and part; phase 1's
    first bundle whose layer takes it over; the staged step's staged bundle part or changed
    verdict directory with which it passes; for the steady state or the overlays, what stays
    counted first, then the first changed bundle (in name order) or directory with which the
    target's share passes; else the config. A bundle or set gets the `activation_failed` event and
    `set_failed_at`, as `plan_config`'s errors did; the config gets neither, as before. A step's
    refusal reads `<step>: ` and `peak_over_budget`'s reason (what the running config keeps
    until the swap, what to raise the budget to); the steady state's is the plan's own. A re-plan
    after a held reader names the config (`At::Config`): it fails the attempt mid-way, as before.
  - A start from disk is admitted by the plan of its stored config (the target with that
    `config`) as any attempt is; a head it can't read falls back (§3.7 Restart, below).
  - The bundles neither config names (`Mode::Evicted`) are unloaded before the journal starts when
    some batch's peak needs their room (`evict_for`), as `plan_config` did when its peak needed
    it; else they stay until the swap drops them, and `fit_bytes` unloads them should memory run
    short. A divergence from the plan's text ("residents no config names are unloaded first"):
    the unload waits for each to be freed, so a holder stalls the attempt by a `wait_freed`
    deadline for room it doesn't need (`tests/dns.rs`'s `set_config` holds its hand-set
    bundles, and failed when the unload was unconditional). Accepted by the owner, 2026-12-02.
  - `target_dirs` (what the per-step checks count for each provider) comes from the preflight's
    verdict heads.
  - `ObjectPlan.detach` is acted on: the staged step's build first detaches those running sets
    (`detach_planned`; `detach_set` now says whether the set ran), and the step is named
    `staged … detach=vp`; a set no longer running is a divergence. `prepare_set`'s own detach
    stays, as the guard for a directory the plan didn't know wouldn't fit, now recorded as a
    divergence. So a set is detached by one of them only, at most once.
  - Exclude roles, the gate's other reason: `taint::table` stages a bundle with an exclude role in
    either config (`Exclude` alone, `TwoRoles` beside a block, allow or include role), and the
    degraded split puts it in union mode (`split_mode`), so the plan never layers it. The gate's
    exclusion refusal was redundant in the object path.
  - Tests: in the planner, `refusals_and_waits_name_what_passes_the_budget`,
    `an_excluded_bundle_beside_its_block_role_never_takes_a_layer` (excluded by the running
    config, the target or both: staged for `TwoRoles`, union mode in the degraded split, where
    the same change unexcluded is layered) and
    `a_removed_providers_directory_is_never_waited_for_before_the_swap` (the #229 scenario
    `peak_fit`'s test held, on the object's plan). Live:
    `an_excluded_bundle_attaches_no_layer_and_keeps_its_names_excluded` passes without the gate;
    `a_config_its_heads_show_cant_fit_is_refused_with_nothing_fetched` checks the record
    (`refused: …`, nothing approved or run);
    `a_verdict_directory_that_fits_only_without_the_running_one_is_replaced_degraded` checks the
    attempt ran as approved, its last publication `staged detach=vp`, and its held-reader twin
    that the attempt going live ran as approved. The budget tests' components (`b`, `y`, `y2`,
    `vp`) and reasons hold unchanged. Before the switch, both admissions ran on every attempt of
    the suite, aborting on a disagreement: there was none.

- **The transitional runtime and union mode for exclude-role bundles** (§3.9; item 4 below).
  - The exclusion reads the retained version: a lookup scope's `exclude_bundles` (the provider's
    and the attachment's) go through `filter::excluded_by`, true when the name is in the bundle
    or, while it is in union mode, in the version it ran before (`Bundle::previous`), in the
    pipeline's sync lookups and in `explain`'s `excluded_by`. Include lists keep `in_bundle`, the
    version serving only. Only the degraded split puts an exclude-role bundle in union mode (the
    normal path stages it), and an allow bundle in union mode has no exclude role there either
    (`TwoRoles` stages it), so the change reaches no other path.
  - A bundle in union mode waits for none of the parts its steps replace (`run_step`'s
    `waiting`): its retained version holds them until phase 3, which frees them with the rest
    and counts any still held as lingering (§5.2). Before, every union step's batch ran out the
    `wait_freed` deadline (120 s) waiting for them, unseen because no test published a union's
    step before the swap (the gate's objects fit at once, and its step-by-step seeds hold no
    union step); the exclusion test below stalled on it.
  - The transitional runtime: `dns::runtime::transitional_allows` gives, for each profile of the
    running config whose list the target's same profile extends, the running list followed by
    the bundles only the target lists (a profile only the target has isn't served before the
    swap; one the target drops keeps its list); `DnsRuntime::transitional` is the running config
    rebuilt with those lists. The planner adds the `Transitional` step only when some list grows
    (it compared the whole allow maps before, so a list that only shrank, or a profile only the
    target has, gave a step with nothing to publish). `run_plan` builds it
    (`BundleManager::transitional`, on a blocking thread) and holds it for its batch's
    publication (`pending_dns`; `publish_pending` publishes it through `swap_with`, even with no
    bundle in the batch). The journal entry keeps the runtime that publication replaced
    (`journal::Entry.dns`), and the undo publishes it again with the entry's bundles, named
    `revert transitional`; a revert's last publication serves the running lists. Phase 3 replaces
    it with the config's runtime; when the step falls in the last batch it is dropped unpublished
    (phase 3 is that batch's publication). The step's name stays `transitional`, as approved. A
    runtime that can't be built (the running config built, so only were that to change), no
    running config, or no list growing at run time (the plan saw the same running config, under
    the same lock) is recorded as a departure, the running lists then serving until the swap:
    guards, not paths.
  - Tests: `the_transitional_runtime_allows_by_both_lists` (runtime: the lists, the rest of the
    running runtime unchanged, both directions);
    `the_transitional_runtime_follows_the_targets_new_bundles` (planner: the added allow bundle,
    `transitional`, the split block bundles, `staged`, which drops it; none when the list only
    shrinks). Live, each step its own batch, a budget
    splitting the staged group: `a_degraded_transition_allows_by_both_allow_lists_until_the_swap`
    (T adds allow bundle `x` to the default profile and blocks `n.test` in the split bundle `s`,
    which O leaves unblocked: `n.test` is never blocked at any publication, the transitional
    runtime serves `[x]` under O's object, and the attempt runs as approved, `transitional` after
    `add x` and before `s`'s first part; with T's last changed shard at 503, the revert undoes it,
    `revert transitional` among the undos, the last publication serving O's empty list without
    `x`, then the retry completes as approved). Without the runtime, `n.test` was blocked from
    the publication of the `s` shard holding its key.
    `an_excluded_bundle_split_by_a_degraded_transition_keeps_its_names_excluded` (`e`, only in a
    lookup provider's `exclude_bundles`, union mode in the split; T moves `a<i>.p<i>.test` from
    its own key to its parent's, as deltas over O so each changed shard is a step; the provider
    blocks whatever it is asked: none of the forty names is looked up at any publication, a name
    `e` never holds always is, and the attempt runs as approved). Without the retained version
    consulted, three of the names were looked up mid-way.
  - The gate's degraded variant,
    `object_transitions_degraded_never_block_what_the_split_leaves_alone` (each step its own
    batch). `BundleTuning.split_staged` (testkit, passed to the planner as
    `Start.split_staged`) splits a staged group that fits as one that doesn't would, so every
    seed whose plan stages anything runs degraded: the split, the unions, the transitional
    runtime and their revert. The split can block a name both revisions allow (accepted,
    alerted), so the intermediate assertion holds the queries it leaves alone: those served,
    under both revisions, by profiles whose lists in neither revision name a split bundle
    (`objects::untouched`, by `objects::profile_of`, edge.md §5's choice: the clients' ranges most
    specific first, ties to the first listed, those with no profile skipped, else the default).
    The attempt's record says which bundles split (`Executed.split`, new). In the plain draws
    every query's profile listed a split bundle (none held over the 8 seeds), so half the
    degraded seeds keep one profile out: `kids` lists only the bundles the transition leaves as
    they are or adds or drops whole, and the tablet is on it in both revisions. The revert must
    end on O exactly: its object, its versions and each profile's allow list as it served
    (`ObjectPublication.allow`, new), so a transitional runtime left published fails it. The
    swap equals T's reference for every query. Over the 8 seeds, 21 degraded attempts, 7 of them
    publishing the transitional runtime, and 120 queries held (summed over the attempts); over
    48 (`PICKET_PARITY_LIVE=1`), 116, 58 and 2340. No violation in either, and the two other
    gates are unchanged (they never plan a degraded attempt; if one did, its held queries would
    be these).

- **`activation_unstaged`, and no secrets input** (item 5 below).
  - `bundles/unstaged.rs` builds the events from the plan, and `run_plan` sends them, so
    `activate_locked` is unchanged (step 6b's boundary events sit there). One per attempt and
    reason, by construction: `run_plan` runs once per attempt, sends `headroom` and
    `after_degraded` before its first batch, and `revert_headroom` with the first batch whose
    first step's undo doesn't fit. Each field set is in `event_kind::ACTIVATION_UNSTAGED`'s doc
    (picket-api), with `target`, the attempt's object.
  - `headroom`, for a plan degraded by the staged group's split: the bundles split, each one's
    parts (the parts its steps swap, as events name them), why each staged (`taint`, from the
    normal plan's `Staged` reasons, kept as `Degraded.taint`, new, and named by
    `StageReason::label`), the staged step's peak in the normal plan and the headroom it had, and
    the protections dropped. A plan the verdict-set detach made fit sends none: `detach_set`'s
    event, one per set (record 0150), is that plan's, unchanged.
  - `after_degraded`, for an attempt from a leftover (`Start::leftover`, what the planner read):
    `leftover_of` names the object whose failed revert left the state (the pending revert's
    target). An attempt that is both also sends `headroom`; the plan's outcome names only one
    reason (`headroom`). A resume sends neither.
  - `revert_headroom`: the first such step, its forward peak, its undo's peak (null when it
    can't be costed) and the headroom, and `steps`, every such step of the batches as they stand
    then (a re-plan's later ones are covered by the dedupe, as the plan's "per attempt and
    reason" asks; the coordinator confirmed this reading). `batch::single`, the step-by-step
    tuning's batches, now sets
    `revert_headroom` as `batch::batches` does; before, a step-by-step plan never had it.
  - Divergence from the plan's text (§3.3: a provider unit's triggers include "a referenced
    secret"): there is no secrets input. Secrets never change within an activation: the round
    applies a new envelope to the running lookup clients in place before it fetches the config
    (0131), and the config carries only `${secret:name}` references, so a changed reference is a
    settings change (`UnitTrigger::Settings`). The always-empty `Start::secrets`, `closure`'s
    `secrets` and `UnitTrigger::Secrets` are deleted. A secret's new value reaches the running
    clients outside any activation (0131's choice); it is no transition of the object, so
    neither the gate nor core's replay judges it. Accepted by the owner on 2026-12-03.
  - Not done: `start_from_disk`'s reason (§3.7's restart, with item 6's deletions).
  - Tests: in the planner, `the_staged_step_over_the_headroom_degrades` (`Degraded.taint`, and
    the `headroom` fields: bundles, the Tier2 parts, `profile: home`, the peaks, none for a
    normal plan or an `after_degraded` one) and `batches_and_their_revert_peaks` (the
    `revert_headroom` fields, the step-by-step batches giving the same step, a null undo peak
    for an unknown head). Live: `a_degraded_split_executes_what_the_preflight_approved` (one
    `headroom` event: `s`, `no_role`, a part per `tier2 s` step it ran, the peak over the budget);
    `a_degraded_transition_allows_by_both_allow_lists_until_the_swap` (one per attempt, the failed
    one and its retry each); `a_newer_target_from_a_leftover_runs_degraded_and_says_so` (new: T's
    revert can't run, and T2 from the leftover sends one `after_degraded` naming T2 and T, and
    completes), its twin where T resumes sending none;
    `a_step_whose_undo_cant_fit_is_taken_and_reported_once` (new: O's hints give each shard a
    64 MiB scratch, the budget is 32 MiB: one `revert_headroom` for the attempt, every replacing
    step listed, the attempt normal and as approved).

- **Retention** (item 6, its first part; §3.7 "Store retention" and "Other writers", §5.4).
  - `complete_head` at phase 3 and the record put back at the revert's end were already in
    (item 1); this adds the rest.
  - `BundleRecord.held` (new, left out of `active.json` when empty): `start_head` takes the
    heads the bundle serves (`serving_set`: the published version's and the batch's) and, when
    it replaces an active head recorded part-way whose parts serve, moves that head to `held`
    (an attempt from a leftover). At most `record::MAX_HELD` (6), the oldest dropped, so with
    the active and previous heads `have` stays within core's 8 per bundle (`MAX_HAVE_IDS`);
    going back to a held head takes it out. Phase 3's record block clears them (the config
    swap); a revert that completes puts the record back as the attempt found it. `parse`
    checks the held ids. `BundleRecord::heads()` (new) lists active, previous, held.
  - `serving_heads` (new): a published bundle's `part_heads` (R), its layer's heads, and the
    same of a union's retained version. `prune_heads` keeps those (its own walk of hot, IP,
    pattern and cold shards was `part_heads` without the layer and the union) and every head
    the record keeps; `gc` keeps the files of the record's heads and of the serving heads, and
    the cold and `overrides.bin` files of a union's retained version too; `heads_to_keep` adds
    held heads as not needed (a start from disk runs O; the journal is in memory).
  - `BundleHave` reports each bundle's recorded heads (active, previous, held), then any other
    serving head, from `BundleManager.serving` (new: the serving heads per bundle, refreshed in
    `store_active` when the bundles change), since `have` has no `Edge`.
  - Other writers: while a journal is pending (`journal_pending`: a revert pending, or
    publications not undone, as with `tuning.revert` off) `follow_locations` leaves every
    bundle alone (no cold load or unload, so no `complete_head` either; verdict sets and file
    moves go on), and `unload_for_placement` leaves a bundle's cold part loaded (its reads fail
    open). Either sets `follow_deferred`; `activate` wakes the follower once the journal has
    dropped (phase 3, or a revert that completed). No `gc` after a revert was already so (only
    phase 3 and a refusal's `drop_refused` run it).
  - Tests: `record::a_replaced_head_whose_parts_serve_is_held_until_the_swap` (held, the cap,
    the round trip, `parse` refusing a bad held id);
    `a_head_a_newer_target_replaced_under_a_leftover_is_held_until_the_swap` (new, a third case
    of `unrecoverable_revert`: T2 from T's leftover fails at first, its revert stops at T's
    leftover again; the record has T2 active, O previous, T held, on disk too, and `have` lists
    T2, O, T; once T2 completes `held` is empty and `have` lists T2, O);
    `the_follower_leaves_bundles_alone_while_a_revert_is_pending` (new: T fails without an SSD
    and its revert stops; the SSD returns and the follower doesn't load the cold part of the
    head b runs, nor write `complete`; with the deferral off it does, so the test fails).
  - Not covered by a test of its own: `gc` keeping a held head's files (a held head's parts
    usually still serve, so the serving heads keep them too) and `unload_for_placement`'s
    deferral (it needs a page-file directory gone under storage that passes its checks).

- **One snapshot per query** (item 6, its second part; §3.6).
  - picket-lookup: `LookupClient::snapshot` returns a `ClientSnapshot` (new) fixing the
    current `Spec` and verdict-set hook. Its `lookup_sync` reads only those: no restart when
    the generation moves on (the result carries the snapshot's generation), its set read is
    never stale, its waits never end on a generation change. Shared with the client: the RAM
    tier (a snapshot of a generation no longer current reads none of it, so its misses drop
    none of the current entries), admission, breaker, metrics and single-flight (a call is
    joined only within its generation and epoch). A call of a generation no longer current is
    still not stored, nor one spanning a set activation (today's rules). The call runs under
    the current spec while its definition (`Spec.definition`, new: moved on by a change of
    module, config, generation or settings, not by a secrets-only update) is the snapshot's,
    else under the snapshot's own spec, so a new secret value still reaches running lookups
    in place (0131) while a staged provider unit's old settings serve the queries that started
    before phase 3.
  - Divergence from providers.md §4's "a lookup never decides with the result of a call whose
    generation is no longer current: it starts again under the new one": through a snapshot
    (the edge's queries) the generation is the snapshot's, as §3.6 makes provider settings
    immutable per snapshot; the rule holds for `LookupClient::lookup_sync` and core's async
    lookups, unchanged.
  - Tests (picket-lookup): `a_snapshot_keeps_its_settings_and_set`,
    `an_old_snapshots_call_answers_it_and_stores_nothing`,
    `a_snapshots_lookup_across_a_generation_change_keeps_its_own`,
    `a_secrets_update_reaches_a_snapshots_calls`.
  - The edge: `ActiveState.services` (new, `dns/services.rs`): each sync provider's
    `ClientSnapshot` and the upstream groups (`UpstreamPool::groups`). `store_active` captures
    it at every publication, after phase 3 has configured the pool, the cache and the lookup
    clients and attached the sets, and after `drop_sets`/`unload_sets` detach a set (their
    `refresh_versions` publishes); `DnsActivator` captures it, the foundation's config-only
    activator keeps the previous one. The pipeline reads the providers (`run_lookups`) and the
    group for the cache key and `optimistic` from the query's snapshot, and the cache's
    `prefetch_min_hits` and `stale_ttl_s` from its runtime (`rt.cache`); `dns/explain.rs` reads
    the providers from the snapshot it loads.
  - Upstreams: `ResolveRequest.generation` (new, the cache key's) picks the group:
    `UpstreamPool::group_of` returns the current group of that generation, or a replaced one a
    snapshot still holds (`retired`, weak references), else the current group (a refresh of an
    entry whose generation nothing holds). So a resolution started under an old snapshot uses
    its upstreams throughout. `max_rrset_records` moved from the pool onto each `Group` and into
    its generation: a new limit is a new generation, so answers scrubbed under the old limit
    aren't served under the new one.
  - Not in this commit: an edge test of an upstream resolution held across the swap (the
    pipeline starts its upstream fetch with the query, so no test reaches the window
    deterministically; the pool's `a_held_generation_resolves_with_its_own_upstreams` covers
    `group_of`); the memory planner counting old clients' RAM tiers (outside the bundle budget,
    capped by `cache.max_mib`; old verdict directories were already counted as retired);
    `attempt_id` and `publication_id` on snapshots and query records, step 6b's.
  - Tests (edge): `a_query_held_across_a_config_swap_decides_with_its_snapshots_provider` (new:
    a sync lookup in flight when a new provider definition goes live answers with its snapshot's
    call, a Block, with no restart; the next query runs under the new definition; with the
    pipeline on the client's own `lookup_sync` it fails), the pool's
    `a_held_generation_resolves_with_its_own_upstreams` (new). Changed:
    `upstream_changes_never_reuse_old_answers` configures the pool by hand and now publishes
    after it (`dnsh::publish_services`), as an activation does; a query no longer reads the
    pool's current group, so without a publication the new upstream isn't live.
  - With step 6b merged: #262's `Edge.shared_transitions` (a query whose steady snapshot
    predates an attempt's in-place change to the pool, cache, lookup clients or verdict sets
    gets that attempt's `attempt_id`, `QLog::fill`) stayed at first. The snapshot covers what a
    query reads of the lookup clients, their sets and the upstream groups, but two in-place
    changes still reached a query in flight: `drop_sets` took a dropped provider's page files
    out of the page registry at once (`forget_owner`), so a snapshot's pinned set read nothing
    and the lookup went to the provider (#262's
    `in_flight_query_across_shared_lookup_reconfig_gets_attempt_id`: its query was allowed, and
    tagged); and the resolver cache read `stale_max_s` live (`DnsCache::get`). Both are fixed
    since and the tag is gone (**No in-place change reaches a query in flight**, below).

- **No in-place change reaches a query in flight** (§3.6, §4; #262's tag for such a query
  removed).
  - A set a snapshot or a read still holds keeps its page file. `PublishedSets` (new,
    `bundles/verdicts.rs`) tracks every committed set by weak reference, with its provider and
    base page file. `drop_sets` forgets a dropped provider's files once it has published without
    them, but those of a set still held; the garbage collection (`gc`) keeps a held set's base
    registered and on disk, a replaced set's too (the swap's collection forgot a replaced base,
    held or not), and the first collection after the last holder lets go releases it (each
    activation collects as it ends, after phase 3 has waited for a removed provider's
    directory). A provider back by then keeps the file its running set reads. Tracked by set,
    not by directory: sets on different bases can share one directory (the same index bytes,
    as the new test's two one-record sets do). `unload_for_placement` still forgets the
    provider's files at once: its directory is gone from the disk, and a held set's reads then
    fail as not held, fetching nothing, as before.
  - `DnsCache::get` takes `stale_max_s` from its caller: a query's from its runtime
    (`rt.cache`, as `prefetch_min_hits` and `stale_ttl_s` already were); a provider host's
    resolution (`UpstreamNames`), outside any query snapshot, the setting current now.
  - So a query reads, to its end, what its snapshot published: the lookup clients' settings
    and sets (with their page files), the upstream groups, the bundles and the runtime with
    its cache settings. What stays shared is shared by design (above): the providers' RAM tiers
    (a snapshot of an old generation reads none), admission, breakers, the cache's entries and
    the upstreams' connections; none turns a snapshot's answer into another revision's.
    #262's `Edge.shared_transitions` (with `begin_shared_mutation` and `QLog::fill(edge)`)
    tagged a query whose steady snapshot predated an attempt's in-place change with that
    attempt's `attempt_id`, so core judged it against both revisions. With nothing in place
    reaching it, the query answers by the revision it took, and its record (no `attempt_id`,
    that publication's `versions` and `publication_id`) is judged against that revision: the
    tag is removed. Phase 3 keeps #262's earlier tag: an attempt that has published nothing yet
    publishes its serving state tagged before the config's in-place changes
    (`boundary_events_snapshot_ids_and_failed_attempts` checks it), so the queries started in
    that span are in the attempt's window; they read O throughout, so the tag only widens what
    core accepts for them.
  - Tests: `in_flight_query_across_shared_lookup_reconfig_gets_attempt_id` is now
    `in_flight_query_across_shared_lookup_reconfig_is_judged_against_o`. Its in-flight O query
    waits out its paused cold read (`dns.cold_budget` 30 s), so it holds O's snapshot across
    the swap; before, it gave up the read after the 250 ms budget, and its allow depended on T
    dropping `vp` within that time. The dropped set's page file stays registered while the
    query holds it; released, the query blocks by `vp` (the provider answers clean: the block is
    the set's) with no `attempt_id` and O's versions, and the file is released after (without
    the retention the test fails).
    `a_replaced_verdict_set_keeps_its_page_file_while_a_reader_holds_it` (new: a replaced
    base a reader holds stays registered, and on disk, through the swap's
    collection and the next, and goes at the first collection after the reader lets go; it
    fails without the collection's keep). `degraded_replacement` checks that the detached set
    a reader holds keeps its page file, and that the file goes once nothing holds the set.
    Unit: `an_expired_entry_is_servable_within_the_callers_stale_max`.

- **A start from disk runs the plan** (§3.7 Restart; `activate_locked`, `fall_back`,
  `unloadable`, `started_from_disk`, `unstaged::start_from_disk`).
  - The stored config (its maps from the record, as before) is planned, admitted and run by
    `run_plan` like any target. A bundle whose head loads from neither the store nor core (its
    head unreadable at the plan, or its whole load failing at any stage but `budget`) serves the
    record's `active` head as the start found it, else (that head the same, or failing too) is
    left out of the config the start runs with, like a bundle the edge doesn't hold; the start
    is planned again, what it built unpublished dropped (`drop_unpublished`, also `reverted`'s
    first step now), what it published kept (planned as resident). The bundle's record goes back
    to what the start found, and phase 3 records the stored config's maps (`record.bundles`,
    `configs`, `heads` kept by them), not what serves, so the next start tries the stored heads
    again. Such a bundle gets no `activation_failed` (`BundleManager.from_disk`; a `budget`
    failure still does and fails the start, as before).
  - As it goes live (before phase 3's publication) a start that fell back, or that runs an older
    stored config than the newest, raises `activation_unstaged` (`start_from_disk`): `target`,
    `newest` (the newest's object when an older one runs), `bundles` (each one's stored head,
    what serves, why), and core's window fields (`attempt_id`, new; `previous_object`, the stored
    config's object from its maps; `leftover_objects`, the objects whose recorded maps name a
    head served instead; `seq_start`). With bundles fallen back, phase 3 publishes with that
    `attempt_id`, so the leftover's queries carry it (follower publications keep it), and
    `disk_leftover` holds until the next config swap: every attempt from it plans with
    `leftover` and is `after_degraded` (`unstaged`'s event with `leftover_of` null, and
    `activation_started`'s `mode`), core carrying the leftover objects over from the window.
  - Divergences: the record's head loads as any head does, from the store, else core (the plan
    says from the store; it differs only when core lacks the stored head and has the record's).
    An attempt for the stored config's own object from the leftover is `after_degraded` too,
    not a resume (no journal is pending). `leftover_objects` is empty when no recorded config
    names the head served (a mid-attempt target's maps are recorded only at its swap). An older
    stored config that runs without falling back sends the event, but serves no leftover. A
    start that waits (`Wait`, only for parts or directories held, which nothing is at a start)
    is a retry, as for any attempt, not run anyway. A head fails over only while every store is
    usable (`store_settled`: no SSD, or it passes): until then it may be on an SSD not mounted
    yet, and the start is retried as before
    (`after_a_reboot_with_core_down_the_edge_starts_once_the_ssd_mounts` caught this: the record
    read from the SSD before it passed, its head not, and the bundle was left out).
  - Deleted: `run_by_bundle`; d309166's fallback to the previous head (`run_bundle`'s and
    `activate_bundle`'s `fallback`, `activate_whole`'s second load); with them `Publish::Now`
    and what only it reached (the non-staged `activate_bundle`, `Choice::Plan`, `finish_head`,
    `after_swap`'s wait, `end_steps`' and `out`'s `Now` arms) and `Executed::by_bundle`.
    `heads_to_keep` no longer needs a part-way head's previous head (nothing loads it now): needed
    are the heads the running config serves.
  - Tests: `restart_mid_activation_then_an_offline_start_from_disk`'s last part now expects the
    bundle left out (the stored head's files gone, core down, the record's head the same), with
    the record's maps kept; `a_start_from_disk_serves_the_records_head_or_leaves_the_bundle_out`
    (new: the stored head gone from store and core serves the record's head, with the event, its
    window id on the leftover's queries and no `activation_failed`; the next attempt is
    `after_degraded` and its swap records core's heads; with the record's head gone too, the
    bundle is left out).

Step 6b's boundary events (#260) sit in `activate_locked`: `activation_started` once the plan is
accepted just before `run_plan`, `activation_failed` once per failed post-plan attempt (before
reverting), `activation_reverted` once `O` is restored, and `activation_completed` after
`complete_heads` and clearing `revert_pending`.

Fixed flake: `a_start_left_mixed_by_a_stuck_activation_keeps_its_layer_into_the_next` gave the
files back before offering T2, so T1's retry could complete first and leave T2 two layer files
(about one run in six). The files now come back only once an `activation_failed` for T2's head
shows its own attempt stopped on them (15 runs in a row pass).

Fixed race: `a_corrupt_replacement_keeps_the_layer_until_a_valid_retry_completes`'s
`until_stuck` read the live bundle once `activation_reverted` was out, but the retry (50 ms
later) could already have attached its layer at phase 1, so the read saw the retry's state. It
now reads the publications (`tests/support/publications.rs`'s `Publication.versions`, new): the
attempt's layered ones, then the revert's first unlayered one, which must be O's plain version.
Fixed race: `missing_core_blobs_leave_refetch_slots_for_other_bundles` (and its twin
`inaccessible_shards_...`, through `cold_edge`) registered its made-up page files once the head
ran complete, but the activation collects garbage after that, as it ends; a collection landing
after the registration forgot all 65, and the refetches found nothing to fetch (twice in four
full runs; instrumented, the failing run's collection forgot 65, a passing run's none).
`cold_edge` now returns only once the activation has ended (`convergence.in_progress` empty).
Fixed race: `a_manifest_without_secrets_ends_their_condition_and_record` looked for the stored
envelope's file as soon as `state.json` named none, but convergence deletes the file after that
write (on purpose: a crash between leaves only a stray file the next prune deletes); it now
waits for the file to go (once in four full runs).
Fixed race: `a_start_from_disk_serves_the_records_head_or_leaves_the_bundle_out` shut the edge down
once the record named the config swap's heads, then edited the record on disk for the next start;
but the activation goes on past `shutdown` (which stops only the log shipper) and writes the record
again after the swap (`complete_heads`, `prune_heads`, `gc`), so a late write put the swap's maps
back over the edit, and the next start left the bundle out for a head the test never meant (once in
a full run: `start_from_disk` named a head other than the one the edit stored). It now waits for
the activation to end (`activation_ended`: `convergence.in_progress` empty) before each shutdown
that precedes an edit.
Fixed flake: `object_transitions_never_block_what_every_revision_allows` failed once in a full
run (only nextest's summary kept); the repeated runs (output kept) caught it once at f30f9222,
in run 32 of 36 alone, and it failed twice in a row with item 5's changes, alone and in a full
run: `reverted: 0` in its coverage each time, no violation. Its objects fit at once (384 MiB),
so every attempt is one batch published with the config, and an attempt that fails publishes
nothing to revert.
Its `reverted > 0` held only when a publication under O exactly from another publisher (the
location follower republishing a bundle) landed between the injected failure and the test's
drain of the publications, which counted it as the attempt's: instrumented runs at d0fba314 saw
it in seed 3 in one run, seed 6 in the next, and in none with item 5's timing. The gate now
counts a failing attempt as reverted only when it published a state of its own (not O exactly,
which now includes no layer), checks a publication under O exactly against O's reference, and
holds the plain variant to what it covers: attempts at once, and nothing of a failed one's own
to revert (`at_once > 0`, `reverted == 0`); the `step_by_step` and degraded variants keep
`reverted > 0` and `intermediate > 0`, their batches publishing before the swap. Since
2ee9d210 (admission by the plan) the plain variant never covered a revert; batches there need
bundles large enough for MiB budgets (the gate's random headroom variant, below, "The gate").
The plain variant's new coverage check was accepted by the owner on 2026-12-03.
Fixed: `logs::query_preview::pipeline::published_policy_and_sample_agree_with_wire_replies`
(picket-core) failed every run at d08a3b10. Since a01bcd40 (one snapshot per query, item 6) a
query reads its lookup clients and upstream groups from `ActiveState.services`, and the test's
hand-built state left them empty, so the edge consulted no provider where the preview said it
would. It now captures them (`Services::capture`), as an activation's publication does.

Next, in this order (the coordinator's order for step 6):
1. Done: the journal-driven undo and the gate's `step_by_step` variant (above); the revert
   batched by headroom is item 11.
2. Done: phase 1 attaching the layers (above), as this record's earlier half-design had it.
3. Done: admission by `plan_object` (above).
4. Done: the transitional runtime and union mode for exclude-role bundles, and the object
   gate's degraded variant (above).
5. Done: `activation_unstaged` (`headroom`, `after_degraded`, `revert_headroom`); no secrets
   input (above, a divergence).
6. Done: retention (`record.rs`, `gc`, `prune_heads`, `heads_to_keep`, `BundleHave` `R` and
   the held heads) and one snapshot per query (`dns/pipeline.rs`, `dns/lookups.rs`,
   picket-lookup generations, `bundles/verdicts.rs`), and a start from disk running the plan,
   with what the plan says step 6 replaces deleted (`run_by_bundle`, d309166's fallback; above).
7. Done: core's `recovery_unavailable` alert kind, rippled into the alert catalogue, the OpenAPI
   document (`ui/scripts/update-openapi.sh`) and the UI's terms, attention view and fixtures
   (above, "Core's `recovery_unavailable` alert").
8. Done: `BundleParts.previous` and `Versions.transitional`, replayed by core (above, "What the
   records say of a union's retained version and the transitional runtime").
9. Done: the activation state `reverting` (above).
10. Done: the status counts of §7 (above).
11. Done: the revert batched by headroom (above).
12. Done: core going back to O during a pending revert (above, "The revert's convergence").
13. Done: the gate's random headroom (below, "The gate").
14. Done: the skipped object in the gate, and batches as planned under random headroom (below,
    "The gate").
15. The joint review of steps 4b and 6 (#261): its one fix round, below ("The joint review's
    fixes").

Nothing else is left on the coordinator's list for step 6.

Step 6b (#260) is implemented: the executor emits `activation_started` before `run_plan`,
`activation_completed` after `complete_heads` and clearing `revert_pending`, and window-tagged
`activation_failed` / `activation_reverted` events once per attempt; query records carry
`(attempt_id, publication_id)` from `ActiveState`; and core runs the transition replay check
(`logs/transition_check.rs`).

## The joint review's fixes

The review's items by number (#261), each with what changed and the test that fails without it.

Bugs:
1. **A re-plan after a held reader started from a batch count.** `run_plan` passed the batch's
   last step index to `batch::replan`, which took it for a count of batches done and started at
   that batch's end in the original cut: with batches of several steps it skipped steps or ran a
   batch again. `replan(plan, from, start, lingering)` now re-cuts from the step after the batch,
   from the resident memory measured then (`resident`, the parts still held counted as
   lingering, each part on its own: `wait_until_freed` lingers each held part with its own bytes,
   so one freed stops counting while another is held). `run_plan` fails the attempt, `stopped:
   the batches ended … before the plan's last step`, if its batches end before the plan's last
   step. Tests: `a_held_reader_replans_batches_of_several_steps_from_the_step_after` (every
   approved step runs once, in order; with the old index the re-plan ran batch 1 again), and the
   planner's `a_wait_freed_past_its_deadline_replans_the_next_batches` with batches of several
   steps.
2. **A failure for good whose revert stopped was never retried.** Convergence set `failed` and no
   retry, so the pending revert never ran again and the edge served the leftover, `reverting`,
   until core sent another object. A failure while a revert is pending is now retried on the
   backoff whatever its kind (`Convergence::fail`): each retry tries the revert first, raises
   `recovery_unavailable` when it can't run, and once the revert completes, the target, if it
   still fails for good, is refused from O. That covers an admission refusal from a leftover too
   (§3.7: a newer target that doesn't fit waits). And a failed attempt with a journal pending no
   longer runs `drop_refused`: it unloaded every bundle the running config doesn't name, outside
   the journal (an added allow bundle the transitional runtime still refers to), and swept the
   store. The journal's undo takes out what the attempt added; a failure with no journal
   pending, or the next config swap, sweeps. Tests:
   `a_failure_for_good_whose_revert_stops_is_retried_until_the_revert_completes`,
   `a_newer_target_that_doesnt_fit_from_a_leftover_waits_for_the_revert` (both time out without
   the convergence change) and `a_stopped_revert_keeps_its_leftover_for_the_journal_to_undo`
   (degraded, `x` added first: without the guard `x` is unloaded under the leftover).
3. **The degraded re-plan could drop the layer of a bundle that never staged.** `plan_object`
   entered the split for any step over the budget, splitting the staged group whatever the step,
   and `degrade` dropped every layer the sequence couldn't hold, then added them back in bundle
   order: a bundle in normal mode, in a profile nothing taints, could lose its layer without
   being listed as split, its profile losing §3.9's guarantee while the `headroom` event, the
   record and the gate took it as protected. Now only the staged step over the budget splits the
   staged group. `degrade` drops the split bundles' layers first, and only if the sequence still
   doesn't fit the others', each bundle whose layer goes then split too: listed, with why
   (`layer_budget`). A sequence that doesn't fit after that is refused (`over_budget`). Step 5's
   `a_layer_that_would_push_a_later_bundle_over_the_budget_is_left_off` keeps its outcome, its
   bundle now listed. Tests: `the_degraded_split_drops_only_split_bundles_layers` (resident
   memory a byte over what the sequence with both layers peaks at: the split bundle's layer
   goes, the normal one's stays; without the change `zz`, in normal mode, lost its layer to
   `aa`) and `a_step_over_the_budget_besides_the_staged_one_drops_a_layer_listed_or_is_refused`
   (a bundle's step a byte over beside another's layer: that bundle is split and listed, the
   staged one isn't split; a byte over without the layer too: refused; without the change
   nothing is listed, and the staged bundle splits too).
4. **A whole-head step of a running bundle was under-costed.** A degraded split's `WholeStep` of
   a running bundle was costed as its per-part steps, where an unchanged part is free, while the
   executor loads the whole head beside the version serving (`admit_whole`, at `whole_cost`):
   the plan admitted what `admit_whole` refused, and the attempt failed and retried. It is now
   costed as a fresh whole step: `whole_cost`'s ram, scratch and per-part margin, freeing what
   the bundle runs but its layer (phase 3 drops that), its undo loading the running head whole
   (`HintOf::Whole`). Test: `a_whole_step_of_a_running_bundle_is_costed_whole` (a sharded bundle
   with an unchanged shard; without the change the step builds 80 MiB of a 100 MiB head).
5. **A batch of several steps short at a step's allowance failed the attempt**, where §3.7
   re-plans it as single steps first (a deterministic shortfall looped: fail, revert, retry).
   `run_object_step` now gives way (`Stepped::Short`) when a bundle step after the first of its
   batch fails at stage `budget` having built nothing: its working version is put back as it was
   (`Working` is cloned before the step; nothing is pended until a step fits) and the step goes
   back to the front of its bundle's queue. `run_plan` publishes the steps before it as the
   batch, the state single steps reach there, and runs the rest of the batch as single steps
   (`batch::single` from that step, from the resident memory then), the later batches as cut;
   the record says `re-planned batch N as single steps from <step>`. A divergence in form: the
   steps before the short one go out together, not one by one; every state published is still
   one of the step sequence. Not covered: the staged step (its group builds in one step, which a
   shortfall fails as before). Test: `a_batch_short_at_a_steps_allowance_runs_the_rest_as_single_steps`,
   with the testkit's `short_beside` (every bundle step after the first of its batch short):
   every approved step runs once, in order, each alone after its batch's first, and no attempt
   fails; without the change every attempt fails at the first such step.
6. **Phase 3 completed late**: it waited for the removed verdict directories and then the
   versions the staged group replaced, up to `wait_freed` each, before the record,
   `complete_heads`, `activation_completed` and the firewall. Now everything else goes first, and
   the two waits run together last, on one shared deadline, then the garbage (a replaced
   version's files and a dropped set's page file go once no query reads them). Test:
   `phase_3_completes_before_it_frees_what_the_swap_replaced` (a reader holds the replaced
   version under a ten-minute `wait_freed`: `complete` and `activation_completed` arrive at
   once, the version is freed when the reader lets go; without the change it times out).
7. **A restore kept fewer heads than retention does.** It kept a reported version's head, its
   layers and a union's retained head, not the part heads of a mixed version (`shards`,
   `ip_shards`, `segments`, `cold_shards`) or of a mixed retained version, so a restore during an
   attempt or a leftover deleted versions whose parts still serve (a cold refetch then 404s, a
   revert or a start from disk can't reload). `config::export::reported_heads` now takes
   retention's own `bundle_heads` over the parsed entry: every head it names is kept, the
   entry's head alone held for the edge (`Hold::layer` on the others). Test:
   `a_restore_keeps_the_part_heads_an_edge_runs` (picket-core: a mixed version in union mode over
   a mixed retained one; without the change three of its five heads go).
8. **A held query could resolve with a group its snapshot doesn't hold.** The pool looked a
   resolution's group up by the generation its cache key names, among the current groups and
   those a configuration replaced while a snapshot holds them; `configure` swapped the groups
   before it retired the old ones, and a change that keeps the generation (a member order,
   `strategy` or `optimistic`) left only the new group to find. `ResolveRequest` now carries the
   snapshot's `Arc<Group>`, so a resolution uses the group its query loaded, whatever the pool
   holds since; `retired` and `group_of` are gone. The pipeline passes the group of the query's
   snapshot to `fetch`, `fetch_fresh_only` and the background refreshes (a group the snapshot
   doesn't hold has no upstream: SERVFAIL, as before); a provider host's resolution, outside any
   query, takes the group current then. Test:
   `a_held_group_keeps_its_order_when_its_generation_stays` (a group whose members change order
   keeps its generation: a held question still goes to the upstream its group tried first;
   looked up by generation, it went to the other).

Lower risks:
9. **An eviction mid-batch took the batch's step data.** `journal_swap` took `next_names` and
   `next_steps` on every swap, a `fit_bytes` eviction ahead of a step included, and before
   knowing whether the swap changed anything. `journal::Journal::record` now takes them only for
   the batch's publication that records an entry; an eviction (`SwapAttempt::Preserve`, only
   `unload_bundles` uses it) is an entry of its own, `unload <bundle>`, not costed. Its undo
   still puts the bundle back, so the revert's last publication stays O exactly. Test:
   `an_eviction_mid_batch_leaves_the_batch_its_step_data` (journal unit test).
10. **`complete_heads` read the head cache**, which resets when it outgrows its bounds: phase 3
    then skipped `complete` and the partless `activated` of a head no longer cached. It now
    takes the heads the attempt's plan read (`plan_object` returns them with the plan), the
    cache only as a fallback. Test: `phase_3_completes_a_head_the_cache_dropped_meanwhile` (two
    bundles change with a cache that holds one head, `BundleTuning::head_cache_bytes`; without
    the change `complete` is never written for one of them).
11. **A whole-step undo over a mixed version** loaded the head it ran whole, whose `versions`
    then never matched a mixed version's, so the revert couldn't pass the step. `rebuild` now
    takes back, over the head loaded whole, every part the journal recorded, as it does from the
    version serving: those of the head itself relabel, those of other heads are reloaded. No
    test fails without it: the path needs a hash seed change (the seed is derived from the bundle
    id alone, so a running bundle's never changes in this format) or the undo of an eviction of
    a mixed version neither config names, which takes three failed attempts from leftovers to
    build. The change is kept for the day either happens; the revert tests and the gate run it
    on whole loads of plain versions.
12. **A start from disk was planned with no verdict-set heads**, so the plan counted no
    directory and admitted a start it couldn't size: a set too large was found only after every
    bundle had loaded. The start reads the heads of the sets it loads from the store
    (`stored_set_heads`; core may be unreachable); one not stored, or that doesn't verify or
    parse, is left out as before, and its load fetches it. No test covers
    what the plan is given (#447 removed the testkit accessor that showed it).
13. **A leftover layer was freed twice** when its bundle was replaced whole (a new hash seed):
    the whole step freed all the bundle held, the layer an earlier attempt attached included,
    and phase 3 freed that layer again, so `steady` and `end` came out low. The whole step now
    frees what the bundle runs but its layer (`plan.rs`, and the object plan's `WholeStep`, item
    4). Test: `a_whole_replacement_frees_its_layer_once` (without the change it frees the layer's
    bytes too).
14. **The whole-head undo dropped `whole_cost`'s per-part margin**: `replace` costed the undo of
    a whole step at the tolerance of the head's total, up to 4 KiB a part short of what
    `admit_whole` checks. `hint` now gives the tolerance with the hint, part by part for a whole
    head. Test: `a_whole_step_of_a_running_bundle_is_costed_whole` (its undo's margin; without
    the change one tolerance for the whole head).
15. **`explain` ignored union mode at ladder step 2**, where the pipeline also asks an allow
    bundle's retained version: between phase 1 and phase 3, a name only the retained version
    allows was shown blocked. `explain` now asks it too when the version serving doesn't allow
    the name, as a step marked `retained`. Test: `explain_asks_a_unions_retained_version` (a
    publication observer runs `explain` at every union-mode publication where the version
    serving no longer allows the name: `allow` each time; without the change `block`).
16. **`recovery_unavailable` of a boot whose hello core never heard**, shipped by the next boot,
    raised an alert only another hello resolved: `boot_replaced_in` knew a boot replaced only
    from its own hello. A boot core never heard is now replaced too when its record is older
    than the hello of the boot current now (it ran before that one, and its revert went with
    it); one whose record is newer still raises, as records may run ahead of their boot's hello.
    The review put it as the current boot's `first_seen` *before* the event; it is after: the
    older boot's records predate the hello. Test:
    `a_recovery_unavailable_of_an_unheard_boot_older_than_the_hello_raises_nothing` (picket-core;
    without the change the older boot's event raises).
17. **An old generation's lookup displaced the current one's single-flight entry**: flights were
    keyed by name, so an old snapshot's call for a name replaced the current generation's call
    in the map, and the next current lookup called again (provider calls and admission tokens,
    never a wrong answer). Flights are keyed by name and generation. Test:
    `an_old_snapshots_call_leaves_the_current_one_to_join` (picket-lookup: the lookup after both
    joins the current call; without the change a third call).

#262's nit (item 18): **a failure before planning emitted two `activation_failed` events**, the
activator's naming the bundle and head and convergence's naming the config, because without an
attempt window convergence couldn't tell the activator had emitted one. `fail_event` now notes
it (`failed_early`, reset at each activation) and convergence emits none then; a failure before
the activator ran (fetch, parse) is convergence's alone. Test:
`a_failure_before_planning_emits_one_activation_failed` (a 404 on T's head; without the change
two events).

Found on the way: **the config swap left the bundles the target drops to a publication of its
own**, after it, so a query in between found the target live with one still loaded
(`a_replacement_that_fits_only_alone_waits_for_a_budget_that_fits_both` failed so under load).
They leave with the config swap now, and the cold-part conditions follow that publication. And
an attempt's record took each publication after making it, so a test that saw the target live
could read a record without its last batch
(`a_detached_directory_held_past_its_deadline_is_waited_for_not_refused` failed so under load):
each batch, the config swap and each revert publication are recorded before they are made. Test:
`the_config_swap_serves_the_targets_bundles_alone` (a publication observer: every publication of
the target serves its bundles alone, and the record holds it when it is made; without either
change it fails).

Tests:
19. **The gate didn't hold a revert's publications to the attempt's states** (§3.11 "every step
    state"): only to the intermediate assertion, and the last to O; and when the revert ended
    before the gate saw `activation_failed`, O's publication was taken with the attempt's and
    never compared with O's answers. Each publication now carries the attempt's record as it went
    out (`ObjectPublication::executed`), which tells a revert's (`revert …`) from the attempt's;
    the gate takes every publication up to O exactly, wherever it lands, holds each to the
    intermediate assertion and O's to O's answers, and holds each revert publication that undoes
    whole publications to the state before the earliest of them (`revert_states`: object,
    versions, allow lists; O's for the first). Only an undo that splits a batch may differ: it
    lands on a state the batch skipped. Coverage `undo_states` counts the publications so held
    (each variant with a revert has some). Checked by a mutation of the check (the state after
    the undone publication instead of before: violations at once).
20. **The record matched the plan by construction**: `ran` was pushed once per batch, whether or
    not the batch published, so an empty phase 1 was recorded (the tests filtered `begin` out)
    and an extra publication went unseen. A batch with nothing to publish is no longer recorded
    (a departure, `batch N published nothing`), an eviction ahead of a step is (`unload
    <bundle>`, as the journal names it), and phase 1 is a step only when it attaches something
    (item 26). The gate counts: from an attempt's first entry to its last publication, each
    publication brings exactly one entry (`records`). Checked by a mutation: the config swap's
    entry made after the swap is caught at once.
21. **The gate's failures rested on a tuned salt**: whether an injected failure failed depended
    on the blob drawn, as an `overrides.bin` the activation does without fails nothing. The blob
    is now drawn among those the attempt must fetch, the attempt not failing is a violation, and
    which seeds fail and skip T goes by seed index (the draws stay, so the rest of each seed is
    as it was). The 48-seed runs (`PICKET_PARITY_LIVE=1`) have a script:
    `scripts/activation-gates-live.sh` (the object gate's four variants and the within-bundle
    gates), under the nextest profile `live`: random headroom alone takes over five minutes at
    48 seeds, past the default limit. At the commit all six passed at 48 seeds.
22. **Tests depending on timing**: (a) the gate read the failed attempt's record after
    `activation_reverted` reached core, where under random headroom the 1 s retry could replace
    it first; it reads it from the revert's last publication now. (b) The stuck-query rungs slept
    a fixed time past the deadline; one checks, between `big`'s deadline and the end
    of the one more the revert waits, that nothing more was undone; the other that the revert
    stops no sooner than both deadlines. (c)
    `the_follower_leaves_bundles_alone_while_a_revert_is_pending` asserted after a fixed 2 s;
    the follower now runs every 100 ms, and the bundle is checked all through those 2 s. (d)
    `a_revert_without_room_for_a_step_stops_and_completes_within_its_attempts_budget` read the
    record after the event, by then possibly a resume's; it counts the publications as they go
    out, a revert's by its record's entry (none) and the attempt's (some).
23. **Planner unit tests.** Added: `a_whole_step_of_a_running_bundle_is_costed_whole` and
    `the_degraded_split_drops_only_split_bundles_layers` (items 3 and 4), beside item 1's
    `a_wait_freed_past_its_deadline_replans_the_next_batches` with batches of several steps.
    `batches_and_their_revert_peaks` now holds a batch of several steps to both its peaks plus
    the reserve (`batch::reserve`), and checks such a batch is there.
24. Optional, done: union mode (#86) and the transitional runtime (#120) are held to the degraded
    gate's assertion (below, "The gate", at its end).

0180 and simplifications:
25. **This record listed "not yet" items while it said nothing was left.** Built: a resume of a
    degraded attempt is degraded too (§3.7: "a normal attempt … unless T's was degraded"; it was
    planned as a normal attempt). The failed attempt's plan outcome is kept with the pending
    revert, and its resume plans from the leftover (`after_degraded`, one `activation_unstaged`
    naming T as the leftover's). Test: `a_resume_of_a_degraded_attempt_is_degraded_too` (a
    degraded attempt whose revert stops resumes after `recovery_unavailable` and completes;
    without the change no `after_degraded`). The resume keeping the failed attempt's journal and
    pair was already so ("The revert's convergence"). Recorded as divergences: the revert retried
    on the backoff, not also whenever the headroom grows ("The revert's convergence"), and a
    mid-move cold shard taken back only while something holds it ("The revert").
26. **Planner outputs no one read, and layer refusals told apart by their text.** Gone:
    `Batch.journal` (its `Journal`, and the `Directory` attachment only it named) and
    `ObjectStep.rewrites`, the planner's only output in `HashMap` order. The executor's journal
    is made from what runs. A refused layer carries its kind (`NoLayer`: no record, answers,
    budget, unattached), which the bundle's facts read where they matched `"budget"` and
    `"no record"` in the reason. Kept: each step's `replaced`, `built`, `attaches` and `drops`.
    The step's costs are summed over them (`undo` over `replaced`, `builds` over `built`), the
    planner's tests check those costs through them, and `attaches` names phase 1. (Since #2037
    only `attaches` is in a release build; the other three need the `testkit` feature.) Phase 1 is a
    step only when it attaches something (item 20), so an empty one no longer costs a
    publication, and the at-once check counts every step. Not changed: `at_once`'s `parts <= 1`
    isn't dead. It holds when the staged step is the only step, as when only the config changes
    or every change stages.

## The gate

The reference for a complete revision is what an edge started fresh on it answers, through the
DNS pipeline (`pipeline::serve`, from each client address). The within-bundle gates (steps 1 and
5) hold a full load to `picket_rules`' matcher; this gate holds the object's intermediate
publications, its revert and its completed state to those answers. The observer
(`BundleTuning.observe`, testkit) now receives the edge, and runs the corpus on the publisher's
thread while the activation holds its lock (`block_in_place`), so each query loads the state just
stored.

Each seed draws an old and a new object over allow bundles `w`, `x` and block bundles `a`, `b`,
`c` (blocks, exceptions, `$important`, `$client` and `$ctag` conditions, host mappings and
`$dnsrewrite` rules over ten queried names and the two CNAME aliases their answers go through,
keys placed hot or cold, random shard caps), three profiles' allow and block lists (order
included), each profile's `response_checks` and its lookup attachment, the lookup provider those
attach with its own scope lists and the verdict its set gives each of its names, and a client
table of four entries (a `/32` inside a `/24` among them, each with tags) whose profiles change.
The corpus asks every name, a subdomain and a near miss from five addresses (each entry's, one
only the range holds, one no entry names).

Checked, for every seed:
- forward: every publication leaves unblocked what both revisions leave unblocked, and answers
  only as one of them or the upstream does; the config swap equals T's reference;
- half the seeds: a blob only T holds and the attempt fetches answers 503, so the attempt fails
  at a random part (not failing is a violation); every publication of the attempt and its revert
  is held to the same assertion, each revert publication that undoes whole publications to the
  state before them too (object, versions, allow lists), and the revert's last publication
  equals O (its `versions` and its answers). Then, for half of those, the rollback to O first;
  then the retry completes T, or, on half the seeds whose attempt failed, core skips T for T2
  (below, "The skipped object");
- the way back, T to O (T2 to O after a skip), the same way;
- each way's record, and the failed attempt's: from an attempt's first entry to its last
  publication, each publication brings exactly one entry.

The `step_by_step` variant runs each step as its own batch; the degraded variant (item 4 above)
splits every staged group and holds the queries the split leaves alone.

The random headroom variant (`object_transitions_under_random_headroom_never_block_what_every_revision_allows`,
item 13 above; `Gate::Headroom`) runs the batches as planned, over objects large enough for MiB
budgets:
- the block bundles `a` and `b` are padded (`ObjectRevision::pad`) with 20k to 45k names no query
  asks, a fresh draw for each bundle a revision changes, in shards of 30 to 110 KiB, so a
  transition swaps up to about 1.7 MiB; a revision without one of them gets one holding only its
  padding, which no profile reads (so the padded bundles change, never load whole);
- each way's `bundle_budget_mib` is drawn per seed from what either revision holds (the reference
  edge's figure for T) plus 0 (five times in seven), 1 or 64 MiB, so less than 1 MiB of headroom
  as often as not. A plan refused for its budget publishes nothing and is offered again with
  1 MiB more, as an admin would (`offer_until_live`; none was refused at the commit);
- `pad` also adds the block bundle `p`, which only the profile `pad` reads (no client is on
  it): 64,000 names in sixteen hot shards of about 80 KiB, one of three draws (`PAD_DRAWS`, so
  each is built once a run), never one an earlier revision of the seed holds. Every draw gets
  the same shard map, so `p` swaps shard by shard (`FastPath`) wherever `pad` isn't tainted.
  Half the seeds keep `a`, `b` and the client table as O has them. The client table is a global
  field: changing it taints every profile, `pad` too, and `p` stages. On those seeds the staged
  groups stay small, and `p`'s shards go out in batches as planned, with no group split;
- every seed fails, at the last fresh shard of a padded bundle (since `p`, always `p`'s, as each
  revision holds another draw), so the failure comes after batches went out; the revert's budget
  is drawn per seed (`revert_budget_mib`: the attempt's, 2 MiB more, or 256 MiB);
- coverage: attempts in several batches, as planned (`several`) and degraded
  (`several_degraded`); reverts of states of their own; and a revert publication undoing several
  of the attempt's (`merged`, from the attempt's record as the revert's last publication carried
  it).

At f91c236d (the variant's first commit), over the 8 fixed seeds, the gate read 20 attempt
records: the forward, the way back, and each failed attempt that published states of its own.
5 ran at once and 15 in several batches, every one of those degraded (a staged group over the
headroom, split). There were 4 reverts of states of their own, 1 of them merged, no plan
refused, and no violation. So random headroom never ran a plan in batches as planned: the padded
bundles always stage. Each fresh draw sizes its own shards, so their placement changes, and most
seeds change the client table, which taints every profile. The coordinator's review of
f91c236d asked for that case, hence `p` and the seeds that keep `a`, `b` and the client table.
Now the gate reads 21 records: 6 at once, 12 in several batches as planned, and 3 degraded.
There are 5 reverts of states of their own, 2 of them merged, no plan refused, 4 seeds that skip
T (below), and no violation. A seed takes about five seconds, and the first two about nine
(building `p`'s draws). Kept bundles aren't built twice (`object_heads` reuses O's build of a
bundle T keeps, since a build is deterministic and kept bundles were already `Unchanged`). In
every variant, the gate reads a failed attempt's record from the revert's last publication
(`ObjectPublication::executed`): read from the edge afterwards, it could already be the retry's.
Once `activation_reverted` is out, the
revert's publications are all in the channel (the observer runs as each is published), so the
gate takes them without waiting. The loop this replaced waited up to 10 s whenever the gate had
already taken the revert's last publication along with the failing attempt's.

The skipped object (item 14 above, in every variant): on half the seeds whose attempt fails,
core skips T for T2 (O, T never activated, T2). The draw is a separate one (`seed ^ "skip t"`),
so the seed's other draws stay as they were. T2 is drawn from T (under random headroom it is
padded, and kept like T), and its heads, reference and config are ready before T is offered.
Core offers T2 once T's revert ended (after the rollback to O, on half of them). The forward and
the way back then run from O to T2 and back, held to O's and T2's answers (phases `forward to
T2` and `back from T2`). A seed that skips T runs with a 30 s retry: T is never offered again,
and its retry mustn't race T2 (a new object converges at once, with `retry_at` cleared).
Coverage asserts both outcomes in every variant: `skipped` (a failed attempt whose target core
skipped) and `retried` (one whose target went live after all). At the commit, the counts were
2 skipped and 1 retried in the plain and `step_by_step` variants, 3 and 2 in the degraded one,
and 4 and 4 under random headroom, with no violation.

The skip's second form, T superseded before its attempt starts (core offering T, then T2 before
the edge begins T), joined the gate with #54, below. Its third, T2 arriving while T's revert is
pending, has not; the gate offers T2 once the revert ended, and
`core_going_back_to_o_finishes_a_pending_revert` covers O's own object arriving then.

At the gate's commit, the activation of then failed it as expected: over the 8 fixed seeds, 182
violations. Forward and back, a client's query is blocked, or answered by a rewrite no revision
gives, while the bundles swap ahead of the config that moves the client or reorders its lists;
and each failed attempt stays part-way instead of reverting to O.

**What #54 added.** The paragraph that closed this section listed seven cases the gate was meant
to hold and didn't. Five are in it now, each with a coverage counter the gate asserts, so a draw
that stops reaching one fails the run rather than quietly weakening it. Every count recorded
above describes the gate as it stood before this: a revision draws more now, so each seed's
objects differ and those figures are history, not a current reading. The cases:

- **A lookup provider and its verdict set** (`objects::ProviderSpec`), with the provider's own
  `scope` lists, an attachment's lists per profile and the verdict each of `VERDICT_NAMES` gets,
  so the taint and closure of §3.3 run over a provider unit: a tainted profile reaches the units
  it attaches `before_answer`, a staged unit its changing scope bundles, and a changed verdict-set
  head its unit. The gate builds one set per set of verdicts, so two revisions holding the same
  verdicts share its head id; built twice it would carry two `obtained_at` stamps, its id would
  differ, and every transition would stage the unit for its set alone — hiding the staging the
  profile causes. The provider's RAM verdict tier is off (`cache.max_mib` 0): an entry there is
  dropped only for a set record at least as new, so a Clean the module answered while a verdict
  directory was detached, or a set read gave up on, would outlive the next set and differ from
  what a fresh edge answers. The counters, `verdict_sets` and `provider_scoped`, count the
  revisions the gate served that attach the provider, since one no profile attaches is stripped
  from the config before a plan is made.
- **CNAME chains for the response stage.** The gate's upstream answers each of `CNAMED` with a
  chain through its alias (`VIA`), rules are written for the aliases as for any other name, and
  each profile draws `response_checks`. A block on the alias then replaces the answer at step 5.
  Counter: `cname_blocked`, which counts only a revision that blocks such a query although no
  bundle its profile reads writes a rule for the queried name itself.
- **`$client` and `$ctag` contexts**, as rule forms of the block bundles, over client entries that
  now carry tags. The counters take the two modifiers apart: `client_named` is one name answering
  two ways to two clients of one profile that differ only in whether `$client` names them, and
  `client_tagged` two that differ only in the tag `$ctag` asks for. With the same profile and the
  same bundles, nothing else can tell either pair apart, so neither counter can stand in for the
  other.
- **T superseded before its attempt starts.** The mock core's config-fetch hold point, the
  deterministic kind record 0004 asks for, settles it: the gate waits for the edge to have settled
  on O (its activation over), shuts the hold, offers T, sets T2 while the fetch waits, then releases
  it. The mock decides each answer under the lock it checks the hold under, so a fetch that passed
  before the hold was shut was answered with O, and the one the session's welcome wakes is either
  that or held; it waited for that second fetch until #127, but the welcome's wake-up can be taken
  by the edge's first fetch, leaving none. The edge's one fetch is answered with T2 and it never
  sees T, so the change is an ordinary transition to T2, held to O's and T2's answers. That the edge
  never began T comes from the event order: once T2's `activation_started` is at core, T's would be
  there too had it happened. Counter: `superseded`, in every variant but random headroom — a
  superseded T never runs, and every seed fails there, for the batched reverts that variant is for.
- **More of the degraded variant held** (part of item 24). The variant dropped
  every query whose profile listed a split bundle, so the assertion never reached a publication of
  a union or of the transitional runtime at all. `objects::untouched` now drops a query only where
  a split bundle can decide it: a profile serving it reads that bundle — in its ladder, in its
  attachment's lists or, for an attached provider, in the provider's own scope — and the bundle
  writes a rule for the query's name, a parent of it, or the alias its answer goes through. A
  bundle with no such rule matches nothing of the query in any state of a split, since a split
  moves keys between shards and can't invent one. That narrowing also fixed a soundness bug of
  the rule it replaced, which asked each revision whether *its own* copy of a split bundle decided
  the query: a bundle read under O whose rule for the name arrives only in T slipped through both
  halves and was held, and a simulation over 500 seeds false-blocked on 16 of them.
- **Union mode held** (#86, item 24's union half). A query that only split bundles in union mode
  decide is held, where each of them protects every role a serving profile reads it in. The edge
  reads a union's retained parts in two places only: an allow list (ladder step 2) and an exclude
  scope (`filter::excluded_by`). A degraded split gives union mode to an exclude-role bundle and to
  an allow bundle in an include scope (`split_mode`), so if a profile also reads such a bundle in a
  block list or an include scope, its parts swap there with no protection, which §3.9 allows a
  bundle with two role kinds. Holding every query a union-mode bundle decided, regardless of role,
  false-blocked 149 times in 4 of 48 seeds. `explain` at five of those publications put four blocks
  on step 3 of a split bundle's newly swapped parts and the fifth past the ladder, where the
  response stage runs the block list on an alias; in none did a union's retained parts fail to
  allow. With those roles excepted, all 48 seeds pass, and the variant asserts that it held some
  query a union decides (`union_held`). Left to the draw, such queries came up in 12 of 48 seeds and
  none of the suite's first eight, so two degraded seeds in eight, one failing and one not, keep
  every block bundle both revisions hold as O has it, and the split swaps only allow bundles. Two
  limits. The rule is sound for this generator, which writes no rule for a CNAME'd name or an
  address: in general a step-2 allow can take a query past a step-3 answer to a response-stage block
  under `response_checks: all`, and `objects::untouched` says what a generator that writes such
  rules would need. And the exclude-scope reads (`excluded_by`) are held in principle but seldom
  reached: one of 48 seeds splits a changing bundle that a profile reads in an exclude scope alone.

- **The transitional runtime held** (#120, item 24's remaining half). A missing transitional runtime
  false-blocks a name a profile's grown allow list covers while a block bundle of its running list
  already serves the target's rule, and that block bundle is one the taint staged, so it is in the
  split. `objects::untouched` now also holds a query where an allow bundle the transitional lists
  add allows it and every split bundle deciding it swaps under a layer or the fast path
  (`Untouched.transitional`). The lists are those §3.9 gives: the profile the running client table
  serves the query from, its running allow list followed by the bundles only the target's same
  profile lists. A step-2 allow answers before step 3 and turns the lookup off, so such a query is
  unblocked whatever the split block bundles' parts are. The added bundle must be one whose state
  the rules decide: the same in both revisions, or new (loaded whole before the transitional runtime
  goes out). Whether it allows the name is `picket_rules`' `BundleMatcher` over its rules, the
  reference the within-bundle gates use, so the gate tells an allow from an exception per name
  without asking the edge. A layer or the fast path keeps each of a bundle's own names to an answer
  of one revision or the other (§3.2), so the profile's lists are the only difference the split
  exposes; a split bundle in union mode, swapping unprotected or as a whole step still drops the
  query. Counters: `transitional_covered`, the queries held this way at a publication of the
  transitional runtime and unblocked in both revisions, and `transitional_shielded`, those of them
  the rules say that publication would block without the lists. That count is the rules' account,
  not the edge's behaviour: a query counts where the running profile's ladder, in its order and for
  the naming client (the most specific entry holding the address, whether or not another entry
  supplies the profile, gives the `$client` name and `$ctag` tags), reaches nothing that can decide
  it first (no allow bundle of the running list that can allow it, no earlier block bundle that
  blocks, rewrites or maps it in either revision or can mix beyond them), and then a split bundle
  that decides nothing of the name in the running version and blocks it in the target's
  (`objects::shield_of`); and only at a publication serving that bundle at the transition's
  destination head (T, T2 when T was superseded or skipped, O on the way back) in exactly the parts
  that head names, each at it, with no cold shard mid-move and nothing retained, where its layer
  holds no allow item of the running version for the name. A version missing a part the head names,
  such as a cold part not loaded yet, doesn't count
  (`a_destination_head_is_served_only_in_exactly_its_parts`). Fixtures pin the two exceptions the
  first version of the counter missed
  (`transitional_candidates_follow_the_naming_client_and_the_ladders_first_decision`): a target
  `$client` exception for a client entry with no profile of its own, a `$ctag` block for a more
  specific entry with none inside a range that has one, and an earlier rewrite in the running
  ladder, which answers before the split bundle is reached. The edge's behaviour is the mutation
  below. Left to the draw the second counter came up in 3 of the 42 seeds of 48 not built for it and
  none of the suite's first eight (`transitional_covered` alone in seed 0), so one degraded seed in
  eight (seed 3, which neither fails nor is superseded) is built for it
  (`objects::shield_by_transitional_lists`): the target's `default` adds the allow bundle `x`, the
  same in both revisions and allowing `track.demo`, while `a`, first in `default`'s block list in
  both and in no scope role, blocks the name in the target only. Over the 8 seeds 514 queries are
  covered and 36 shielded; over 48, 2,095 and 214, with no violation in either, and the random
  headroom variant, whose degraded attempts reach none of these queries, is unchanged. With the
  transitional runtime removed (a local mutation of `BundleManager::transitional` building the
  runtime from the running lists, so the step publishes and nothing departs from the plan), seed 3's
  forward transition false-blocks 106 queries and the variant fails on them. Before this the
  assertion never saw that mutation, since it dropped every query a split block bundle decides; only
  a counter failed (`transitional_held`, which reads each publication's own allow lists, then never
  different from O's), and a runtime that served lists grown short of the target's would have
  passed.

**Still not in the gate**, and to add as the executor grows:

- **T2 arriving while T's revert is pending.** The gate offers T2 once the revert has ended;
  reaching the other order needs the revert to stop first, which takes O's files for the shards
  the attempt swapped away from both the store and core — the crafted setup
  `unrecoverable_revert` has, not something the random draw arranges. That focused test holds
  it instead (#121): with T2 completing over T's leftover (`Then::Newer`) and failing over it
  first (`Then::NewerFailing`), every publication from T2's offer on is held to O, T and T2 at
  once through `Violations::intermediate`, which takes any number of revisions, and at least
  one must serve shards of all three heads. It runs one block bundle with no split, union or
  transitional allow list, so every query is held; the gate's `held_queries` still compares two
  revisions. `core_going_back_to_o_finishes_a_pending_revert` covers O's own object arriving then.
- **A restart mid-attempt and mid-revert**, held to the gate's assertion. Cutting an attempt
  short is easy — `Running::shutdown` waits only for the log shipper, not for the activation — but
  making the cut land *inside* an attempt needs a hold point that stops the publisher. The gate's
  observer runs on the publisher's thread while the activation holds its lock, so holding there
  parks the publisher rather than stopping it: a second edge started on the same data directory
  while the first attempt is parked would race it, and releasing the hold first lets the cut
  attempt carry on beside the new edge. Without such a point the restart lands wherever timing
  puts it, and a coverage counter for "it landed mid-attempt" would fail on the seeds where it
  didn't. `restart_mid_activation_then_an_offline_start_from_disk` covers a restart as a focused
  test outside the gate.
- **A whole-step undo over a mixed version** (item 11): reaching it needs a hash-seed change,
  which this format never produces for a running bundle, or the undo of an evicted mixed version
  that neither config names.

**The gates on a schedule.** `scripts/activation-gates-live.sh` now runs weekly (`.github/workflows/activation-gates.yml`,
Sunday 01:47 UTC, and on demand), not on pull requests: a 48-seed run of each variant takes the
better part of an hour, while every pull request runs the same gates at 8 seeds. A scheduled
failure opens an issue, or comments on the open one, as the nightly fuzzing campaign does.
