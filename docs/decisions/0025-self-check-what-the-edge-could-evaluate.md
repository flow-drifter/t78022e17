# 0025: The attribution self-check compares what the edge could evaluate

Issue: #187.

## Context

Attribution replays a logged decision against the rules of the bundle versions the record names.
Its self-check passed when replay's decisive ladder step and bundle equalled the logged ones. It
did not compare:

- the decision;
- the response stage and value;
- the rule responsible within the bundle;
- whether that rule came from the cold part.

A replay that disagreed with the edge inside the winning bundle could therefore pass.

The issue's comment adds the opposite failure. A record lists a bundle in `cold_unchecked`
when the edge could not read that bundle's cold part (a page failed, or the part was not loaded).
Replay used every rule anyway. Suppose an earlier bundle's exception let a name through, and the
listed bundle's cold rules would block it. The self-check then reported a mismatch against a
correctly logged exception pass.

Missing evidence also had no result of its own. A self-check was only `ok`, `mismatch` or
`skipped`.

## Options

1. Compare the raw source keys. The issue rules this out: compilation changes the deciding key
   legitimately (a parent subsumes a child).
2. Suppress mismatches whenever a record lists cold bundles. This hides real defects, which the
   issue's comment also rules out.
3. Replay the record as the edge could evaluate it, then compare semantically. Report missing
   evidence apart from agreement.

## Decision

Option 3, with the coordinator's corrections. All of it is in `logs::attribution`.

### The edge view

`cold_unchecked` is per record. For each bundle the record lists, and each value replayed,
consider where replay's result is a block by a compiled key that could be cold. The compiled key
comes from the compiler's own function, `Rule::fold`. A key could be cold under the compiler's
placement rule:

- its value, merged over every candidate rule folding into it, is a plain block;
- the hottest tier of the members listing it is not `hot`.

For such a key, core probes the record's cold shards with `logs::cold`'s reader. This is the
same probe the existing cold check uses.

| Probe result | What the edge view does |
|---|---|
| Hit | Drops the key's rules and matches the bundle again. This repeats, at most 8 keys per value (`cold_bound`). |
| Miss, version has no cold part | Keeps the key: it is hot. |
| Miss, key has `cold` tier | Treats the key as subsumed under an ancestor (a `cold` key is never hot). Drops it, so the ancestor decides, hot or cold. |
| Miss, key has `auto` tier | Hot, unless a cold ancestor applies to the value. That case cannot be told apart and is unverified. |
| Shard unreadable | `unverified` (`cold_unavailable`). |

The rule for a miss on a `cold` key was not in the coordinator's notes. The issue's scenario
needs it: `ok.ads.example` is subsumed under the cold `ads.example`, so the probe never finds
the child key.

Two more rules:

- When `reason.cold` is set, the logged bundle keeps its full view for the deciding value. The
  edge read that cold part.
- A listed bundle whose stored definition has no `cold` or `auto` member is
  `unverified` (`cold_listing`). Its stored definition keeps no `hot_max_mib`, so every non-hot
  member counts.

### Mid-activation

During an incremental activation the record names each shard's head on its own. A key's hot
shard and its cold shard can then come from different heads: a key the new head promoted or
demoted has its hot shard on one head and its cold shard on the other. Judging the key by one
head's tiers and cold part gives the wrong part. A demoted key whose hot shard is still on the
old head was in the edge's hot part, but the new head's cold part holds it, so the check would
call a correct hot block a `cold` mismatch.

So the key's part is decided at its hot shard's head (`BundleAt::key_heads`): that head's
tiers, and whether that head's own cold part holds the key. When the cold shard comes from
another head, the record's cold shards decide only whether the edge's cold part had the key:

| At the hot shard's head | Record's cold shards | Result |
|---|---|---|
| Cold (its cold part holds the key) | Hit | Cold |
| Cold | Miss | `unverified` (`cold_mixed`): the key is in neither part the edge had |
| Subsumed (`cold` tier, a miss) | Hit | Cold |
| Subsumed | Miss | Subsumed |
| Hot | (not probed) | Hot |

Without mixed heads the result is as before.

### Which unverified reasons count

The edge view collects why it can't tell, per bundle and value. A reason counts only where the
ladder looked: a bundle at or before replay's decisive one (every bundle when none decided), and
the value the ladder used (the query name, or a response-phase block's deciding value). A listed
bundle after the decisive one, or an answer value the ladder didn't decide on, can't change the
result, so it no longer turns a mismatch into `unverified`.

The ladder is chosen on the edge view. The stored matches stay the full view's, so a cold rule the
edge could not read still shows, as `also_matched`. The exception is the decisive entry, which
shows the edge view. The separate cold check (`cold_missed_blocks`) is unchanged.

### The checks

The checks run in order. The first one that fails gives a `mismatch` and its reason.

1. **`ladder`:** the decisive step and bundle.
2. **`decision`:** the decision. A hosts mapping is a rewrite only where the edge answers it with
   addresses: A with an IPv4 address or AAAA with an IPv6 one, under the null-IP block response.
   Otherwise it is a block, and at step 5 it is always a block. One classifier,
   `picket_rules::matcher::host_mapping_rewrites`, decides this.
3. **`stage`:** the stage, and at step 5 the deciding value. A step-5 address can log `exact`,
   `subs`, `rich` or `pattern`; none of them is assumed to be `ip`. A value the
   answer holds at several stages is replayed at each, with that stage's record type. An HTTPS/SVCB hint logs `svcb_hint` and a target name `svcb` (#1671):
   both can read `1.2.3.4` and match one rule with the same key and kind, so only the stage tells
   which one decided.
4. **`key`:** the responsible rule. It passes when the logged key equals replay's decisive key. It
   also passes when the logged key is a proper suffix of it and a rule holds the logged key,
   applies to subdomains and matched at the same winning level. That is the parent the compile
   kept. A pattern compares the pattern source; an address compares the address. Where several rules
   match, both sides choose by the order in `crates/picket-rules/PARITY.md` ("Which rule is named").
5. **`cold`:** the key's tier against `reason.cold`. A cold read must come from a cold key, and a
   hot decision from a hot key. For a name this is the logged key; for an address it is replay's
   decisive key.

A record without a logged key is `unverified` (`no_key`).

### Results

- `self_check` is `ok`, `mismatch`, `unverified` or `skipped`.
- `self_check_reason` explains the result. It is new on the stored attribution and on
  `AttributionView`.
- `attribution_self_checks{edge, result, reason}` counts every result.
- Only a `mismatch` raises `attribution_mismatch`. Its details now name the reason.

## Consequences

- The issue's scenario passes. So does an edge running without a cold part loaded.
- A replay that disagrees inside the winning bundle is a mismatch, with the reason saying which
  part disagreed.
- Missing evidence is `unverified`, not `ok` and not `mismatch`.
- Attribution reads cold shards for some records: those that list bundles, and blocks by a key
  that could be cold in a bundle that may have cold keys. These reads go through the cold
  check's shard cache.
- API: `self_check_reason` is added, and `self_check` gains `unverified`. The OpenAPI document is
  regenerated, and the query log's evidence panel shows the reason.
- Attributions stored before this change have no reason, and keep their old result.
- Test: `tests/logs/attribution.rs` `the_self_check_compares_what_the_edge_could_evaluate`
  covers ten records:
  - the issue's scenario;
  - a cold part that was not loaded;
  - a merged rich-plus-plain key, hot, at steps 3 and 5;
  - a step-5 cold read in a listed bundle, and the same read logged as hot;
  - a parent key the compile kept;
  - a wrong key;
  - a wrong decision;
  - a listed bundle without cold members;
  - the counters.

  The classifier has a unit test in picket-rules.
- Test: `a_key_moved_mid_activation_is_judged_at_its_hot_shards_head` builds a bundle whose
  member goes from `hot` to `cold` and logs records with the hot and cold shards on different
  heads, both ways round. A hot block passes and a cold read is a mismatch while the hot shard is
  on the old head; the reverse holds once it is on the new one.
- Test: `the_self_check_agrees_with_the_edges_matcher` is differential. It compiles real bundles,
  asks picket-bundle's matcher (the edge's) for the reason (`key_text`, `kind`, `cold`), logs it,
  and requires `ok` for each case: a pattern key, a regex, a `$dnsrewrite`, a hosts mapping for A
  and AAAA, a step-2 allow, an address and an address range. Two patterns, a pattern and a name (hot
  or cold), and a pattern and an address range that match together are covered in both list orders.
- Follow-up (another stream): the edge's pipeline (`dns/pipeline.rs` `host_mapping`) and
  picket-wire's `write_host_mapping` make the same choice with their own code. They should call
  `host_mapping_rewrites`. This stream does not edit picket-edge or picket-wire. Done in 0090:
  the pipeline decides once with `host_mapping_rewrites`, and picket-wire only writes the
  addresses (`write_mapped`).
