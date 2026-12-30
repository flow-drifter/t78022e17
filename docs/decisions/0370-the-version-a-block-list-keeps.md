# 0370: The version a block list keeps

Issue: #2966. Related: [0160](0160-the-layer-within-a-bundle.md) (the layer), [0170](0170-the-whole-object-planner.md),
[0180](0180-object-level-activation-and-the-revert.md) (union mode, the undo), [0310](0310-feed-local-exceptions.md).

## Context

An edge that has no room for the old and the new version of a list at once changes over in several publications. So
does one that was killed during a changeover. A name that both versions block could be answered in between:
`||z7.net^` goes and `||a.z7.net^` comes, the two rules lie in different shards, and the shard that loses its rule
goes first. Measured with a real Core and edge: gaps of 0.16 to 0.34 s on a short budget, and up to 0.64 s after a
kill. A client may keep such an answer for its lifetime.

The layer of 0160 prevents the opposite, a name blocked that both versions leave alone.

## Decision

**In a changeover over several publications, each block and lookup-scope bundle keeps the version it ran until the
config swap.** Allow bundles already do so (0180, "union mode"), so the journal, the undo, the files kept and the
records know such a version. A name is blocked if the current version blocks it, or else if the kept one does.

- **The kept version decides whole,** by its own exceptions, conditions and `$important`. So it never blocks a name
  that it left alone when it ran, and what it blocked stays blocked until every bundle is at the new version. That
  holds wherever the rule moves: to another shard, to a pattern, to the SSD or to another bundle.
- **It only blocks.** An answer (`$dnsrewrite`, a host mapping) comes from the current version alone. A bundle whose
  answers change keeps no version, since a rewrite of one could then stand against a block of the other. Such a bundle
  goes live in one step with the config anyway, unless memory is short (0170, the degraded split).
- **Allow lists come first,** as always: the edge asks them before any block list.

**The kept version is cut down as it goes.** Whole, it would need the memory whose lack causes the several
publications. When a hot shard goes live, the same publication cuts the old one down to the keys that the new
version doesn't block. A key goes only if it blocks whatever the query, and the new version has the same key with the
same or a wider block. Every key with an exception, a condition or an answer stays.

What stays whole:

- IP rules, patterns, `rich.json` and the cold part. Of the cold part only the filters and the index are in memory.
- Every shard of a lookup scope whose exceptions change. A new exception could otherwise stand against a block that both
  versions have, before the new version's own block of the name is there. (A lookup scope never has a cold part, so no
  exception stands against one.)

**When it doesn't fit, it goes first.** An update never fails for it, and no layer gives way to it. The edge goes on as
it did before this decision, a name can then be answered in between, and `activation_unstaged` says so with
the reason `kept_headroom`. The planner leaves it out when the parts that stay whole don't fit beside the steps. How
much is left of a cut-down shard shows only when it is built, so the edge also checks before each publication and in an
undo. It first tries smaller steps. A version that a stopped undo left goes before an update is refused.

**The undo leaves the kept version as it is.** A part taken back holds all its rules again, and the kept version covers
those not taken back yet.

**In one publication nothing is kept,** and nothing else changes.

**Core replays it.** A record names the kept version under `BundleParts.previous`, with `previous_blocks: true`. Edges up
to 1.0.2 send `previous` for a block bundle only where a lookup scope excludes it, and don't ask it for blocks, so Core
asks it only with the flag. A Core of 1.0.2 ignores the flag. It then takes a block by the kept version for a mismatch.
That needs a Core that went back while its edges didn't.

## What it costs

[Measured](../benchmarks/kept-version.md).

## What stays open

- **A newer version after an undo that failed.** The kept version then covers what the first one blocked only as far
  as the parts of the second still do. The attempt is `after_degraded` already.
- **A bundle that a degraded changeover loads whole** (its hash seed or its action changed) keeps none.
- **A bundle that both blocks and is excluded from a lookup scope** keeps its version for the exclusion alone when memory
  is short. Otherwise it goes live in one step.
- **A bundle whose old cold part isn't loaded** keeps none, as after a start without the SSD. The records name what isn't
  loaded only for the current version.
- **Many keys that move to the SSD at once** stay in the kept version, as finding each on the SSD would take a read. If
  they don't fit, the edge drops that version.

## Alternatives

- **Order the steps,** the shard that gains the rule first. It fails when two shards exchange rules both ways.
- **Carry only the names that the new version blocks too.** The edge knows them only once it has read every new shard,
  so each would be read twice. Core can't tell either: an edge may skip versions.
- **Keep the whole old version,** as allow bundles do. A full-size block list doesn't fit twice.
- **First add the new rules to every shard, then remove the old ones.** Each shard would be built twice.
