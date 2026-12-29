# 0130. What an edge runs is what core accepts

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

Accepted for issues #172 and #177.

## Problem

The edge bounds everything it reads from core, because core is untrusted as the edge sees it
(README §2). Several of those bounds were lower than what core's validation accepted:
listeners per edge, addresses and interfaces per listener, forward zones and synchronous
lookup providers per profile, clients, tags, upstreams per group and per configuration, the
listener, cache and client limits, `temporary_allows.max_duration`, firewall interfaces, and the
query-log retention. The edge cut lists to their first items, and raised or lowered numbers,
without a warning. An operator then saw a setting as saved while the edge ran something else.
For forward zones, a name in the 257th zone could go to the default upstream even when that
zone forbids fallback. The query-log retention was worse: core accepts 366 days, renders
8,784 hours, and the edge refused any configuration above 8,760 hours as a whole.

Separately, the edge's configuration view rendered the object again from the current
settings. It did not apply the publisher's decisions: holding a whole configuration back
when a new bundle does not fit the memory budgets, keeping a bundle on its older version,
or keeping the previous object when a synchronous provider needs a lookup module the edge
lacks. The view could therefore show an id and bundle versions the edge was never given.

## Decision

### One definition of what an edge runs

`picket_api::edge_limits` holds every bound the edge applies to a configuration's lists and
numbers, except the block answer TTL (below), and the whole-object bounds (4 MiB, 65,536 JSON
values, 32 levels of nesting). The
edge's runtime, profile tables, upstream pool, log shipper, trust store reader and the
firewall helper use these constants. Core's validation uses the same constants and refuses a
configuration past any of them. Counts are per edge configuration object. Every edge gets
every client and profile, the listeners assigned to it, and the upstreams of every group its
profiles and their forward zones use (`edges::render::edge_groups`, which render and
validation share).

Core refuses rather than the edge raising its bounds. The edge's bounds protect its memory
and its per-query work on small routers, and the core limits they replace were far above any
home network's needs. One exception is lower on purpose: `temporary_allows.max_duration` is at most 24
days. That is the whole days within the longest timeout a firewall entry can hold (2,147,483
seconds, about 24.8 days), so the bound reads as a plain duration in the UI.

The edge still applies the bounds to whatever arrives. It now also writes one journal warning
for each list it cuts and each number it changes (`dns::runtime::limit_warnings`). Nothing
core publishes from a valid configuration produces one. The ids and names in these warnings
come from core, so they are quoted and escaped. A test builds a configuration at every bound
these warnings cover, and at the logging ranges the edge checks: listeners per edge, addresses
and interfaces per listener, the listener limits, clients (4,096) with their MACs, ranges and
tags, a profile's allowed sources, forward zones, synchronous lookup providers, `ttl.max` and
`temporary_allows.max_duration`, upstreams per group and per object, the cache and client limits, and the
firewall and UniFi redirect interfaces. It checks that the configuration validates without
these errors and that the edge changes nothing of the object core renders from it. It then goes
one item or step past each bound and checks that core refuses the save and that the edge would
have cut the value or refused the object. The whole object's bounds have their own test, and
the logs' retention is rendered from core's settings and tested in `edges::render`. The trust
store's 256 certificates have no test: they can't be reached within the 64 KiB that core and
the edge both allow.

Two numbers the edge changes are left out of these warnings on purpose:

- `block_response.ttl`: the edge serves blocked answers with at most 890 s
  (`picket_api::edge_config::MAX_BLOCK_TTL_S`), so a browser's cached block answer expires
  within a 15-minute temporary allow (#50). Core already accepted a longer value with a warning
  at save (`block_ttl_capped`) instead of refusing it, and keeps doing so: the warning says
  what the edge serves.
- `ttl.min` above `ttl.max`: the edge lowers `min` to `max`. Core refuses such a profile
  (`ttl`, `range`), so nothing core publishes has it, and the edge doesn't warn.

### The whole object

Validation renders each edge's object from the model alone (`EdgeState::of_model`): a head
for every bundle and verdict set the object names, every lookup module, and an empty value for
each secret. It refuses a configuration whose object passes the edge's bounds less room for
what only exists at publish time: 256 KiB and 2,048 values for requests, the release offer,
secret values and core's addresses. Such a configuration needs thousands of clients, each
with thousands of addresses. Validation already loads and serialises the whole model on every
save, and the publisher renders every edge every minute, so one render per edge per save adds
no new kind of cost.

What validation cannot see, such as a very long list of temporary allows to revoke or large
secret values, is still checked at render time. `render` refuses an object past the edge's
bounds (`RenderError::TooLarge`). The publisher then keeps serving the previous object, as it
already did for a missing lookup module, and records why.

### The configuration view shows what is served

`GET /api/ui/v1/edges/{id}/config` no longer renders. It returns the object the publisher
serves the edge (`Publisher::current`). Its body comes from the served bytes with secret
values blanked, exactly as stored in `edge_configs`. The response adds when the object was
first published, and the publisher's last decision for the edge (`edges::publish::Decision`):
`held`, with a reason (such as `over_budget`, `missing_module` or `too_large`) and a message, while a
newer object is held back; and `kept_bundles`, the bundles the budgets keep on an older
version or out of the object.

The decision is kept with the served object, under the same lock, and the view reads both in
one step (`Publisher::served`). A render decides for each edge, but a changed object's
decision is recorded only when that object is swapped in, right after its publication
commits. If the publication fails, or waits for the database, the previous object keeps the
previous decision. A hold changes only the decision, because the object stays. An unchanged
object gets its new decision in the same step. So the view never pairs one render's object
with another render's decision, and it never disagrees with what the edge is served. A test
holds the database writer while a render that ends a budget hold waits to publish: the view
still shows the held object with its hold, and after the commit the new object with none.

Only when core serves the edge nothing yet, as with a new edge before its first render, does
the view ask the publisher for that render now. The publisher makes and publishes the object
as usual.

The edge page's Advanced tab shows the served configuration, the reason a newer one waits,
and the bundles kept back. Tests check the view against the served bytes, their BLAKE3 id
and the stored body, during a budget hold and a missing-module hold, and after the hold ends.

### What core reads of an edge

The other direction is bounded too: a gateway somebody has taken over must not stop core for the other
edges. Text alone doesn't bound memory. Three bytes of JSON (`{},`) become some 400 bytes of a client
record, so an upload of a few kilobytes, compressed, could take gigabytes. Core therefore counts the JSON
values, the objects and the nesting of whatever an edge sends in one pass before it parses any of it
(`edge_limits::Shape`).

| What | Most values | What an honest edge sends at most | Past it |
|---|---|---|---|
| Controller read | 2,097,152, of them 40,960 objects | about 1.8 million, 33,000 objects: the edge reads at most 8 MiB of groups and 8 MiB of tags | the edge applies the same bound, sends the read as incomplete (`truncated`), and says so |
| Connection history | 655,360, of them 40,960 objects | 575,000, everything `Topology::check` takes | `413` |
| Log batch | 393,216, of them 98,304 objects | about 300,000 for 1,000 queries with a whole waterfall each (4 MiB). A batch from the spool may be larger | `413`: the edge splits the batch and sends both halves, and a single record is always below the bound |
| Session message | 163,840, of them 16,384 objects | 106,000 and 7,000 objects, every list at the most core keeps of it | a `hello` is refused with the reason, another message ignored with a warning |

At these bounds the costliest message takes core about 100 MiB (a controller read), 75 MiB (a session
message), 70 MiB (a log batch) and 50 MiB (a connection history) while it is parsed (`tests/alloc`).

A bound an honest edge could pass would do more harm than the memory: a controller read that is refused
each time ends in refused DNS when the assignment runs out. So each bound lies above what the edge's own
limits let it send, but for a log batch, which it splits, and tests build those largest messages.

Each edge also has one log batch and one UniFi upload in progress, from before core reads the body until
it is stored, even when the edge hangs up meanwhile.

## Consequences

- Core refuses a configuration that it used to accept and the edge cut. No installs exist,
  so nothing is migrated.
- Restoring an export made before this change is refused as a whole when the export holds a
  value past these bounds: a 422 with the issue for each field, as for any configuration that
  doesn't validate. Nothing is clamped or rewritten. Examples are a longest allow of 25 to 30
  days, an idle time over 600 s, 65,536 connections, a cache over 1,024 MiB, a stale answer
  lifetime of 0, and more than 4,096 clients.
- Core holds at most 4,096 clients, down from 10,000: every edge gets every client, and an
  edge runs 4,096.
- The UI's edge, listener and profile forms use the same ranges as validation: cache size
  1–1,024 MiB, stale answer lifetime 1–3,600 s, refresh after 1–1,000,000 uses, 1–100,000
  queries a second and 1–4,096 queries in progress per device, 1–65,535 connections, idle
  time up to 600 s, and longest allow up to 24 days.
- `limit_warnings` and the query preview (decision record 0110) read the same constants, so
  the preview's model of the edge's cuts follows any change to them.
