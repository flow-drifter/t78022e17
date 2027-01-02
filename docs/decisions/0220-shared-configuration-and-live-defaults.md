# 0220. Shared DNS configuration and live defaults

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

> [Decision 0260](0260-network-assignments.md) supersedes the related parts of this record.
> Network Lists, the profiles' `admitted_sources`, the client list and the edges' `platform` have been
> retired: every edge runs on a UniFi gateway and takes its profiles from its controller's assignments.

Issues: #11 (shared configuration), #12 (live defaults and provenance). Related: #14 and PR #38
(outbound proxies, decision record 0210), #5 (UI), #7 (edge interfaces), #9 (protection
scope).

This record is the first phase of both issues. It settles the contracts they share and delivers
one focused slice of each:

- **#11:** DNS consumers reference shared upstream groups.
- **#12:** lookup providers store their intent and inherit live defaults.

It also records adopt, defer or reject decisions for everything else the issues list. Both issues
stay open for the later phases. Phase 2 of #12 (#70) is in "Feed providers and feeds (phase 2, #70)"
below, and phase 3 (#71) in "Profiles, edges and settings (phase 3, #71)".

## Upgrading

`core.db` goes from schema 24 to 25: `lookup_providers.intent_json`, `upstreams.preset_json` and
`intent_json`, `upstream_groups.preset_json`, `exclude_json` and `intent_json`, and the
`trust_stores` and `networks` tables ("Named trust stores" and "Networks" below). As before
(README, Existing installs), nothing is migrated: start from a fresh data directory.

The export format version doesn't change (1, or 2 for a configuration with a proxy, decision record
0210). It gains optional fields, `configuration.lookup_provider_intents`, `upstream_intents`,
`upstream_group_intents`, `trust_stores` and `networks`, which a release without them ignores.
Picket is pre-release, so documents written before this change aren't converted: an inline
resolver, an inline `crosscheck.resolver` or a `dns` provider's own server list is refused like any
other invalid setting.

Phase 2 (#70) takes `core.db` from schema 26 to 27: `feed_providers.preset_json` and
`intent_json`, and `feeds.intent_json`. Nothing is migrated, as above. (The configuration export
#70 extended went with the live restore, decision record 0240; an instance backup carries the
intents as `core.db` holds them.)

Phase 3 (#71) takes `core.db` from schema 28 to 29: `profiles.intent_json` and
`edges.intent_json`. Nothing is migrated, as above: an instance backup of schema 28 is refused by
the recovery's schema check like any other version. The cross-check's settings are stored per
field (`crosscheck.enabled`, `crosscheck.group`, …), so a schema 28 `crosscheck` row would be
ignored as a key this release doesn't read; it can't reach a schema 29 database.

Address lists aren't converted either. A profile's `admitted_sources`, an edge's
`firewall.always_reachable` and `firewall.exempt_sources`, and the settings `*.allow_cidrs` held
addresses before; they now hold references to networks, and the settings are renamed
`*.allow_networks`. A document that holds them as addresses is refused, before anything is
replaced.

## Part 1: references to shared upstream groups (#11)

### The model

Upstreams stay the building blocks: one endpoint by IP, with its TLS name, path, trust store and
operator. Upstream groups are the shared, named object that consumers reference.

| Consumer | Before | Now |
| --- | --- | --- |
| Core's resolver (feed downloads, SQS, HTTP lookup providers on core) | `resolver`: `system` or one inline DoT/DoH server | `resolver`: `"system"` or `{"group": "<id>"}` |
| `dns` lookup provider verdict queries | `config.servers`: an inline list | `config.servers`: `{"group": "<id>"}` only |
| Cross-check | `crosscheck.resolver`: one inline server and an operator | `crosscheck.group`: `"<id>"` |
| Edge forwarding, forward zones | groups | unchanged |

The inline forms of `resolver`, `crosscheck.resolver` and a `dns` provider's `servers` are gone.
Keeping them would leave two ways to define the same endpoint, and an inline copy has no "Used by"
entry and no trust or route propagation. The explicit `system` resolver stays. A `dns` provider
names a group only, so it can no longer ask plain DNS of a public resolver: a group refuses udp and
tcp members outside private and loopback addresses (`plain_public`).

References are resolved on core, by the pure functions in `config::shared`. Validation, the edge
renderer, core's lookup clients and the published snapshot all use those same functions.
Management references never reach an edge. An edge receives the members themselves, with each
member's protocol, TLS name, path and trust store, so it activates and restarts without core.

`config::refs` reports each reference with its own role:

- `core_resolver` (`settings.resolver`)
- `crosscheck` (`settings.crosscheck.group`)
- `verdict_servers` (a lookup provider's `config.servers.group`)

Each appears in "Used by", and deleting a group that is still referenced is refused
(`unknown_upstream_group`).

### What each consumer takes from a group

A group's membership and order are shared. Its execution behaviour is not shared blindly. Each
consumer keeps what its job needs:

| | Core's resolver | `dns` verdict queries | Cross-check | DNSSEC audit (#72) |
| --- | --- | --- | --- | --- |
| Members | DoT/DoH only (`group_not_encrypted`) | all plain or all encrypted, each with its own protocol | DoT/DoH only | DoT/DoH only |
| Size | 1 to 8 (`group_size`) | 1 to 8 (`lookup_group`) | 1 to 8 | 1 to 8 |
| Order | `failover`: the group's order. `fastest`: the lowest smoothed answer time first, unmeasured members before measured ones | the group's order | the group's order | the group's order |
| Failure | a member that failed is skipped for 30 s; every member is tried before a lookup fails | the module's own 30 s skip and per-server deadline split | a member that timed out is passed over for 30 s; each query takes one `max_per_minute` token | as the cross-check, through the same client (`dnssec::group`): a member that failed is passed over for 30 s. No member reachable: the item waits; a failure after connecting: retried with backoff |
| Not applied | `optimistic`, hedging, breakers | strategy, `optimistic` | strategy, `optimistic` | strategy, `optimistic`; no independence rule |
| Trust | one hickory resolver per member with its own roots: one member's private CA never vouches for another member's name | per server | per member (it was always the Mozilla roots before) | per member |
| Hosts file | never read: the group answers every name | n/a | n/a | n/a |
| Time | 2.5 s per member, one attempt each; a lookup the HTTP client's deadline cancels counts against the member being asked | the module's per-server split of the call's deadline | 3 attempts per item, each starting from the next member in the group's order | 10 s per request; an item's backoff and attempts as before (decision record 0040) |

Groups may hold 16 upstreams. The limit of 8 for these consumers bounds the time one name can
take, because each member is tried in turn (README §2 Bounded). The `dns` module already had that
bound.

**Verdict queries** keep the module's query construction: A or AAAA, RD set, DO and CD clear, no
ECS, and RFC 8467 padding when encrypted. They also keep its answer checks and rules.

**A `dns` provider names a group, and only a group** (`servers: {"group": …}`,
`servers_group_only`). It has no server list and no `transport` of its own
(`transport_from_group`): the provider's kind follows the members, so an encrypted group stays
encrypted, and plain and encrypted servers never mix. There is no "servers listed here" choice in
the UI: the picker offers the groups, and "New upstream group" makes one in place, from a preset
or of the admin's own upstreams. Plain DNS to a public resolver is therefore not offered at all: a
group refuses udp and tcp members outside private and loopback addresses (`plain_public`, edge.md
§6), because their answers cross the internet unencrypted and unauthenticated. A LAN resolver
(the router, a Pi-hole) stays possible as a plain group. The module's own presets (`quad9`,
`cloudflare-security`, `nextdns`) say what the service's answers mean (rules, query type, self-test) and leave the
servers to the group; the runtime config core expands still lists the servers, so the module and
the edges are unchanged.

**Cross-check independence** is checked for each member against the upstreams that forward
queries: the members of every profile's group and of the groups its forward zones use. A member
may not be one of those upstreams (`crosscheck_forwards`). It also may not share an operator
(`crosscheck_operator`), an IP (`crosscheck_ip`) or a registrable TLS domain
(`crosscheck_domain`) with one of them. Upstreams that only sit in the registry don't count, so
the checker's own upstreams never conflict with themselves. Every profile counts. The check is
conservative on purpose: what core judges is the answers of forwarding groups.

The same rule applies again at query time, against **who actually answered**. An edge logs the
answering upstream with each answer: its id, IP, TLS name and operator, as the edge's
configuration held them (core renders `operator` to edges for this; the cache key carries the
group's generation, so a cached answer's upstream still has those settings). A queue item keeps
who answered every record that joined it, apart from its 20 example records and carried from the
DNSSEC queue into the negative check, bounded at 64. The checker must be independent of each of
them, as the edge logged it and as core holds that upstream now. When who answered isn't known
in full (a record that doesn't say, such as an answer the edge made itself, or more than the
bound) the check ends with no answer, never judged by the group's current members, which may not
be who answered; so does a check with no independent member. The test runs when a member is picked, again in the transaction
that stores the result (a record that joined while the query was out sends the item back to be
checked by a member independent of it too), and so the alert, which names each group, stands.

The alert names the group and the member that answered, from the snapshot the query used. An edit
made while a query is in flight therefore never relabels its answer, and a group edit stops the
checks that a turn has not started yet.

### Propagation

An edit to an upstream or a group is an edit to every consumer's effective configuration:

- **Core's resolver and the cross-check.** After each commit, whatever entity it touched, the
  config writer reads the shared references again and publishes a snapshot (`ConfigStore::refs`).
  The feed HTTP client, the lookup clients' options and the SQS connector are keyed on the
  *resolved* member list, not the reference, so a membership or endpoint edit rebuilds them. A
  group that disappears, holds a plain member or exceeds the size resolves to no member: the
  client refuses to build. Core never silently falls back to the host's resolver.
- **`dns` providers.** Core's lookup clients compare the expanded config, and edges render it.
  A group edit is therefore a config change for both. On core the provider's per-provider state
  starts over (`ServerHealth`, pool), exactly as for a direct edit, and its self-test runs, as on
  a save. On edges the config id changes and the edge activates the new servers.
- **Verdict caches** are kept, as for a direct edit of the servers without **Clear cached
  verdicts on save**. A verdict that the old servers gave is used until it expires. In-flight
  lookups finish on the servers they started with. A verdict cached before the edit can't be told
  from one cached after, which is the same as for a direct edit today.
- Runtime state is never merged across consumers. Each provider keeps its own breaker, token
  bucket, `ServerHealth` and pool, core's resolver keeps its own member health, and the
  cross-check keeps its own skip list.

## Part 2: live defaults and provenance (#12)

### The model

An object that adopts live defaults stores its **intent**: the fields the admin set, and an
optional preset reference with its parameters. Core resolves what it runs with on every read,
from three layers:

1. **Code defaults**, as this release ships them.
2. **The preset**, built by this release from the reference and its parameters.
3. **The object's overrides.**

`config::layers` holds the shared mechanism, with these merge rules:

- Objects merge key by key, at any depth.
- Strings, numbers, booleans, `null` and arrays are leaves. A leaf is replaced whole, and so is
  a value of another JSON type. For example, `servers` as a list or as `{"group": …}` is one
  choice either way, and preset rules never merge item by item with the admin's rules.
- A missing key inherits. A present key is an override, even when it equals the inherited value.
  `false`, `0`, `""`, `[]` and `null` are values: `recheck.max_per_day: null` means no daily cap,
  and `config.self_test: null` turns a preset's self-test off. Resetting a field removes its key.
  This is the opposite of a settings patch, where `null` resets a key, and the API descriptions
  say so.
- Identity, relationships, secret values, runtime state and computed values are **managed** and
  never come from a layer. Two relationships have defaults of their own since #3049, a profile's upstream group
  and the feeds of a system bundle: see "Picket's defaults" below.
- Fields that only make sense together move together. A `dns` provider no longer has such a pair:
  its `servers` name a group, and the group's members say how they are asked (no `transport` of
  the provider's own). An area that adopts live defaults declares its couplings, and its tagged
  unions and open maps, before it relies on key-by-key merging. A feed provider's `trigger`, for example, must be a leaf. An open map such
  as `http_json`'s `headers` merges key by key, so an inherited key can be overridden but not
  removed; `http_json` has no presets, so nothing is inherited there today.

`resolve` returns three things: the effective value, the inherited value (layers 1 and 2, which
is what Reset brings back), and each leaf's provenance (`default`, `preset` with the preset's id,
or `override` with the inherited value beside it).

### Lookup providers (this phase)

- **Managed:** `id`, `name`, `module`, `cache_generation`, `preset` (the reference),
  `last_self_test`.
- **Code defaults:** `LookupSettings`' defaults, `category: security`, and the module's own
  defaults for its config's top-level fields, as its schema states them (`qtype` and `rules` for
  `dns`; its transport is the group's members', never a default). Core resolves them itself, so the effective config and the edges' copy hold
  them explicitly and don't depend on which release reads them. Unknown settings are refused at
  every depth, so nothing is stored that is never read.
- **Preset:** `preset: {"id", "params"}`. The layer is the module config that preset builds and
  the category it suggests. Naming a preset is a live reference, not a copy. Installing one has
  no other side effect, which keeps installation separate from inheritance. A preset id the
  module doesn't have, or parameters that don't build, are refused on save. If a release drops or
  changes a preset so that a provider's reference no longer builds, the provider keeps the
  effective definition it had: its rows aren't refreshed, and it shows as a configuration issue
  (`bad_preset`) until its preset or parameters are changed or it is detached. It never runs
  without the preset's settings (for `dns`, its rules, query type and self-test; the servers are
  always the provider's group).
- **Storage:** `lookup_providers.intent_json` holds the overrides. The typed columns hold the
  effective definition and are rewritten with every save and at every start
  (`config::store::refresh_effective`). SQL readers of those columns, such as verdict retention's
  `cache_json`, therefore follow a release's new defaults too.
- **API:** `POST` and `PUT lookup-providers` take the intent. A field left out inherits, and a
  full object sets every field, which is how an older client behaves. `GET lookup-providers/{id}`
  returns the effective definition, as before. `GET lookup-providers/{id}/resolved` and
  `POST lookup-modules/{module}/resolve` (for a draft) return:
  - `stored`
  - `inherited`
  - `effective`
  - `provenance`, by dotted path
  - `chain`: the layers, defaults first, with the preset's id and title. It names no release:
    the defaults and the preset are always the running release's (shown on every page), and the
    export's `core_version` records which release resolved a document's definitions.
  - `preset_problem`

  This is UI need A-11's shape. Credentials typed into a module config are masked throughout, as
  everywhere else.
- **Runtime:** core's lookup clients and the edges read the effective definition. A release that
  changes a default or a preset changes every provider that inherits it at its first start, with
  no save, and never a field a provider set itself. The edges get a new config id. Core's clients
  are new at start; the change doesn't trigger a self-test of its own, and the next scheduled one
  runs. Cached verdicts are kept, as for a direct edit without **Clear cached verdicts on save**:
  a verdict the old preset gave is used until it expires, and **Flush** on the provider's page
  has every name asked again.
- **Export:** `lookup_providers` keeps the effective definitions, and `lookup_provider_intents`
  adds each provider's intent. The document's `core_version` says which release resolved the
  definitions. A restore stores the intent and resolves it with the restoring release's
  defaults and presets. An intent that a save would refuse makes the restore refuse the
  document before anything is replaced.
- **UI:** the provider form reads `/resolved` and shows each field as "Default", "From preset …"
  or "Set here", with the inherited value and **Reset**. It sends only the overrides, so saving
  unrelated edits never turns an inherited value into an override. The page shows the chain
  (Defaults → preset → this provider). This replaces "The preset changed / Take the preset's
  settings": a preset's changes now arrive on their own.

### Upstreams and groups (this phase)

Upstreams and upstream groups take the same layering (`config::net_live`): code defaults ←
preset ← what the entity sets, with `GET upstreams/{id}/resolved`, `GET
upstream-groups/{id}/resolved` and draft forms (`POST upstream-drafts/resolve`, `POST
upstream-group-drafts/resolve`) for the UI's provenance. `id`, `name` and `preset` are managed.

- **Upstream presets** (`GET upstream-presets`: `cloudflare`, `cloudflare-security`, `quad9`,
  `nextdns`) set one of the
  service's resolver addresses by a stable slot (`v4a`, `v4b`, `v6a`, `v6b`) over DoT or DoH:
  `protocol`, `ip`, `port`, `tls_host`, `path` and `operator`. NextDNS takes the profile ID. A
  release that changes the service's address in a slot, its TLS name or its path changes every
  upstream that names it, where the upstream doesn't set the field itself.
- **Group presets** (`GET upstream-group-presets`: `cloudflare`, `cloudflare-security`,
  `quad9 {transport}`, `nextdns {profile, transport}`) set `strategy` and `optimistic`, and give the group its **members**:
  each an upstream preset under a stable slot. The group owns them: upstreams `<group>--<slot>`
  (`owner` names the group), built from their presets on every read and never stored, edited or
  deleted on their own, nor named by another group (`owned_member`). `--` is kept out of every
  other id, and a group that names a preset has an id of at most 54 characters, so the members'
  ids fit. The group leaves members out by slot (`exclude`; a slot a later release drops is a
  warning) and adds its own upstreams (`upstreams` in what it stores). Its effective `upstreams`
  are the members first, then its own, so leaving the IPv6 members out still follows the
  preset's other changes. Members take no overrides of their own: an admin who needs a different
  trust store or port adds an upstream of their own from the same preset. Removing the preset
  removes its members; a consumer left without members is refused as before (`empty_group`).
- **The system `cloudflare` group** names the `cloudflare` group preset: four DoT addresses and DoH
  to 1.1.1.1, as before, now as owned members `cloudflare--dot-v4a` … `cloudflare--doh-v4a`.
  The system `cloudflare-security` group (#928) names the `cloudflare-security` group preset, the
  same layout over Cloudflare's malware-blocking resolvers (1.1.1.2, 1.0.0.2 and their IPv6
  addresses, TLS name `security.cloudflare-dns.com`). Its members' operator is `cloudflare`, so
  the cross-check never counts one Cloudflare service as independent of the other.
- **Export** keeps each upstream's and group's intent (`upstream_intents`,
  `upstream_group_intents`) beside the effective definitions, and leaves owned members out:
  restore resolves the intents with the restoring release's presets and builds the members again.
- A named preset that doesn't build is refused on the entity's own save (`bad_preset`); a load keeps
  the last definition.

### Feed providers and feeds (phase 2, #70)

Feed providers and feeds take the same layering (`config::feed_live`) and the same surface: the
stored intent, `GET …/resolved`, draft views, the export's intents, and the UI's marking. A feed
provider's `trigger` and each of a feed's `modes.dns`, `modes.ip` and `modes.browser` are declared
leaves (`layers::resolve_with`): an override replaces the inherited value whole and has one
provenance entry. An override therefore never keeps a field of another variant (a cron trigger's
`cron` under a `dynamic` one), nor a mode's expiry without its mode.

**Feed providers.**

- **Own fields** (never inherited): `id`, `name`, `enabled`, `system`, `module`, `preset` (the
  reference), `proxy`, `trust_store`, `files` and `exclude`.
- **Code defaults:** the module's defaults for its config's top-level fields, as its schema states
  them (a `null` default is left out: a missing key means the same), and the trigger's default
  (`dynamic`, at most every 2 minutes).
- **Preset:** `preset: {"id"}` names a bundled feed preset of the provider's module. Feed presets
  take no parameters. The layer is the preset provider's `config` and `trigger`.
  - Installing a preset creates its provider with the reference and its `files`, and nothing of its
    source. The provider inherits the preset's source and schedule as each release ships them.
  - The preset's `files`, and each entry's `feed` settings, are installation side effects, copied
    once. A new feed's settings from a `files` entry become that feed's overrides, and a later
    change to the entry or the preset never reaches the feed. A provider's discovery defaults never
    become ongoing inheritance.
  - Another module's preset, an unknown one, or parameters are refused on save (`bad_preset`). A
    release that drops a preset leaves the provider with the last definition it resolved, as for
    lookup providers.
  - Installing a preset again leaves an existing provider's reference as it is.
- **Overrides:** the `config` keys and the `trigger` the provider sets.
  - `config` merges key by key. An `http` provider's `headers` is an open map: an inherited header
    can be overridden, not removed.
  - GitHub's `branch: null` is a value: the repository's default branch, over a preset's branch.
  - Remove preset in the UI keeps what the preset gave, set here, so the provider goes on reading
    the same source.
- **Effects:** an inherited source or trigger change seen at start (`store::refresh_feeds_effective`)
  is persisted as an edit is:
  - new source generations for the provider and its feeds, and its scheduling state starts over,
    its last check included, so it is checked at once as after a live edit. For another source,
    its listing, its feeds' model epochs and the old list's `! Expires:` floor go too;
  - a changed trigger's schedule is derived again (`trigger_gen`, `schedule_dirty`);
  - a waiting `preset_pending` intent whose source changed stops (`source_changed`), as for an
    edit. Nothing else of the selection is applied again: `files` and `exclude` never change at
    start, so no feed is created or deleted then.

  A row adopted without a recorded intent gets one written and is no change of its own. A stored
  intent this release can't take leaves the provider or feed with the last definition it ran
  with, as a dropped preset does, so core still starts:
  - a module setting the release dropped, or a value of the wrong type;
  - a feed's settings that would be invalid together, such as a new default `min_entries` above a
    `max_entries` the feed sets;
  - a provider whose preset now reads from another host while it sends credentials set here
    (`${secret:…}` in its own `config`): those were approved for the old host, so it keeps its
    last source. Its view says why (`preset_problem`). Only a save that sets an address of its own
    that leaves the old host, or changes its preset, takes it elsewhere. Any other save (a rename,
    Add as feed, a feed deleted, another `config` setting such as a header) keeps the old source,
    with what it sets applied on top and what it no longer sets inherited (except an address it
    takes out: that stays, as taking one out sets none). A save that takes out the last credential set here
    has nothing left to protect: the provider then follows its preset to the new host.

  The `/resolved` views decide alike and show the definition core runs.

  No bundled preset or default sets an `sqs` trigger, so an inherited trigger change never starts
  or stops an SQS task.

**Feeds** (parsing and update gates; no preset layer).

- **Own fields:** `id`, `name`, `category`, `safety_check_against`, `enabled`, `provider`, `file`,
  `system`, and `format`, which says how the file is read and never inherits.
- **Code defaults:** they follow the format and the kind, so a format change brings its own.
  - `update_gates`: the code's defaults.
  - `modes`: every rule type is replaced by the latest file, but a downloaded feed stores no browser
    rules. A manual list stores them: somebody wrote each of its rules. Up to 1.0.5 it didn't. With
    the update such a list reads its file again, and its browser rules join the browser lists of its
    bundles and profiles. Its DNS and IP rules stay as they are. A `modes.browser` set on the list
    stays in force.
  - `format_options`: strict hostnames off and, where the format has the option,
    `domains_as: exact`, `bare_ips: keep`, and `literal_punycode`, `all_as_dns` and
    `important_all_as_dns` off. A new feed stores the ones it starts with, which for a downloaded one
    differ
    (`docs/hostname-policy.md`).
  - `rule_policy`: a manual list keeps all three kinds of rule; a downloaded feed drops redirects
    and client rules.
- **Overrides:** `update_gates`, `format_options` and `rule_policy` key by key, and each of
  `modes.dns`, `modes.ip` and `modes.browser` whole.
  - `null` is a value where it means one: `min_entries: null` is no lower limit.
  - `format_options.*` and `rule_policy.*` take a value. `null` there is refused, since it would
    only mean "the default": leave the key out instead.
  - A format option set on a feed whose format doesn't have it is refused (`not_in_format`).
- **Effects:** an inherited gate change applies from the feed's next run, and a held or rejected
  run is judged again, as after a gate edit. An inherited parsing change (`format_options`,
  `rule_policy`, `modes`) re-ingests the feed's latest applied file, then judges a newer held or
  rejected run again if the source still serves its file. Both are derived from durable
  state when the feeds runtime loads the refreshed rows (the parameters stored on the latest applied
  run and on the waiting one), so a start-time change is handled the way an edit is.

**API:**

- `POST` and `PUT feed-providers` and `feeds` take the intent. A field left out inherits; a full
  object sets every field.
- Code that changes a provider's or a feed's own fields (Add as feed, a preset install bringing
  files back, a review's Disable) saves its intent, so nothing it inherits becomes an override.
- `GET feed-providers/{id}/resolved`, `POST download-modules/{module}/resolve`,
  `GET feeds/{id}/resolved` and `POST feed-drafts/resolve` answer the view lookup providers have.
  A feed draft's `format` and `provider` decide its defaults.
- Unknown settings are refused at every depth, a trigger's fields of another kind included, and
  a rule type's `modes` entry needs its `mode`.
- The views mask a provider's `config`, `trigger` and `preset` as `GET feed-providers/{id}`
  masks the entity.

**UI:** the feed provider and feed forms read `/resolved` and mark each setting "Default", "From
preset …" or "Set here", with Reset. A provider's page shows the chain, with Change preset… and
Remove preset. For feeds, this replaces the comparisons with defaults (rule handling's, for
example).

### Profiles, edges and settings (phase 3, #71)

#71 reviewed the remaining candidates ("Other areas" below). Profiles and edges showed provenance
by guessing: they stored every value in full, and the UI marked a field "Default" when it equalled
the schema's default (`provenanceOf` in the profile form, `edgeProvenance` in the edge form). After
a release changed a default, every existing object kept the old value and the UI called it an
override nobody made, and an admin who explicitly set the default value was shown as inheriting.

**Profiles' behaviour: adopted** (`config::profile_live`).

- **Layers:** code defaults ← the profile's overrides. There are no profile presets: Duplicate
  copies a profile once (its intent: what the original sets, and nothing it inherits).
- **Managed** (identity and relationships, never inherited): `id`, `name`, `dns_name`, `colour`,
  `system`, `admitted_sources`, `allow`, `block`, `forward_zones`, `lookup_providers`,
  `trial_bundles`.
- **Inherited:** `upstream_group` (since #3049), `ttl`, `block_response`, `response_checks`, `firewall`, `query_log`,
  `temporary_allows`, `before_answer_budget_ms` (whose default limits nothing, decision record 0290), `private_reverse`, `traffic_alerts`,
  `browser_list`. Objects merge key by key (`firewall.grace_s` set, `firewall.add_entries`
  inherited).
- **Leaves:** `block_response` (its `type` decides whether `ipv4` and `ipv6` apply) and `ttl` (`min`
  and `max` are one range): each is set or inherited whole. One sent with some of its fields is
  stored whole, the others as the definition reads them (a blocked reply's lifetime of 10 s), so
  `GET profiles/{id}` and the resolved view agree, and a later default never mixes into it.
- **Empty objects** set nothing: `"firewall": {}` is stored as left out and keeps inheriting,
  through any later save. The same holds for edges.
- **Storage:** `profiles.intent_json` holds the overrides; `body_json` holds the effective
  definition, which readers such as the lookup receipts' SQL use. Both are written with every save;
  at a start, a row is rewritten only where what it holds differs from what its intent resolves to
  (`config::store::refresh_effective`), so a start with nothing new writes nothing. Every save
  writes an intent; a row without one counts every inheritable field of its definition as set.
- **Validation:** unknown fields are refused at every depth, a leaf's included. A release default
  that would make a profile invalid beside a field it sets (`firewall.confirm_before_answer` with
  answers no longer opening the firewall, say) leaves the profile on its last definition, with a
  warning in core's log, until it is saved.

**Edge settings: adopted, all of them, with the platform as the preset layer**
(`config::edge_live`).

- **Layers:** code defaults ← platform ← the edge's overrides. `platform` (`unifi`, `debian`) was
  documented as setting presets, but only `overlay_budget_mib` used it (null meant the platform's
  default). It is now the preset layer: UniFi gives 16 MiB, Debian 4 MiB, shown as "From preset
  UniFi gateway" or "Debian host". The code default stays null, so an edge whose platform layer is
  ever empty still gets the platform's budget from `EdgeSettings::overlay_budget`.
- **Managed:** `id`, `name`, `key`, `created_at` and `platform` itself; what names this host's own
  interfaces and networks (`firewall.interfaces`, `firewall.always_reachable`,
  `firewall.exempt_sources`, and `unifi`, whose port-53 redirect names interfaces); and
  `logging.retention_h`, which always follows core's `retention.short_term`: a read of the edge and
  its resolved view show what the renderer sends (48 h for a 48-hour retention), whatever a body
  says.
- **Inherited:** `auto_update`, `name_reader`, `bundle_budget_mib`, `overlay_budget_mib`, `verdict_budget_mib`,
  `cache`, `limits`, `logging`'s spool and batch settings (`query_waterfall` included) and
  `firewall.ack_wait_ms`, key by key.
- **Storage:** `edges.intent_json`; `settings_json` holds the effective settings. As for
  profiles, both are written with every save and only where they differ at a start, and a
  definition a new default would make invalid keeps its last settings. A row with no recorded
  intent counts every setting of its definition as set, as a profile's does.
- **Runtime:** core already resolves edge configs centrally for publication. An inherited change
  at the start of a new release renders a new config for every edge that inherits it, and each
  activates it as for an edit. Memory budget defaults need the care decision record 0230 asks for:
  a release that raises one raises it on every edge that doesn't set it, so its release notes
  say so and size it against the smallest platform that inherits it.
- **Adding an edge:** `POST edges`, the approval of a pending key and `picket-core edges add` store
  what they name (name, key, platform) and nothing else, so a new edge inherits every setting.

**API** (both kinds): `POST` and `PUT profiles` and `edges` take the intent. A field left out
inherits; a full object sets every field, which is how an older client behaves. `GET` returns the
effective definition, as before. `GET profiles/{id}/resolved`, `POST profile-drafts/resolve`, `GET
edges/{id}/resolved` and `POST edge-drafts/resolve` return the view lookup providers have
(`stored`, `inherited`, `effective`, `provenance`, `chain`). An edge's chain names its platform as
the preset, and an edge draft's view has the installation's log retention. A profile or an edge
whose stored intent can't be read (text that doesn't parse, or JSON that isn't an object: `null`,
an array, a scalar) has no view
(`409 intent_unreadable`), keeps its last definition through restarts, and its row is left as it
is: what it sets here isn't
known, so no form, copy, trial action or read-modify-write starts from it and drops what it sets;
`GET` still serves the definition it runs with, and a save of a whole intent replaces the
unreadable one. The same holds for upstreams, upstream groups, lookup providers, feed providers and
feeds (#3094), and for a change to one network's policy, which is part of an edge's intent. A row with no recorded intent (SQL NULL) is readable, as above. An intent of `{}`
sets nothing and is valid. An edge's `overlay_budget_mib: null`
set here (the platform's budget, as the definition reads it) is kept through later saves.

**UI:** the profile form and the edge's settings read `/resolved` and mark each setting
"Default", "From preset …" or "Set here" by core's provenance, with the inherited value beside an
override and Reset. They send the identity, the relationships and the paths set here only, so
saving an unrelated edit never turns an inherited value into an override, and an override equal to
the default stays one. This replaces `provenanceOf`'s and `edgeProvenance`'s comparisons. A save
reads the entity's resolved view again in its own turn of the page's write queue and compares its
stored intent and effective definition with the ones the draft started from: a change made
elsewhere, one that only sets a value equal to its default included, is asked about rather than
written over. A form's values and their provenance come from that one view, never from an older
read of the entity beside it. "Save mine over it" merges path by path from the intents: what the
draft didn't touch is taken as it is now (a reset made elsewhere stays reset), what it changed is
its own, and where both changed the same path differently the page names it before saving. While
the reader decides, nothing holds the entity's write queue; a yes reads the entity again and merges
on what it holds then, so a change landing meanwhile is kept, and asks again if either side's value
at a confirmed path moved (a value left out and an explicit `null` are different values there).
Leaving the page answers no. Duplicate draws the copy, values and what is set here, from one read
of the original's view made when the copy's page opens, and offers Retry, not a form, when that
read fails. Enforcing or
stopping a trial reads the profile's intent in the same turn and changes only its bundle lists.
The edge form takes its platform's budget from core's view (`inherited`), and asks core for a
draft's when its platform changes.

**Settings: keep, with one fix.** Settings already behave as live defaults: they store sparse
rows, a missing row is the default, and `SettingsView.stored` gives the UI real provenance. They
don't move to `config::layers` storage. The fix: `crosscheck` was stored as one whole object, so
changing one field (`max_per_minute`, say) stored the rest too, and later default changes no
longer reached them. It is now stored per field, as `dnssec.*` is: `crosscheck.enabled`,
`crosscheck.group`, `crosscheck.negative`, `crosscheck.sinkhole`, `crosscheck.dedupe_window` and
`crosscheck.max_per_minute`. A patch may still send `{"crosscheck": {…}}`: each key it holds is
one row, and `{"crosscheck": {"group": null}}` resets one field. `{"crosscheck": null}` resets every
field, as resetting the one key did before; `null` at any other section is still refused, and the
OpenAPI document says so (`SettingsPatch.crosscheck` alone admits `null`). The Settings page marks
the cross-check "Set here" while any of its fields is stored, a default-valued one included, and its
Reset sends `null`.

**Rejected for now: a per-profile `lists.profile_recheck_interval`.** The installation-wide value
must stay the bound ("Browser-list rebuild pacing" below), so an override could only slow a
profile's rebuilds. There is little to gain, and it would add a managed-versus-inherited field
whose only allowed direction is "slower".

**Listener limits (`limits_json`: `max_connections`, `idle_timeout_ms`, `udp_payload`): deferred
to #7.** They size a socket for its host, so their natural preset layer is the platform. A
listener runs on any number of edges, of either platform, and the platform belongs to the edge,
so the listener has no single preset layer until listeners get per-edge settings (portable
listeners and edge-local assignments, deferred to #7 above). They stay stored whole and change
only when a listener is saved. Where the listener form marks such a value "Default", it means the
value equals this release's default, not that it follows it, as for bundle sizing below.

**Bundle sizing (`max_shard_keys`, `hot_max_mib`): rejected.** They decide a bundle's shard layout
and how much of it an edge holds hot. An inherited change at a release's first start would
rebuild every bundle that inherits it and redeliver it to every edge, with the memory effects
decision record 0230 warns about, and none of that would be an admin's decision. They stay stored
whole and change only when a bundle is saved. A release that changes their defaults changes new
bundles only. Where the bundle form marks such a value "Default", it means the value equals this
release's default, not that it follows it; a later change may word that differently.

**Timeout and limit settings** move with their owners, as #71 lists them: lookup providers' (#61,
adopted), edges' `limits`, cache and spool (adopted above), profiles'
`before_answer_budget_ms` and temporary-allow caps (adopted above), feeds' update gates (#70,
adopted), global settings such as `feeds.max_download_mib` (settings, kept above), listeners'
(deferred to #7) and bundles' sizing (rejected).

**Recovery** (decision record 0240): an instance backup holds `core.db` as it is, intents
included. A same-schema recovery installs it at the next start, which resolves every profile and
edge from its intent with the starting release's defaults: an inherited value still inherits,
and an explicitly stored override keeps its value and provenance, one equal to the default
included (`storage::instance_recovery::profile_and_edge_intents_survive_a_recovery`).

**For the release notes.** A release that changes one of these defaults changes every profile or
edge that doesn't set the field, at its first start, with no save. Release notes name each such
change, and call out these in particular:

- `query_log`, which affects internal traffic and storage. See
  [internal processing and external privacy](0042-checks-without-query-records.md#internal-processing-and-external-privacy)
  for what external services may receive.
- `traffic_alerts`, `temporary_allows` (self service and its caps), `firewall`
  (whether answers open the firewall, and for whom) and `block_response`;
- edge memory budgets (`bundle_budget_mib`, `overlay_budget_mib`, `verdict_budget_mib`) and
  `cache.size_mib`, with the platforms they reach (decision record 0230);
- edge `limits` (per-client rate limits change how a busy device is answered);
- `auto_update`;
- the cross-check's settings, which reach every installation that didn't set them.

### Picket's defaults (#3049)

Some defaults were copied once, when an install or a profile was made, and no later release reached them: a
profile's upstream group, the feeds of the system bundles, and the rules the system feeds started with. What
Picket gives is now kept apart from what the admin adds (`config::picket`). Each release may change it, and an
install follows at its next start.

- **A profile's upstream group** is inherited like its other settings. A profile that is saved without it inherits it.
- **A profile's `allow` and `block` are still not inherited.** A profile may filter nothing on purpose, and there
  is no telling that from one that was never looked at. Updates reach every profile through what is in the common
  bundles instead, and the form for a new profile starts with these chosen.
- **A block bundle's ignore bundle** is inherited: `ignore-common`, which is empty at first ([0460](0460-ignored-rules.md)).
  One set to a bundle or to none keeps it. An admin's own bundle that has that id isn't taken for it.
- **The feeds of a system bundle** are Picket's entries and the admin's. Only Picket's come and go with a release;
  new ones go last. The order and each entry's `tier` and `rule_types` are the admin's. An entry that the admin
  added stays theirs when Picket gives the same one, and when Picket takes it away again.
- **Picket's rules** are in feeds of their own that nobody else writes (`picket--allow`, `picket--block`,
  `picket--lookup-exclude`), each rule with a switch. Nothing edits an admin's list, or looks in it for Picket's
  rules. Core writes the list's file from the rules that are on, so that a change goes the way of any saved file.
- **Switched off** is kept by id (`picket_off`), with why. It outlasts releases without the entry. An id therefore
  never changes and is never given to something else: `apps/picket-core/tests/picket_ids.txt` lists them all.
- **The admin's own block wins over a new allow.** An allow beats every block, so a rule of `picket--allow` that is
  new to an install stays off if one of the admin's manual lists in a block bundle blocks its name, or if Core can't
  tell: the list can't be read, or keeps rules that its file no longer has. The alert `picket_rules_off` says so, until the admin switches the rule on or resolves the alert. Later
  the admin decides: saving a block of a name that Picket allows answers with a warning.
- **`PUT bundles/{id}`:** one of Picket's entries that `feeds` leaves out stays on, and the answer warns of it. Only
  `picket_off` switches one off. A client that read the bundle before an update can't switch off what it brought.
- **Ids:** an admin's feed that has the id of one of Picket's lists stays as it is, and that install goes without the
  list. New feeds can't take these ids.
- **The upgrade from 1.0.4 and 1.0.5** changed no effect. (Its step went when 1.0.7 became the oldest release to
  update from.) A profile's upstream group is set there. The lists of the admin kept their whole text, edited or not,
  and the same rules are off in Picket's lists. `canaries` stayed as an ordinary list. Rules that a later release adds
  do arrive.

Left out on purpose: taking over the starter files that nobody edited (it needs a comparison with each release's
text, and saves the admin eight switches), Picket's rules inside the admin's file (two versions of one file, and the
list's own settings would apply to them), and one overridden value for a whole list (adding one feed would end the
updates).

### Adoption of earlier data

Matching an old default doesn't prove that a value was inherited. A row with no recorded intent
(`intent_json` NULL) therefore stores every field it holds as an override, so none of its settings
is silently replaced. A module config field that a lookup provider's preset sets but the provider
left out was left out on purpose (rules removed, a self-test turned off), so it is set to what
leaving it out meant: the module's default, or `null`. A feed provider or a feed without an
intent stores its `config` and `trigger`, or every parsing setting and
gate, as set here, the same way, and so does a profile or an edge (#71): every behaviour field or
setting it holds. An object's page compares everything it overrides with what it would inherit, and
takes one or all of the overrides out (#865). After that, later default and preset
changes reach whatever it inherits.

## What else the issues list

| Item | Decision |
| --- | --- |
| **Named address sets** (survey of values typed where they are used: profile admitted sources, edge firewall addresses, Settings allow lists) | **Adopted, this phase.** See "Networks" below: a profile's admitted sources, an edge's two firewall lists and the three web-port allow lists name networks; a profile's admitted sources may also name client entries. Left typed where they are used: a client entry's own addresses and MACs (they are the entry), listener addresses and binds (they describe the edge), and `dnssec.source_ips` (it describes core itself; removed by #72, since the DNSSEC audit no longer goes through an edge). |
| **Named trust stores** (#11 core scope, and the HTTPS-proxy comment) | **Implemented in this change; augment implemented by #73 (below).** A trust store (`trust_stores`, `/trust-stores`, `config::trust`) is a named object of trust anchors only: `CERTIFICATE` PEM blocks, 1 to 256 of them in at most 64 KiB, each a root rustls accepts (the CA flag isn't required). Validation reads every PEM section and refuses any other block (a private key above all) and any text outside the blocks, so nothing but certificates is stored, exported or sent to an edge. At most 64 stores. A store's certificates are the only roots for what names it; no store means the public roots (Mozilla's list). (#73 changed this: see "Trust stores that add to the public roots" below.) Consumers name a store by id: upstreams (DoT and DoH only; `trust_store_plain` refuses one on udp or tcp), and so core's resolver, `dns` providers and the cross-check through their groups; feed providers' downloads (SQS keeps the public roots); HTTP lookup providers (`http_json`; a managed field, never inherited from a preset; `trust_store_dns` refuses one on a `dns` provider, whose servers carry their own trust); and HTTPS proxies (#38) for their own certificate (`trust_store_not_https` refuses one on a SOCKS5 or plain HTTP proxy). A proxy's store verifies the proxy's certificate against its TLS name or IP; the provider's store verifies the destination inside the tunnel. reqwest checks both hops with one TLS configuration, so the client's verifier holds two: the proxy's own name is checked against the proxy's roots and every other name against the destination's, and a destination with the proxy's own name is refused, so a proxy's CA never vouches for a destination nor a provider's for the proxy. References resolve to PEM on core (`trust::pem_of`): edge manifests carry an upstream's and a sync lookup provider's certificates inline (edges restart offline, and the rendered config's size bound is checked as for any edit); core's resolver members, cross-check members and `dns` servers carry them in the published `Refs`, compared by value, so a rotation rebuilds those clients; a lookup provider gets new connections when its store's certificates change, and a feed provider's next check builds a new client. A reference to a store that is gone resolves to no certificate, so nothing falls back to the public roots. The store gets references (role `trust`), "Used by", and deletion refused while referenced (409, naming the users). An instance backup carries the stores (decision record 0240). Core raises `trust_store_certificate_expiring` (warning, within 30 days) and `trust_store_certificate_expired` (critical) for each certificate of a store something uses, keyed by store and certificate fingerprint, checked at start, after each configuration change and daily; each resolves when the certificate leaves the store, or the store is deleted or unused. |
| **Proxy routes through groups** (#11 and #12 comments, #14, PR #38, #66) | **Implemented by #66 (decision record 0210).** A group carries a route: inherited (direct), explicit direct (`null`), or a named proxy of any protocol (SOCKS5, HTTP or HTTPS CONNECT through `picket_proxy::stream`). A routed group takes DoT and DoH members only: UDP and plain TCP are refused, since the proxy could read and change plain answers. Connection identity is (group, member, route, trust): the edge pool keys routed members by (group, upstream), so the same endpoint in two groups with different proxies gets two connections, two breakers and two health records, and the group's route is part of its generation. DoT and DoH dial the member's IP through the tunnel and keep the destination TLS name and trust. The API distinguishes an inherited route, explicit direct and a named proxy, with provenance (#12). An offline proxy fails its consumer with no direct query. Core's resolver, the cross-check, the DNSSEC audit and `dns` lookup providers dial through the route on core as edges do; a provider's HTTP route stays independent of its DNS group's route. |
| **Trust stores that add to the public roots** (#73) | **Implemented.** A store's `mozilla_roots`, on by default, makes what names it trust Mozilla's roots plus the store's certificates; off, the certificates alone (the earlier behaviour). Picket is pre-release, so the default flipped with no migration (`core.db` schema 26 adds `trust_stores.mozilla_roots`). The setting is the store's, not each reference's: a consumer that needs the other policy names a second store. It applies to every consumer: upstreams (DoT, DoH), feed providers' downloads, HTTP lookup providers and an HTTPS proxy's own certificate (the proxy hop and the destination keep separate roots). A store with the setting on may hold no certificate (it then runs as the public roots alone); one with it off and no certificate is refused (`bad_trust_store`). `TRUST_STORE_CERTS` counts the store's own certificates only. Edge config carries the setting as `mozilla_roots` beside the store's PEM (an upstream's, a lookup provider's, a `dns` server's), never the Mozilla bundle as PEM: it would exceed `TRUST_STORE_CERTS`, and edges have the roots compiled in. Missing (an older core), it means the certificates alone. Expiry alerts, rotation and "Used by" are unchanged; expiry alerts cover the store's own certificates, not Mozilla's. The UI states the effective roots ("Mozilla's roots + 2 certificates", "1 certificate only"). **Mozilla's roots, as Picket trusts them** (`picket_api::roots`, one list for core and edges, with or without a store): `webpki-roots` less the roots CCADB gives a "Distrust for TLS After Date", matched on the SHA-256 of their public key (Izenpe.com, 2026-04-15; Autoridad de Certificacion Firmaprofesional CIF A62634068, 2026-08-06; emSign Root CA - G1, 2026-11-16). webpki can't express a cutoff, so `webpki-roots` keeps such a root until 398 days after the date (rustls/webpki-roots#84) and would accept certificates Firefox rejects. Dropping them is stricter than Firefox (certificates issued before the date are refused too); an admin who still needs one adds it to a trust store. Entries are added by hand when Mozilla sets a date, and a test fails once `webpki-roots` no longer holds a listed root, so the entry goes in the bump that drops it. **Out of scope:** the OS trust store (edge upstreams verify on the edge host and other consumers on core's, so one store would mean different roots on different machines; core's container has no `ca-certificates` through its package; firmware stores are vendor-managed; it would need a reload policy). A CA pushed by IT is imported into a store instead. |
| **DNSSEC audit resolver** (#11 discussion) | **Implemented by #72.** Audits resolve from core through `dnssec.group` (default: the system `cloudflare` group), a shared group of DoT or DoH members, as the cross-check does and through the same client; the edge listener path, `dnssec.listener`, `dnssec.source_ips` and the `dnssec-validator` profile are gone (no export of them can be restored: the live restore is gone, decision record 0240). Network perspective: core's (core and edge are separate devices, so core's queries pass the gateway's forward path like any other host's, and only ever to the group's members). LAN CA rotation: nothing to coordinate, since audits no longer trust the LAN CA. The contract is decision record 0040's "Vantage point". |
| **Browser-list rebuild pacing** (`lists.profile_recheck_interval`) | **Keep it global.** It bounds aggregate rebuild work for the installation, and one must never remove the installation-wide bound. #71 rejects a per-profile override for now ("Profiles, edges and settings (phase 3, #71)"). |
| **Feed redirect destinations** | **No change, boundary recorded.** Redirects stay HTTPS-only and bounded, credential headers go with the first request only, and private or loopback destinations are accepted, so deliberately configured LAN feeds keep working. A connect-time destination policy belongs with the trust-store and proxy work, because the resolver path, rebinding and custom trust decide what it can check. Neither those nor this change widens the boundary. |
| Portable listeners, edge-local assignments (#7) | **Defer** to #7's interface work. |
| Stable client identity, typed selectors (#9) | **Defer** to #9. |
| Reusable connection, credential and TLS settings (#74) | **Reject.** Credentials are `${secret:name}` references to shared secrets, and trust stores, proxies and upstream groups are shared objects, so a consumer repeats only its header lines and host. A shared connection object would add an entity, references, export and edge delivery, and another inheritance layer over presets, to save about one line per consumer. No outbound consumer needs a client certificate; one that does gets its own issue. |
| Reusable schedules, single-consumer SQS fan-out | **Schedules: reject for now.** Adaptive scheduling and history are per source, and no repeated configuration justifies it yet. **SQS fan-out: implemented by #322.** An SQS queue is a shared object (`sqs_queues`) with its URL, AWS keys and proxy; feed providers subscribe to it with conditions on the message body (the shared JSON matcher), and core polls each queue once. |
| Upstream operator and provider metadata (#75) | **Reject.** An upstream's `operator` is a validated name (1 to 64 letters, digits, `.`, `_` and `-`) that its preset fills in, and consumers reach it through the upstream. The cross-check compares operators ignoring case and also refuses a shared IP or registrable TLS domain, so a mistyped operator doesn't make two upstreams of one service look independent. An operator object would add an entity, references and export without changing behaviour. No other repeated provider metadata has been found; one that is gets its own issue. |
| Alert settings on profile attachments (#75) | **Reject a shared alert policy.** A profile's `traffic_alerts` defaults follow the installation: they alert on `security` feed categories and on every lookup provider whose category is `security` (`lookup_providers: null`). Since #71 a profile that doesn't set them inherits the release's defaults through `config::layers`, so profiles repeat these settings only where an admin customised them; no policy object is needed. |
| Templates for feed processing, lookups, profiles or edge settings (#75) | **Reject.** Presets are the live layer and ship with the release. A linked template made by an admin would be a second preset layer, the inheritance chain this record avoids. A copy is already covered: Duplicate starts a profile as a copy of another, separate from then on, and a feed preset's `files` entries seed each new feed once ("Feed providers' live defaults" below). Layers replace arrays whole, so a profile, which is mostly lists, would stop inheriting a list at its first edit anyway. Machine-local values stay out of anything shared (#7). |
| **Feed providers' live defaults** (#12 phase 2) | **Adopted in #70** ("Feed providers and feeds (phase 2, #70)"). `config` and `trigger` inherit from a recorded preset reference, and `trigger` is a leaf (a tagged union). `files` and `exclude` stay installation side effects, copied once, and a provider's discovery defaults never become ongoing inheritance for existing feeds. An inherited source or trigger change at start gets the same effects as an edit: a new source generation, the scheduling state and the `preset_pending` intent. |
| **Feed parsing and update gates** (moved from #71 to #70) | **Adopted in #70**, with feed providers: code defaults ← the feed's overrides, no preset layer; `format` is the feed's own; each rule type's mode and expiry move together. An inherited parsing change at start re-ingests the feed, and a gate change applies from its next run. |
| Other areas (#12 phase 3, #71) | **Reviewed in #71** ("Profiles, edges and settings (phase 3, #71)"): profile behaviour adopted; edge settings adopted, with the platform as the preset layer; settings kept, with `crosscheck` stored per field; per-profile recheck pacing rejected; listener limits deferred to #7; bundle sizing rejected. Upstreams and groups are adopted in this change (Part 2, "Upstreams and groups"). |

### Networks

A network is a named set of 1 to 256 entries: address ranges (CIDR), single addresses and MAC
addresses (`networks {id, name, entries}`, CRUD at `/networks`). Three are built in, come from
code, are listed with `system: true` and can't be edited or deleted; their ids are reserved:
`everyone` (`0.0.0.0/0`, `::/0`), `private` (RFC 1918, carrier-grade NAT's `100.64.0.0/10`,
`fc00::/7` and both link-local ranges, built from the constants `crate::net`'s LAN and link-local
checks use) and `this-machine` (`127.0.0.0/8`, `::1/128`).

| Consumer | Stored | What it runs with |
| --- | --- | --- |
| A profile's `admitted_sources` | `{"network": "<id>"}` or `{"client": "<name>"}` items, default `[{"network": "everyone"}]` | The edge's `admitted_sources`: each network's entries and each client entry's name, in order, each once, as the edge always read them |
| An edge's `firewall.always_reachable` and `firewall.exempt_sources` | `{"network": "<id>"}` items | The networks' address ranges. MAC addresses don't apply (a warning, `macs_ignored`). Client entries aren't offered, because the edge matches these lists by address only |
| `web.allow_networks`, `lists.allow_networks`, `metrics.allow_networks` | `{"network": "<id>"}` items; by default everyone, everyone and none | The networks' address ranges, resolved with the shared references after every commit (`Refs::allow`) and enforced by the web guard |

**References only, expanded on core.** The edge wire format is unchanged. `config::networks`
expands references for the renderer, the web guard, validation and core's own view of which
profile admits a device (`logs::protection`). A query preview turns a published config's strings
back into references to compare the same way. An edit to a network is therefore an edit to every
consumer: the edges get new configs and activate them, and the allow lists apply from the next
request. If reading the references fails after a commit, the guard refuses every request (`503`)
until they are read again: in the background (after 1 s, doubling to a minute, until a read
succeeds) or by the next commit's publication, whichever comes first, so a transient fault
doesn't lock the admin out until a restart. It doesn't enforce lists it can't know.

**Validation.** Entries must parse, and each may appear once. A reference must name a network or a
client entry that exists (`unknown_network`, `unknown_client`), and may appear once. An expansion
past what its consumer takes is refused against the consumer, naming the networks and their sizes,
whether the profile's save or the network's brings it there:

- an edge's `PROFILE_SOURCES` (4,096) for admitted sources;
- the new `FIREWALL_NETS` (4,096) for each firewall list. It names the cut the edge already made,
  which the edge now also reports in its journal;
- 1,024 ranges for an allow list, as before.

"Used by" lists each reference with its role (`admits`, `always_reachable`, `firewall_exempt`,
`allow_list`). A network that something names can't be deleted (`409`, naming what names it).

**Export and restore.** `configuration.networks` holds the admin's networks. The built-in ones come
with the release. A restore validates the whole document, references included, before it replaces
anything.
