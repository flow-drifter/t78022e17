# 0070: What the redesigned UI needs from core

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

Issues: #123 (and #126, #127, #128, #129, #130, #132, #136, #138, #184, as each need cites them).
Needs: ui/API-NEEDS.md A-1 to A-4, A-6 to A-8, A-10 to A-15, A-17, A-19, A-20, A-26 to A-32, A-40
to A-42, A-51, A-61, and the 409 code `would_downgrade`.

## Context

The redesigned UI (ui/DESIGN.md) worked around what core did not serve: it assembled rollout state
from several reads, derived a device's profile from the client list, guessed counts from the pages
it had read, copied thresholds from core's source, and said "not recorded" wherever core kept
nothing. Each workaround is written up in ui/API-NEEDS.md with the shape the UI wanted. This record
says what core serves instead, and where it serves something other than what was asked, why.

## Decisions

### Shared rules

- **Ranges (A-1).** `from` and `to` are RFC 3339 instants, half-open, on every time-scoped read;
  sending a window as well is `400`. Each answer says the range it read (`range`: `from`, `to`,
  `step_s`, `retained_from`, `clipped`, `complete` and why not), and a range wholly before what a
  store holds is `422 range_not_retained` with that instant in the error's `details`. Charts use
  about 300 steps and never one finer than the 30 s samples. A paged read with a range answers
  `RangedPage` (the page plus `range`). `GET /coverage` says what each store holds.
- **Counts are exact or say so.** Where core caps work it says so with `complete: false` (or
  `partial`) and the cap is a stated number in the description, never a Rust name (a test refuses
  doc links in the document). Totals the UI asked for that core can count in full
  (`/alerts/counts`, findings `counts`) are always complete and say `complete: true`.
  `/logs/totals` counts at most 74 hourly partitions, newest first: the default 72 h retention
  whole; past that it says `complete: false` and where counting began (`from`).
- **Separate reads rather than wider entity views** where the answer depends on more than the
  object (`/profiles/{id}/lookup-scopes`, `/profiles/{id}/managed` (removed by #72), `/feed-formats`,
  `/devices/{id}/protection`, `/profiles/{id}/reach`, `/references`): the entity CRUD views stay
  the stored objects, so a form that reads an object and writes it back never sends derived
  fields.
- **Schema.** core.db is at version 13, edited in place (no migrations): alert history drops,
  the journal's object index, a waiting feed run's resolution, a feed's discovery review, safety
  check outcomes and grants of temporary allows.

### Held and rejected feed updates (#126, A-7)

`FeedStatus.pending_update` says what waits: the run, its gate and reason, the changes per rule
type against the content in use with the change limit, `held_since`, when and how it is judged
again, the actions there are, and whether one is queued. The same object is in the `feed_held`
alert's details.

- **Accept** applies exactly the content reviewed (the run and its blob) without the change-ratio
  gate; every other gate still judges it. There is no force-apply of a rejected run (`422
  not_overridable`): a rejection is a property of the content, not a threshold an admin trades.
- **Idempotent:** the same run and blob accepted again answers `200` with the job's state or
  outcome, never `409`.
- An Accept the other gates reject shows that outcome, with the gate, in `pending_update` and in
  the run history (`resolution: {how, by, run, gate, at}` on the run's row).
- **Discard** ends the wait; the feed keeps the content it uses.

### How the edge chose a profile (A-4, A-28)

The edge says on each `q` record how it chose the profile (`selected`: `listener_endpoint`,
`client_mac`, `client_range`, `default`). It is optional end to end: an older edge sends none, a
value core does not know reads as none, an older log partition reads NULL, and the UI says "not
recorded". It is covered by the q-record fuzz target and the round-trip tests.
`GET /devices/{id}/protection` gives what the configuration gives a plain request (the edge's
order) and what the records show, each with how; `GET /profiles/{id}/reach` the reverse.
`GET /devices` takes filters, a range and paging; `GET /devices/{id}` gives one of its rows, from all
the device's retained records.

Every read that names one device takes the UniFi controller's ID of it (#804), and core finds its MAC:
records, temporary allows and alerts keep the MAC, and core returns the current ID beside it. A source
without a MAC, or whose MAC no edge's controller lists, has no ID: `source_addr` finds its queries.

`GET /logs` and `GET /logs/totals` take up to 32 comma-separated values in `device`, `profile`,
`network` and `lookup_provider`: a record matches with any of them (#2853). The other reads above take one.
`network` compares with the ID on the record and looks nothing up (#2864), so a deleted network's
queries can still be found.

### References and impact (A-6)

References are worked out from the whole model (`config::refs`), including a profile's
`admitted_sources` naming a client, a provider template's `safety_check_against`, and the secrets a module's
config names (#136). A test deletes every object in turn and checks that the validator's
`unknown_*` errors appear exactly where `used_by` said the object was named. The impact preview
runs the proposed write in a transaction that is rolled back, so its refusal is the real write's,
and reports the builds and edges it sets in motion, the profiles and clients it reaches, and the
devices seen with those profiles in the last three days (the query log's own device count,
`complete: false` when its cap cut it).

### Discovery review (A-8, A-41)

A provider's feeds keep their discovery state in `feed_state` (`discovered_at`, `reviewed_at`,
`review_action`). Pending means enabled, in no bundle and not kept; `POST
/feed-providers/{id}/discoveries/review` keeps, disables, deletes or adds up to 256 feeds to a
bundle in one request, each with its own result. Today's `feed_added` alerts stay as they are: no
new alert kind. Files a provider selects without a feed say why (`provider_cap`,
`install_limit`, `pending`) on each listing row and as a paged list; there is no `since`, because
core cannot know when a file first went without a feed.

### Which controls apply (A-10, A-12)

`GET /feed-formats` says what each format holds; `FeedStatus.applicable` says, per setting path,
whether it acts for this feed and why not; `GET /profiles/{id}/managed` listed the fields Picket
managed on the DNSSEC validator's profile (gone with that profile, #72). In the schema, `x-picket.applies_when` marks fields
that act only for some values of another (a bundle's tiering fields for block bundles) and
`x-picket.applies: restart` the settings read at start. Labels stay in the UI (`lib/terms.ts`):
presentation text in the schema would be a second source the UI cannot word consistently.

### Stored settings and staleness (A-11, A-29)

`SettingsView.stored` lists the keys stored (the rest are defaults), so a form can show "default"
and reset a key by not sending it. Heartbeat-derived chart series carry `stale_after_s`.
`FeedStatus.delay` says the population its figures cover. Percentile lines keep core's merge of
histograms: what was wrong was the label, not the arithmetic.

### Rollout (A-3)

Every entity write's `Outcome.effects` names the bundles built again and the edges whose object
changes, worked out by rendering each edge on both sides of the change with the same live inputs,
in the write's transaction. `BundleDetail.edges` is the rollout item `GET /rollout` serves (one
shape, published, applied, state, reason). There is no separate `bundles` section in
`/rollout`: `bundle-status` already serves it.

### Host resources (A-15)

Heartbeats carry host memory, CPU ticks and cgroup limits and throttling (v1 and v2; neither:
the fields are absent and the chart says unavailable) and file system totals. Core computes the
CPU share from the deltas of two readings, treating a counter that went backwards (a restart, a
reset) as a new start instead of a spike, and charts every new series, each with the scopes its
figure counts. A size is named `size` (`host_mem_size`, `disk.<location>.size`), not `total`:
the Prometheus export keeps `_total` for counters.

### A record's context and Explain at a version (A-17)

`LogDetail.context` says how the profile was chosen, the configuration and bundle heads the
record was decided with (whole ids), and whether a bundle or the profile changed since.
`GET /bundles/{id}/explain?head=` explains with a version core still keeps (`410
version_not_retained` otherwise), and every explanation says what it represents (`head` or
`current_feeds`).

### Trials (A-19, A-31)

Trial results take `device=` and say `observing_since` (from the journal) and their coverage.
`records_checked` is not served: core counts matches, not the records it looked at. `/logs` takes
`would_block=<bundle>`; `GET /logs/totals` counts by decision for the same filters. Both read
`[from, to)`, as every range is.

### Attention (A-20)

`GET /attention` groups open alerts by cause, says what waits without an alert, and lists
conditions on their way to an alert with when one opens; `GET /alerts/counts` counts with no
ceiling; `POST /alerts/resolve` resolves a selection in one transaction.

### Temporary allows from core (A-26)

`POST /edges/{id}/allows` takes a query record's id, a duration and `subdomains`. Core refuses
what the edge would refuse or revoke at its next check (not a block, a profile without
self-service bypass, over its `max_duration`): an admin's allow follows the profile's rules,
because the edge re-checks every allow against them after each activation.

- Each grant is keyed by its id (`g-` and 12 hex digits), which becomes the allow's id: the edge
  makes it once, whatever it sees again.
- Core lists a grant in the edge's config object (`granted_allows`, a runtime field like
  `revoked_allows`) until the edge reports it, in `applied.grants` (`made` or a refusal code) or
  as the allow record under the grant's id, or the grant expires or is revoked. A revoked grant
  leaves the list for good (the grant stores the revoke, so it outlives the revoke's
  temporary-allow row) and joins the revoke list, in case the edge made it meanwhile.
- Deleting an edge deletes its grants, as it does its waiting requests.
- At most 64 grants wait per edge; a new one past that is `409 too_many_grants`.
- An edge's refusal (`limit`, `max_active`, `bypass_off`, `unknown_device`, `invalid`) is a state
  of its own (`refused`), never mistaken for "still waiting". Asking again for a record with a
  live grant answers that grant.
- `GET /allow-grants` lists them; `/temp-allows` keeps listing only what an edge holds, so a row
  there is always in force or was.

### Decoded messages (A-30)

Evidence copies, evidence answers and a record's reply carry the message decoded (header,
question, records as text, at most 256 a section). Evidence answers are captured upstream
answers; a record's reply keeps its `source`, so a rebuilt reply is never shown as captured. A
PCAP export is not made: it would present a network exchange core never saw.

### Safety findings and checks (A-40, A-42)

`GET /bundles/{id}/safety-findings` takes `feed=` and `kind=` and counts by kind. A build's warning check
and a re-check record per pair of block bundle and reference bundle how the check ended (checked
with the names the reference held, or skipped as too large with what passed which limit), and
`BundleDetail.safety_checks` serves each pair the configuration makes, pending while a re-check is
recorded, the block bundle builds, or the pair was never checked. "No findings" then reads
together with "checked".

### Smaller needs

`IdentityInfo.started_at`, an edge's `offline_since` and `alert_after_s` (A-51); one evidence copy
and one DNSSEC result by id, and `AlertDetail.history_dropped` (A-61); `/config-changes?entity&
entity_id` (A-32; a range clips to `retention.short_term` like every ranged read); a lookup provider's limits and running instances, with the calls each edge has
in flight (`lookups.inflight`) (A-27; no per-instance rate: the chart has it); `409 would_downgrade` for an update that would downgrade an edge (#184).

## Consequences

- The UI drops its derived copies (rollout assembly, device protection, scope combination,
  thresholds from core's source) and words core's answers.
- The edge protocol gained two optional fields (`q.selected`, `granted_allows` with
  `applied.grants`); each side ignores what the other does not send.
- Not served here: A-5 (needs a record on name sources), A-16, A-18, A-21 to A-25, A-33.
