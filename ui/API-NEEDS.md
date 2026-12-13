# API needs of the redesigned UI

What the design in `ui/DESIGN.md` needs from picket-core that `ui/src/api/openapi.json` (the
document at `a36cd56`) and `apps/picket-core/src/web/` do not provide. Backend streams build from
this list. Each item gives the issue, the shape wanted, the semantics that matter, and what the UI
does until it exists.

Conventions used below:

- Paths are under `/api/ui/v1`. Names follow the *current* field names; where
  `docs/decisions/0002-product-terminology.md` §6 proposes a rename (R-numbers), the rename wins
  if it lands first.
- **P0** blocks an acceptance journey of the redesign. **P1** is needed by an area page; the page
  ships with the stated fallback until then. **P2** can follow.
- Every new list is paged with `cursor`/`limit` as today. Every new time-scoped read takes the
  range of A-1. Every count that can be cut by a limit says so (`complete: false` and why): the UI
  never presents a capped number as a total.
- "State, not absence": where a value can be unknown, the field is an object with a `state`
  (`ok | pending | stale | partial | unavailable | not_retained | not_configured`) rather than a
  nullable number. The UI words each state differently (DESIGN §6.6).

## Summary

Decision record 0070 says what core serves of each need and where it differs. "Served and used"
means the UI reads core's answer; "Served (core)" means core answers and the UI still shows its
fallback, which later streams can replace.

| ID | Need | Issues | Pri | Fallback today |
|---|---|---|---|---|
| A-1 | Explicit time range on every time-scoped read, with coverage | #123, #130 | P0 | **Served** (core, see A-1); the UI still uses its fallback: presets only; absolute ranges work on `/logs` alone and the UI says so |
| A-2 | Chart boundaries: alert boundaries, limits, targets | #123, #127, #130 | P0 | **Served** (core, see A-2); the UI still uses its fallback: reference lines only where the UI already knows the value |
| A-3 | Rollout status: published vs applied, per edge and per bundle | #119, #129, #177, #130 | P0 | **Served and used** (rollout items in `EdgeStatusView.rollout`, `BundleDetail.edges`, `GET /rollout`; `Outcome.effects` names the edges a save changes) |
| A-4 | Effective protection of a device, with the reason | #123, #129 | P0 | **Served and used** (`GET /devices/{key}/protection`, `Device.configured`, `GET /profiles/{id}/reach`; the record's `selected` way) |
| A-5 | Discovered device names with source and freshness | #123 | P2 | Address and MAC only (decision record needed) |
| A-6 | References ("used by") and change-impact preview | #123, #129, #136 | P1 | **Served** (core, see A-6); the UI still uses its fallback: computed in the UI from entity lists (misses module-config references other than a `dns` lookup provider's upstream group, which it reads) |
| A-7 | Held/rejected feed update: state, reason, next step, actions, `held_since` | #126 | P0 | **Served and used** (`FeedStatus.pending_update`, Accept and Discard, `RunRow.resolution`) |
| A-8 | Provider discovery review with durable per-feed state | #123 | P1 | **Served** (core, see A-8); the UI still uses its fallback: what waits is read from the configuration (on, in no bundle); alerts only date it; a bulk decision is one bundle save or one provider save |
| A-9 | Alert-kind catalogue: label, area, delay applicability, boundary, resolution, evidence; `Alert.area` | #127, #132 | P0 | **Served and used** (`GET /alert-kinds`, `Alert.area`, `GET /alerts?area=`, see A-9); the UI keeps the labels only |
| A-10 | Which controls apply per feed format, bundle purpose, profile kind | #123 | P1 | **Served** (core, see A-10); the UI still uses its fallback: UI-side rules for the known cases |
| A-11 | Effective values with provenance, sparse overrides, reset | #138, #123 | P1 | **Served and used for lookup providers, upstreams, groups, feed providers, feeds, profiles and edge settings** (#12, #70, #71: `…/{id}/resolved`, the draft endpoints, sparse saves, see A-11); settings by `SettingsView.stored`; listeners and bundles still use the fallback: schema default shown as "Default" |
| A-12 | Presentation metadata in the schema | #132 | P1 | **Served** (core, see A-12); the UI still uses its fallback: `lib/terms.ts` |
| A-13 | Edge interface inventory and listener validation per edge | #125 | P1 | **Served and used** (`EdgeStatusView.interfaces` on the edge page and in the pickers, `POST /listener-checks` for a draft, `EdgeStatusView.listeners[].fit` for a saved listener, see A-13); "opened" after a save is still from the applied configuration and failure reports |
| A-14 | Feed-provider activity over time | #123, #130 | P1 | **Served** (core, see A-14); the UI still uses its fallback: checks per hour drawn from the check rows read so far, saying how far back they reach; no updates or states |
| A-15 | Host resource attribution series | #130 | P2 | **Served and used** (host memory, CPU, cgroup and disk series on the edge page and System) |
| A-16 | Query preview ("how would this be handled") | #183 | P1 | Check a name composes Bundle Explain per bundle of the profile in the edge's order (with the client entry, its tags and an optional source address; lookup scopes by bundle and query type), as a statement about today's lists, never as a decision |
| A-17 | Investigation context on a query record; Explain at a named version | #123, #183 | P1 | **Served** (core, see A-17); the UI still uses its fallback: record compares its recorded versions with each bundle's head and build time, reads the newest journal rows for the profile, and chooses the profile from the client list as the edge does (without the listener endpoint, which a record does not name); Explain is "now" only |
| A-18 | Timing trace and cache provenance on a query record | #124 | P1 | Total, filter, upstream and lookup durations as text |
| A-19 | Trial result completeness, coverage, `observing_since`, device filter | #128 | P1 | **Served** (core, see A-19); the UI still uses its fallback: thresholds copied from core's source; start time from the change journal's newest rows |
| A-20 | Attention summary and exact alert counts | #123, #130 | P0 | **Served and used** (`GET /attention`: exact counts and conditions on their way to an alert) |
| A-21 | Session endpoints and expiry signalling | #142 | Built (F1) | — |
| A-22 | Queues registry | #121 | P2 | System → Queues |
| A-23 | Application logs, operation outcomes, component status | #130 | P1 | None |
| A-24 | Secrets: used-by, create at point of use | #122, #136 | P1 | Name list; created at the point of use; used-by counted in the UI |
| A-25 | Staged import/backup operations and dataset identity | #143 | P2 | Live restore page |
| A-26 | Create a temporary allow from core | #123 | P1 | **Served** (core, see A-26); the UI still uses its fallback: only revoke; the record and the Temporary allows page say where allows are made |
| A-27 | Effective lookup scope per profile attachment; limit scope | #132, #123 | P2 | **Served** (core, see A-27); the UI still uses its fallback: the UI computes scope; limits labelled by rule |
| A-28 | Device list filters, paging, range | #123, #129 | P2 | **Served**; used for who gets which profile (`Device.configured`); the list is still read whole and filtered in the browser |
| A-29 | Honest statistics: delay coverage, convergence, percentiles | #130 | P2 | **Served**; the feed delay says its population (`FeedStatus.delay`); `stale_after_s` is not read yet |
| A-30 | Decoded DNS messages in alert evidence | #123 | P2 | **Served** (core, see A-30); the UI still uses its fallback: records text and raw wire download |
| A-31 | Query log filter: would have been blocked by a bundle on trial; totals by decision | #128, #123 | P1 | **Served** (core, see A-31); the UI still uses its fallback: links open all queries of the name or device, and say so; the list's count is "at least" what was read |
| A-32 | Change journal by object | #123, #128 | P2 | **Served and used** (`/config-changes?entity=&entity_id=`) |
| A-33 | The new LAN CA root in the answer that makes it | #123, #160 | P1 | The page fetches `/lanca/ca.pem` right after the answer, on the connection it still has, and says when that fails |
| A-40 | Safety findings by feed and by kind, with counts | #123, #129 | P2 | **Served and used** for kinds (`counts`, `kind=`); `feed=` is not used yet: a feed's page links to its bundles' findings |
| A-41 | Files a provider selects that got no feed: the whole list, with the reason | #123 | P1 | **Served** (core, see A-41); the UI still uses its fallback: the first names core keeps with two alerts, shown as "the first N of M" |
| A-42 | Whether a safety check ran: skipped reference bundles and pending re-checks | #123, #129 | P1 | **Served and used** (`BundleDetail.safety_checks`: each pair checked, not compared or waiting) |
| A-50 | `PUT /settings` precondition: the base the form was edited from, `409` when it moved | #138, #123, #127 | P1 | **Served** and used (`SettingsView.version`, `PUT /settings?base_version=`, see A-50) |
| A-51 | When core started, and since when each edge counts as offline | #127, #130 | P2 | **Served and used** (`IdentityInfo.started_at`, an edge's `offline_since` and `alert_after_s`) |
| A-52 | Alerts whose answers no query record holds: "evidence not retained", and the `log_checks` series | #186 | P1 | **Served and used** (alert details `evidence_retained`, `unrecorded_answers`; series `log_checks`, see A-52) |
| A-60 | `/logs?device=` matches the device key, as its description says | #123 | P1 | **Served** and used (`device=` takes the key `/devices` lists, see A-60) |
| A-61 | Read one evidence copy and one DNSSEC result by id; say when an alert's history was cut | #123 | P2 | **Served** (core, see A-61); the UI still uses its fallback: the copy or result is found among the pages read, or the sheet says it is not among those loaded; a gap in the history is marked only when the page holds core's 1,000 rows |

---

## A-1 Explicit time range on every time-scoped read — P0

**Issues:** #123 (shared time-range comment), #130 §4.

**Today:** `/metrics`, `/top`, `/query-summary`, `/trial-results` take `window=1h|6h|24h|72h`
ending "now", resolved per request. Only `/logs` takes `from`/`to`.

**Wanted**

1. `from` and `to` (RFC 3339 instants with offset; half-open `[from, to)`) on: `/metrics`, `/top`,
   `/query-summary`, `/trial-results`, `/alerts` (alerts whose `[first_seen, last_seen]` overlaps),
   `/temp-allows`, `/dnssec/results`, `/feeds/{id}/runs`, `/feed-providers/{id}/checks`,
   `/config-changes`, and the new reads of A-14 and A-23. `window` stays for existing callers;
   sending both is `400`.
2. Every such answer carries the range core actually used:

   ```json
   "range": {
     "from": "2026-11-29T06:36:52Z", "to": "2026-11-29T06:41:10Z",
     "step_s": 10,
     "retained_from": "2026-11-26T09:00:00Z",
     "clipped": false,
     "complete": true
   }
   ```

   - `retained_from`: the oldest instant this source still holds. `clipped: true` when `from` was
     older and core answered from `retained_from`; a range wholly before it is
     `422 {code: "range_not_retained", retained_from}`.
   - `step_s`: the bucket core chose. Core bounds the number of buckets (about 300) and never
     returns a step finer than the sample interval (30 s for edge heartbeat series), so a
     second-precision selection does not suggest per-second samples. Buckets with no sample are
     `null`, as today.
   - `complete: false` with `incomplete_reason` when a limit cut the result (the 10,000-series
     chart cap, #130).
3. `GET /coverage` → what each store holds now, for the picker and for "logs and metrics cover
   different spans" notes:

   ```json
   { "query_logs": {"retained_from": "…", "retention_s": 259200},
     "metrics":    {"retained_from": "…", "retention_s": 2592000, "sample_s": 30},
     "alerts":     {"retained_from": "…"},
     "app_logs":   {"retained_from": "…"} }
   ```

**Semantics:** one resolved interval must give the same totals from `/top`, `/query-summary` and
`/logs`; counts are by event time. Relative ranges are resolved by the *UI* once per refresh and
sent as `from`/`to`, so all panels of a page share one "now".

**Until then:** the shared picker offers absolute ranges only where the page's reads accept them
(the query log); elsewhere it shows presets and says "this page supports preset windows only".

**System area, until then:** Overview and Status offer the preset windows only and say so in the
range bar; their charts and the three top lists share the window, not one resolved interval, so
the lists and the totals can differ by the seconds between their reads.

**Served** (`apps/picket-core/src/web/range.rs`, decision record 0070): `from` and `to` (RFC 3339,
half-open) on `/metrics`, `/top`, `/query-summary`, `/trial-results`, `/alerts` (alerts whose first
to last seen overlaps it), `/temp-allows`, `/dnssec/results`, `/feeds/{id}/runs`,
`/feed-providers/{id}/checks`, `/feed-providers/{id}/activity`, `/config-changes`, `/devices` and
the device protection and profile reach reads. Sending `window` as well is `400`. Each answer has
`range` (`from`, `to`, `step_s`, `retained_from`, `clipped`, `complete`, `incomplete_reason`); a
paged read with a range answers the page plus `range`. A range wholly before a store's data is
`422 range_not_retained` with `retained_from` in the error's new `details`. Charts take any span
in about 300 steps, never finer than the 30 s samples. `GET /coverage` says per store (metrics by
tier, query log, alerts, DNSSEC results) from when it holds data. Differences: `window` stays for the presets (the same answer, `range` included), and the
range is per read, not a session setting.

## A-2 Chart boundaries — P0

**Issues:** #123 (graph comment), #127, #130 §3. Stream 1D already plans "alert-boundary
metadata"; this is the shape the UI wants.

`Chart` (the `/metrics` answer) gains `boundaries`, scoped to the requested series and edge:

```json
"boundaries": [
  { "series": "edge_mem_available",
    "kind": "alert_boundary",            // "alert_boundary" | "limit" | "target"
    "label": "Low memory alert",
    "direction": "below",                // the unhealthy side
    "value": 67108864, "unit": "bytes",
    "edge": "e-cacc845b",                // null: same for every edge shown
    "alert_kind": "edge_memory_low",     // alert_boundary only
    "delay_s": 300,                      // must hold this long before the alert is raised
    "recovers": {"direction": "above", "value": 83886080},   // hysteresis, if any
    "evaluated_over_s": 60,              // the alert's own window, when it differs from the buckets
    "source": "settings.alerts…",        // where the value is configured, for the "change" link
    "as_of": "current" }                 // boundaries are today's configuration, not historical
]
```

- `limit` is a configured or physical capacity (firewall set size, bundle memory budget, disk
  size, evidence cap). `target` is reserved for user-defined goals (decision pending; none now).
- Core derives these from the same definitions that evaluate conditions. No boundary for a series
  means "no meaningful boundary", and the UI draws none.
- A crossing on the chart is not an alert: the UI links `alert_kind` to actual open alerts.

**Until then:** the UI keeps the two reference lines it already computes (UniFi memory limit,
evidence cap) through the same component, marked "from current settings".

**System area, until then:** Status draws one boundary, the evidence storage limit
(`alerts.evidence_total_mib` from the current settings), with the latest value against it. For
the disk it draws none: the level `core_disk_low` fires at is not served, and the UI copies no
constant from core's source. The chart says "the level it alerts at is not served by core yet"
and shows whether the alert is open and its delay instead. The same holds for memory and the
queues: no line without a served value.

**Served** (`apps/picket-core/src/metrics`): every `/metrics` answer carries `boundaries`: alert
levels from the kind catalogue (with delay, hysteresis and where the value comes from) and limits
(the firewall set's size, disk and memory totals) from the edge's last report or core's own
host. Targets are not served: core has none of its own to state.

## A-3 Rollout status — P0

**Issues:** #119, #129, #177, #130 (convergence comment), #123 (information-hierarchy comment).

The status chain Saved → Built → Published → Applied needs, per edge, what core serves and what
the edge reports running. Today `BundleDetail.edges` is "the head each edge's current config
names" (published), and what is applied is inside the untyped `EdgeStatusView.versions`/`have`.

1. `GET /rollout` (one read for Overview and every status chain):

   ```json
   { "edges": [
       { "edge": "e-1", "name": "garage", "online": false, "last_seen": "…",
         "config":  { "published": "c-91", "published_at": "…",
                      "applied": "c-88", "applied_at": "…",
                      "state": "pending",          // applied | pending | failed | unconfirmed
                      "pending_since": "…", "reason": "offline" },
         "bundles": [ { "bundle": "block-common",
                        "published": "h-7f3a", "published_at": "…",
                        "applied": "h-71c0", "applied_at": "…",
                        "state": "pending", "reason": "offline" } ] } ],
     "bundles": [ { "bundle": "block-common", "built": "h-7f3a", "built_at": "…",
                    "build": "ok", "feed_runs": {"hagezi-pro": 412},
                    "stale_feeds": ["hagezi-pro"] } ] }   // accepted updates not yet built in
   ```

   - `state: "unconfirmed"`: the edge has not reported since publication (never "failed" by
     inference). `failed` carries `reason` and the activation error (#119).
   - `reason`: `offline | activating | waiting_for_download | over_budget | rejected | unknown`.
2. `BundleDetail.edges` becomes `{edge: {published, applied, state, reason, applied_at}}`.
3. Every config write's `Outcome` gains `effects`: `{ "builds": ["block-common"], "edges":
   ["e-1","e-2"], "none": false }` — what must now happen for the change to take effect, so the
   UI can show the chain for *this* change and stop when it is done.
4. `NamedVersion` gains `state: active | pending` and separate `completed_lag_s` /
   `pending_age_s` (#130: a plateau must not read as "still behind").

**Until then:** the chain is assembled in `ui/src/features/rollout/` from `bundle-status`,
`BundleDetail.edges` and each edge's status (`EdgeStatusView.named`: one read per edge);
"Applied" is shown as "Not confirmed" wherever core does not name the head for an edge.

Without `effects` (item 3) the UI cannot know which edges a configuration change concerns. It
takes the configuration core named for each edge before the save as the baseline and counts an
edge once core names another one. A change that concerns no edge, or that core has not
published, therefore cannot be told apart: after 45 s the UI says "Core published no new
configuration to this edge after the save. Either the change does not concern this edge, or
core has not published it", and it stops asking after 2 minutes. With `effects.none` or
`effects.edges` the chain can say "nothing to deliver" or end exactly when the named edges
applied it.

**Served** (`apps/picket-core/src/edges/rollout.rs`, `config::effects`): every entity write's
`Outcome.effects` names the bundles built again and the edges whose configuration object
changes, worked out in the write's transaction by rendering each edge on both sides of the change
with the same live inputs. `BundleDetail.edges` is the rollout item `GET /rollout` serves
(published, applied, state, reason). Difference: no `bundles` section in `/rollout`;
`GET /bundle-status` already serves it.

## A-4 Effective protection of a device — P0

**Issues:** #123, #129.

`GET /devices/{key}/protection` (key URL-encoded; also embedded as `protection` in `Device`):

```json
{ "device": "aa:bb:cc:dd:ee:ff",
  "client": "kids-tablet",                       // the client naming it, if any
  "configured": { "profile": "kids", "reason": "client",        // client | default | none
                  "client": "kids-tablet" },
  "observed": [                                   // from the query log, newest first
    { "profile": "kids", "reason": "client", "edge": "e-1", "listener": "lan",
      "queries": 1840, "last_seen": "…" },
    { "profile": "guest", "reason": "listener_endpoint", "edge": "e-1",
      "listener": "doh-guest", "queries": 12, "last_seen": "…" } ],
  "range": { … } }
```

- `reason` is how the edge selected the profile for those requests:
  `listener_endpoint` (DoH path / DoT name), `client`, `default`. This needs the edge to report
  the selection reason on `q` records (one small enum) — protocol change, both sides.
- `configured` is what the current configuration would select for a plain request; `observed`
  is what happened, and is not relabelled with today's assignments (#129).

**Until then:** the UI derives `configured` from the clients list and `settings.default_profile`
and shows the distinct `profile` values of the device's recent records as "observed", without a
reason, and says the reason is not recorded.

The profile pages need the reverse read, `GET /profiles/{id}/reach` (or `reason` as a filter on
`/devices`): the devices that got the profile, by reason, in a range. Until then "who gets this
profile", the impact of a protection change and the Enforce confirmation count the devices the
client list and the default give it, and say that devices choosing it by its DoH URL or DoT name
are not counted (`features/profiles/impact.tsx`). This is the gap that keeps journey 5's "exact
affected devices" from being exact.

**Served** (`apps/picket-core/src/logs/protection.rs`; edge `profile` selection): each `q` record
carries `selected` (`listener_endpoint`, `client_mac`, `client_range`, `default`), optional end
to end (an older edge or log partition reads as none). `GET /devices/{key}/protection` answers
`configured` (the profile a plain request gets now, `reason`, `client`) and `observed` (the
profiles the device's records name in the range, each with `selected`, edge, listener, count and
last seen), `complete` and `range`. `GET /profiles/{id}/reach` is the reverse: devices by way,
`by_reason`, `devices_total`, the clients that name it and whether it is the default. Difference:
the configured answer cannot know a listener endpoint a device will use, so it says which one
applies only through what the records show.

## A-5 Discovered device names — P2

**Issue:** #123 (device identification comment). Needs a decision record on sources first
(DHCP leases on the edge, reverse lookups against the local resolver, mDNS).

`Device.names: [{name, source: "client"|"dhcp"|"ptr"|"mdns", edge, seen_at}]`, replacing the
always-null `ptr`/`dhcp_name`. The UI shows the best name with a paired badge `Name source |
DHCP` and its age.

## A-6 References and change impact — P1

**Issues:** #123, #129, #136.

1. `GET /references?kind=bundle&id=block-common` →
   `{ "used_by": [{kind, id, name, field, role}], "uses": [...], "complete": true }`, covering
   references inside module config, provider templates and attachments (#136). `role` is how it
   is used (`block`, `allow`, `trial`, `safety_check`, `lookup_scope`, `upstream_group`, …).
2. `POST /config/impact` with a proposed write `{kind, id, op: "put"|"delete", body}` → no
   change made:

   ```json
   { "issues": [], "affected": {
       "profiles": ["kids","default"], "clients": ["kids-tablet"],
       "devices_seen": {"count": 14, "window_s": 259200, "complete": true},
       "edges": ["e-1","e-2"], "builds": ["block-common"] },
     "notes": ["Profile kids is also selected by listener doh-kids"] }
   ```

**Until then:** `ui/src/features/impact/` computes profiles/clients/devices from the entity lists
and `/devices`; it cannot see module-config references and says "references inside provider
settings are not checked".

Trust stores (#11) do too (`features/trust-stores/usage.ts`): the upstreams, feed providers, lookup
providers and HTTPS proxies whose `trust_store` names the store; core's references list the same
(role `trust`), refuse the delete while any does (409, naming them), and the page names them first.

For UniFi assignments, `GET /unifi/profile-usage` lists the edges and bindings that
use a shared profile. `POST /unifi/preview` reports affected clients and infrastructure
before saving. Pass the inventory row’s `generation` and `site` to previews,
binding saves and controller writes. A stale form must reload the inventory and
ask the operator to review the new object before saving. Membership changes
apply to the whole site. `GET /unifi/writes`
reports verification and per-edge activation separately. The UI uses Core’s decisions
for ordinary DNS and named profiles. A retained query carries its own decision.

The Lists pages work out "used by" the same way (`features/lists/delete.tsx`,
`features/bundles/delivery.tsx`): the bundles a feed is in, the profiles that block with, allow
with, try or scope a lookup by a bundle, the profiles that ask a lookup provider or alert on its
verdicts, and a provider's feeds. Where core would refuse a delete (a bundle or a lookup provider
a profile names, a provider that has feeds) the page names what to change first instead of
offering it. A provider's settings save that would stop selecting feeds is learnt from core's
`409` and asked about then, since only core knows which files a pattern matches; an impact
preview (2) would say it before the save.

Deleting a profile: core refuses the delete while a client entry or `settings.default_profile`
names it (the change would add `unknown_profile` errors). The profile page works that out from the
client list and the settings and lists what to change first, instead of offering a delete that
fails; `used_by` would make that list core's own and complete.

**Served** (`apps/picket-core/src/config/refs.rs`, `config::impact`): `GET /references?kind&id`
answers `used_by` and `uses` (kind, id, name, field, role, `exists`), worked out from the whole
model, module configs and secrets included; a test deletes each object in turn and checks the
validator's errors appear exactly where `used_by` said. `POST /config/impact` runs the proposed
write in a transaction it rolls back and answers the real write's refusal or what it sets in
motion: builds, edges, profiles and clients reached, and devices seen with those profiles in the
last three days (`complete: false` when the query log's cap cut it). Difference: a separate read,
not a `used_by` field on each entity view, so a form that writes back what it read never sends
derived fields.

**Shared upstream groups (#11, decision record 0220):** core's resolver (`settings.resolver:
{"group"}`), the cross-check (`settings.crosscheck.group`) and a `dns` lookup provider's verdict
servers (`config.servers: {"group"}`) name upstream groups, and core's references report them
(roles `core_resolver`, `crosscheck`, `verdict_servers`). The UI still works "used by" out
itself (`features/network/references.ts` `groupUsers`): an upstream group's page and the
Upstreams page list those three beside the profiles and forward zones, from the settings and the
lookup providers it reads, and a group's delete is not offered while any of them names it. The
group's page also warns before a save that core's resolver or the cross-check would refuse a
plain upstream or more than 8, and a lookup provider more than 8 (core refuses the group's save
then: the model must still validate). The cross-check's independence from the forwarding
upstreams (operator, IP, registrable TLS domain, not one of them) is checked in Settings for the
operator and the IP; the registrable domain needs the public suffix list and is left to core's
refusal.

## A-7 Held and rejected feed updates — P0

**Issue:** #126.

1. `FeedStatus.pending_update` (replaces the bare `held_run`):

   ```json
   { "run": 412, "status": "held",                 // held | rejected
     "gate": "max_change_ratio",
     "summary": "Would remove 61% of DNS entries (limit 30%)",
     "observed": {"removed": 183000, "previous": 300000, "ratio": 0.61},
     "limit": {"ratio": 0.3},
     "since": "…",
     "in_use": {"run": 398, "accepted_at": "…", "total": {…}},   // content still active
     "next": { "kind": "confirm_on_download",      // confirm_on_download | none
               "at": "…", "expires_at": "…",
               "explanation": "Accepted if the next download gives the same content" },
     "actions": ["accept", "discard", "check_now"] }
   ```

2. `POST /feeds/{id}/runs/{run}/accept` body `{ "blob": "<hash reviewed>" }` → accepts exactly
   the reviewed update; `409 {code: "superseded", run}` when a newer download replaced it;
   `422` when the gate is not overridable (parse errors). `POST …/discard` drops it.
3. Run history rows carry `resolved_by: {run, how: "confirmed"|"accepted_by_admin"|"expired"|
   "superseded"|"discarded"}` so a held row shows its outcome.
4. The `feed_held` alert's `details` carries the same `pending_update` object.

Whether to support admin accept at all is #126's decision; if not, `actions` omits it and the UI
shows only the automatic path.

What the shape must say, from how core behaves (`feeds/gates.rs`, `feeds/check.rs`):

- **`held_since`**: the clock a held update waits on is `feed_state.held_since`, which
  `FeedStatus` does not carry. It is not the run's `downloaded_at` (a newer download that differs
  too much restarts it) and not `confirmed_at` (every check that finds the content unchanged
  rewrites that). `pending_update.since` must be this clock, and `next.at` the earliest time a
  check can confirm (`held_since + update_gates.confirm_after`).
- `next` covers both ways a held update is judged again: a check that finds the same content at
  the source once `confirm_after` has passed (a check that compares only the start of the file
  does not count), and a newer download that differs from the held one by no more than the change
  limit, after that time. `next.kind` therefore needs more than `confirm_on_download`.
- Being judged again skips only the change limit: the other gates can still reject the update.
  The explanation must not promise acceptance.
- A held update that is accepted, or judged again after its gates change, is stored under a new
  id with `source_run` naming the old one, so a `feed_held` alert's `details.run` and any link
  go stale. `resolved_by` (3) should be reachable from the old id: `GET /feeds/{id}/runs/{old}`
  answering with where it went, rather than `404`.
- Changing the gates queues a job that judges the newest held or rejected update again
  (`maybe_regate`); the status should say that it is queued or running and how it ended.
- `superseded`, `import_stale` and `import_dropped` are outcomes no gate judged; `gate` should
  not name them, or the catalogue (A-9) should say which values are gates.

**Until then:** `features/feeds/updates.tsx` words a held update from its `gate` and the feed's
`update_gates` settings: why it waits (core's own reason text), that the feed keeps what it had, the
two ways it is judged again with "about" the confirmation time and no clock time, that it can
still be rejected, and the one action there is (change the update gates, after which core judges
it again as a job the page follows). A rejected update says it is not tried again by itself. An
update number that no longer exists is looked up through `source_run` among the updates read; one
that is not found is said to be gone. "Downloaded" and "last seen unchanged" are shown; no
"accepted at" is claimed. Accept and discard are not offered.

**Served** (`apps/picket-core/src/feeds`, decision record 0070, #126): `FeedStatus.pending_update`
replaces `held_run`: the run, its gate and reason, the changes per rule type against the content
in use with the change limit, `since` (`feed_state.held_since`), when and how it is judged again (`next`), the
actions there are and whether one is queued. The `feed_held` alert's details carry the same
object. `POST /feeds/{id}/runs/{run}/accept` (body: the run's `blob`) applies exactly the content
reviewed as a job without the change-ratio gate, every other gate still judging it; the same
request again answers `200` with the job's state or outcome. `POST .../discard` ends the wait.
The run history says how each wait ended (`resolution: {how, by, run, gate, at}`). Difference: a
rejected update cannot be forced (`422 not_overridable`): a rejection is a property of the
content, not a threshold an admin trades.

## A-8 Provider discovery review — P1

**Issue:** #123 (discovery comment).

- `GET /feed-providers/{id}/discoveries` →
  `{ "pending": [{feed, file, name, discovered_at, reopened: bool}], "skipped": [{file, reason:
  "over_cap"}], "cap": 50, "reviewed": 37 }`. State is stored per feed, not derived from alert
  rows.
- `POST /feed-providers/{id}/discoveries/review` body `{feeds: [...], action: "keep" |
  "disable" | "delete" | {"add_to_bundle": "block-common"}}` (atomic per feed, result per feed).
- One alert per provider (`feed_provider_discoveries`, count = pending + skipped) instead of one
  `feed_added` per feed; it stays open while anything is pending or skipped.

**Until then:** the review does not depend on alert rows. Core resolves a `feed_added` alert when
its feed joins a bundle, is turned off or is deleted (`feeds/select.rs`), so what waits is exactly
the provider's feeds that are on and in no bundle, and `features/feed-providers/data.ts` reads
that from the feed and bundle lists; the alert, when there is one, only says since when. A
decision about several feeds is one write wherever core has one: "Add to a bundle" is one save
of the bundle, "Delete" is one save of the provider that adds each file to `exclude`, with
`delete_unselected=true`, after a preview that names the feeds and says how many of the 256
`exclude` entries are used. The preview lists what core would delete: the save is first sent
without the flag, and the feeds are read out of the 409's message ("this edit stops selecting
feeds a, b; …", `unselectedIn`), which is the only place core names them; they belong in the
error as data (`details.feeds`), or in a dry run of the save. "Turn off" is one save per feed,
and the outcome names any that failed. `GET /feed-providers-review` is used for the sidebar's count only. Skipped files: A-41.

**Served** (`apps/picket-core/src/feeds/discovery.rs`): a provider's feeds keep `discovered_at`,
`reviewed_at` and `review_action` in core.db. `GET /feed-providers/{id}/discoveries` lists the
feeds waiting for a decision (enabled, in no bundle, not kept) with the bundles they could join;
`POST /feed-providers/{id}/discoveries/review` keeps, disables, deletes or adds to a bundle up to
256 feeds in one request, each with its own result. Difference: no new alert kind; `feed_added`
stays as it is.

## A-9 Alert-kind catalogue — P0

**Issues:** #127, #132. One list in core; the UI keeps none.

`GET /alert-kinds` →

```json
[ { "kind": "edge_offline", "title": "Edge offline",
    "description": "An edge has not been in contact with core.",
    "area": "health",                 // traffic | lists | health  (terminology record §3)
    "type": "operational", "default_severity": "warning",
    "delay": { "applicable": true, "default_s": 300, "effective_s": 300, "overridden": false,
               "min_s": 0, "max_s": 604800 },
    "boundary": null },
  { "kind": "edge_firmware_unsupported", …,
    "delay": { "applicable": false, "reason": "Raised at once from the edge's report" } } ]
```

- `PUT /settings` refuses a delay for a kind with `applicable: false` (#127 comment: accepted
  but ineffective today), or core makes it effective; either way the catalogue tells the truth.
- `Alert` gains `area`.
- `delay.effective_s = 0` means "alert immediately", never "disabled".

**Served** (#127, `apps/picket-core/src/alerts/kinds.rs`). `GET /alert-kinds` (operation
`listAlertKinds`) answers an array (answered whole, not paged) of every kind core raises (no other table
of kinds is left in core). Each item: `kind`, `title`, `description`, `area` (`traffic | lists |
health`; `health` is the System health tab, the values of the UI's `AlertArea`), `type`
(`security | operational`), `delay`, `boundary`, `resolves`, `from_query_records`,
`keeps_evidence`. The areas agree with the map the UI held (`ALERT_KIND_AREA`, now removed) for
all 58 kinds it listed; #160's `lanca_listener_other_root` is `health`.

- `delay`: `{applicable, default_s, effective_s, overridden, min_s, max_s, measures, reason}`.
  With `applicable: true` (25 kinds, #160's `lanca_listener_other_root` included) `default_s`,
  `effective_s` (the stored delay or the default), `overridden`, `min_s` 0, `max_s` 604800 and
  `measures` (what the delay is counted from, one sentence) are set and `reason` is null. With
  `applicable: false` the numbers are null and `reason` says why the kind is raised at once (an
  event, a finding, a build's result, a confirmation that is its own delay). `effective_s: 0`
  means "at once".
- `PUT /settings` refuses (`422`, naming the kind) a delay for a kind that takes none, an unknown
  kind, or one over 7 days.
- `boundary` (null for kinds without a numeric line): `{series, measures, direction, value, unit,
  recovers_at, source}`; `series` is the metric series to draw it on when there is one (null for
  a ratio no series carries), `direction` `above | below`, `source` `fixed | disk_size |
  settings.alerts.evidence_total_mib` (the value follows the disk's size or that setting).
  Kinds with one: `upstream_invalid_spike`, `edge_memory_low` (with `recovers_at`),
  `bundle_over_budget`, `bundle_cold_share`, `core_disk_low`, `alert_evidence_full`.
- `resolves`: `{how, condition, when}`. `how` is `condition` (core resolves the alert when the
  condition it reports stops holding: every kind with a delay, and `edge_crash_loop`,
  `edge_fw_repairs`, `edge_tls_version_refused`, `edge_firmware_unsupported`,
  `feed_limit_reached`, `alert_evidence_full`, `trust_store_certificate_expiring`,
  `trust_store_certificate_expired`), `event` (a later event resolves it: a build, an
  install, a run, a change; e.g. `bundle_build_failed`, `edge_update_failed`, `feed_stale`,
  `feed_added`, `feed_held`) or `by_hand` (only an admin: the 14 kinds `dnssec_bogus`,
  `upstream_disagrees`, `category_answered`, `category_blocked`, `edge_key_mismatch`,
  `feed_rules_dropped`, `feed_redirect_added`, `ui_auth_failures`, `edge_panic`,
  `edge_page_file_refetched`, `attribution_mismatch`, `attribution_unavailable`,
  `wire_mismatch`, `feed_rebuilt`). `condition` is the condition's name when an edge reports it (its heartbeats'
  `conditions[].kind`, the same as the alert's `details.condition`: `upstream_down`,
  `memory_low`, …, the 14 edge condition kinds), null when core watches it itself and for the
  other two. `when` says what resolves it in one sentence (null for `by_hand`). Any alert can
  still be resolved by hand, and a later raise of its key reopens it.
- `from_query_records`: raised from the query records edges send (`q` records, and `check`
  records, A-52), so what profiles log changes what it sees: `dnssec_bogus`,
  `upstream_disagrees`, `category_answered`, `category_blocked`, `attribution_mismatch`,
  `attribution_unavailable`, `wire_mismatch`, `bundle_cold_share`; and `transition_false_block`
  and `transition_false_allow`, which see every query of an activation whatever profiles log
  (`transition` records, decision record 0043). False for kinds raised from
  heartbeats, events an edge reports (activation, panic, refetch, TLS refusal, firewall
  repairs), core's own checks, builds, feeds or sign-ins.
- `keeps_evidence`: its alerts keep copies of the records they concern (`GET
  /alerts/{id}/evidence`) until deleted: `dnssec_bogus`, `upstream_disagrees`,
  `category_answered`, `category_blocked`, and `wire_mismatch` (its `examples`). A provider's
  `category_answered` alert keeps none, or only the few records a `query_log: blocked_and_problems` profile logs,
  unless a profile alerting on the provider logs every query (`details.evidence_retained:
  false`, A-52).
- `Alert.area` (every alert, its kind's area; a kind no longer in the catalogue is `health`)
  and `GET /alerts?area=traffic|lists|health`, which combines with the
  other filters and the cursor, so each tab pages its own alerts.
- Not served: `default_severity` (severity follows the raise, several kinds raise with more than
  one).

**What the UI uses of it** (`features/alerts/kinds.ts` `useKindCatalogue`, read once and again
after a settings save):

- `Alert.area` files every alert under its tab (Alerts, Overview, System status, the attention
  list); an area this version has no tab for is shown under System health. `GET /alerts?area=`
  fills the tabs of resolved or filtered alerts page by page, each page the tab's own; the open
  alerts of every tab are still one read (the attention list's, up to 20,000), which is also
  where the tab counts come from until A-20 counts by area.
- `area` per kind: the kind filter of each tab, and where a link that names a kind alone
  (`/alerts?kind=…`) lands.
- `title`: the label of a kind this version has no label for (`lib/terms.ts` `ALERT_KIND` still
  holds the labels of the kinds it knows, in the product's words).
- `keeps_evidence`: whether the alert's page asks for evidence at all; where the kind keeps none
  the page says "Evidence not retained" and why (with `from_query_records`: the records are in
  the query log; without: there was no record to copy).
- `from_query_records`: a null `edge` on such an alert means "several edges", not "none"
  (`seenOnSeveralEdges`).

**Still the UI's:** the labels (`ALERT_KIND`), and one sentence per kind of what it means
(`features/attention/attention.tsx` `alertEffect`); `features/alerts/kinds.test.ts` fails when
the API document names a kind without a label or its own sentence, or when the UI names a kind
the document does not. A kind core adds later is shown with the catalogue's title, under the
catalogue's area, with its area's sentence. Settings' alert delays use the same labels (and still
read which kinds take a delay from the settings schema, not from `delay`).

**Still needed:**

- `resolves` is served and not yet used: the list says the three ways in one sentence and
  "Resolve" answers "an alert about a condition that still holds is raised again" for every kind.
- `effect` and `next_step`: one sentence each, what it means and what to do, so the sentences
  above need not be the UI's.
- A-20's open counts **by area**: the tab counts come from reading the open alerts (up to
  20,000); past that the tabs say "at least N", and when the read failed they say the count is
  not known.
- `POST /alerts/resolve` with `{ids}` (as `DELETE /alerts` takes): resolving a selection is one
  request per alert today; the list shows its progress and says how many could not be resolved.

## A-10 Applicability of controls — P1

**Issue:** #123 (AlphaMountain comment; "relevant controls only").

- `GET /feed-formats` → `[{format, produces: ["dns","ip","browser"], policy_options:
  ["redirects","client_rules","browser_changes"]}]`, and each `FeedDef` view gains
  `applicable: {"rule_policy.browser_changes": {"applies": false, "reason": "Plain domain lists
  contain no browser rules"}, …}` computed from the feed's format *and* its provider/preset
  (a preset that drops browser rules makes the switch inapplicable).
- Bundles: schema metadata `x-picket.applies_when: {"purpose": ["block"]}` on `tier`,
  `hot_max_mib` (see A-12), so the generated form omits them elsewhere.
- Profiles: `ProfileView.managed: ["log", "firewall", …]` with a reason per path for system
  profiles such as the DNSSEC-validator profile, so managed/computed fields render read-only with
  "Managed by Picket" instead of accepting an edit core rejects.

**Until then (lists):** `features/feeds/settings.tsx` shows a manual list only the gate that
judges a save and a provider's feed all of them, and offers a kind of rule beyond a plain block
only where the feed's format can hold it and its mode keeps it; `features/bundles/settings.tsx`
shows a bundle only the settings its purpose has (where entries are kept and the memory cap for
a block bundle; none of them for a reference or lookup-scope bundle);
`features/feed-providers/` shows the Files tab and file patterns only for a module that lists
files (`lists_files`, `fixed_file` of `GET /download-modules`). These repeat core's rules for
the known cases. Served since #194 and used as served: the formats a module's feeds may take
and what a file's feed starts with (`formats`, `default_feed` of `GET /download-modules`;
`lib/feed-formats.ts`). Which rule types a format produces is still the UI's own table.

**Until then (profiles):** `features/profiles/model.ts` holds the validator's rules as core's
validation has them (`query_log` none, `firewall.add_entries` false, `admitted_sources` rendered from the
audit's sources; no bundles, trials, lookups or forward zones) and the applicability rules of an
ordinary profile (custom addresses only with a custom blocked reply, allow limits only with
self-service, firewall details only when answers open the firewall, the lookup time budget only
with a lookup asked before answering). The trial picker repeats core's `trial_in_sync_scope` rule
and the scope pickers its "no warn or cold-capable bundle" rule, each with the reason shown.

**Served** (`apps/picket-core/src/config/applies.rs`): `GET /feed-formats` says what each format
holds (rule types, policy options, format options, line format, reference only);
`FeedStatus.applicable` says per setting path whether it acts for this feed and why not;
`GET /profiles/{id}/managed` listed the fields Picket managed on the DNSSEC validator's profile
(gone with that profile, #72: no profile has fields Picket manages).
A bundle's purpose-dependent fields are marked in the schema (`x-picket.applies_when`).

## A-11 Effective values with provenance — P1

**Issue:** #138, #123 (information-hierarchy comment).

For entities that adopt inheritance (providers first): `GET /{kind}/{id}?view=resolved` →

```json
{ "stored":    { …only explicit overrides and the preset reference… },
  "effective": { …fully resolved… },
  "provenance": { "limits.rate_per_s": {"source": "preset", "preset": "quad9", "inherited": 20},
                  "timeout_ms":        {"source": "override", "inherited": 800},
                  "cache.ttl_s":       {"source": "default", "inherited": 3600},
                  "id":                {"source": "managed"} } }
```

`PUT` takes the sparse `stored` form; leaving a key out resets it. The UI's `SettingField`
(DESIGN §6.3) renders `source` and offers Reset when `override`.

**Until then:** `lib/provenance.ts` compares a value with the default core's OpenAPI document
states for its field: equal is "Default", different is "Set here" with "Default would be …", and
Reset writes the default back (profiles, edge settings). Core stores every field, so a value set
to what the default happens to be cannot be told from an unset one, and a default that changes in
a later version silently changes which settings read as "Set here". A field whose schema default
is a reference (a profile's upstream group) or that has no default gets no provenance.

**Settings, until then:** core stores one row per settings key and deletes it on `null`
(settings.rs `KEYS`; `crosscheck`, `resolver` and `alerts.delays` are one key each), but
`GET /settings` returns effective values only, so the page cannot tell a stored value that equals
the default from an unset key. It shows "Default" for both, and "Set here" with "Default would
be …" for a different value. Reset sends the key as `null`; typing the default's value sends that
value. What is needed: `SettingsView.stored: string[]` (the keys that have a row), or the A-11
shape for settings.

**Served** (`apps/picket-core/src/settings.rs`): `SettingsView.stored` lists the keys stored (the
rest are defaults), so a form can say "Default" and reset a key by not sending it. Difference: no
preset layer; there is none in core to report. **Used** (#71): the Settings page marks a stored
key, or one the draft changes, "Set here", even at its default. The cross-check is stored per
field (`crosscheck.enabled`, …); the page shows it as one setting, sends the fields that changed,
and Reset sends `{"crosscheck": null}`, which resets every field.

**Served and used for profiles and edge settings** (#71, decision record 0220,
`config::profile_live`, `config::edge_live`): `GET profiles/{id}/resolved`, `POST
profile-drafts/resolve`, `GET edges/{id}/resolved` and `POST edge-drafts/resolve` answer the same
view. A profile's identity and relationships (bundles, lookup attachments, upstream group, admitted
sources, zones) are managed; its behaviour inherits, `block_response` and `ttl` whole. An edge's
identity, platform and host fields (firewall interfaces and networks, the UniFi redirect, log
retention) are managed; its platform is the preset layer (the overlay budget). The profile form and
the edge's settings send the managed fields and the paths set here only, so an override equal to
the default stays one; a trial enforced or stopped, and a bundle added from its page, save the
profile's intent.

**Served and used for lookup providers** (#12, decision record 0220, `config::layers`,
`config::live`): `GET lookup-providers/{id}/resolved` and `POST lookup-modules/{module}/resolve` (a
draft's managed fields and overrides; changes nothing) answer `{stored, inherited, effective,
provenance, chain, preset_problem?}`, provenance by dotted leaf path (`source` `default`,
`preset` with its id, or `override` with what Reset brings back). `POST`/`PUT lookup-providers`
take the intent: the managed fields (`id`, `name`, `module`, `preset` as `{id, params}`) and the
overrides only; a field left out inherits, `null` is a value. The provider form shows `effective`
and each field's source ("Default", "From preset _title_", "Set here" with what it would be),
sends the managed fields and the paths set here only, merges a "Save mine over it" on the stored
intents, checks a save against the stored intent the draft started from, and offers Reset per
field and "Reset the connection to the preset" (a save without `config`) instead of taking a
preset's settings by hand. A new provider sends its preset by reference only, and reads what it
inherits from `POST lookup-modules/{module}/resolve`. Differences from the shape above: a separate
read, not `?view=resolved`; managed fields are left out of `provenance` (the UI knows them:
`LOOKUP_LAYERS`); and for a path set here core gives the inherited value but not the layer it
comes from, so the UI tells a preset's value from a default by the layers (a preset gives the
module's settings and the category it suggests). Settings keep the fallback until they adopt the
same view.

**Served and used for upstreams and groups** (#12, decision record 0220 "Upstreams and groups",
`config::net_live`): `GET upstreams/{id}/resolved`, `GET upstream-groups/{id}/resolved`, `POST
upstream-drafts/resolve` and `POST upstream-group-drafts/resolve` answer the same view, with
`inherited_from` on overrides; `GET upstream-presets` and `GET upstream-group-presets` list the
presets (`{id, title, params_schema}`). The upstream and group forms send the stored form (`id`,
`name`, `preset`, the overrides; for a group its own `upstreams` and the slots it `exclude`s) and
preview a preset choice through the draft endpoints. A group's view gives every member its preset
offers in `effective.preset_members` (`[{slot, id, preset, left_out, upstream}]`, the ones left out
included); the group form and the Presets page read them from the group's draft view, so no slot
convention is copied into the UI.

**Served and used for feed providers and feeds** (#70, decision record 0220 "Feed providers and
feeds", `config::feed_live`): `GET feed-providers/{id}/resolved`, `POST
download-modules/{module}/resolve`, `GET feeds/{id}/resolved` and `POST feed-drafts/resolve` answer
the same view, with `inherited_from` on overrides. A provider's `preset` is `{id}` (a bundled feed
preset of its module; no parameters), its `trigger` one leaf; a feed's `modes.dns`, `modes.ip` and
`modes.browser` are one leaf each (`Layers.leaves`). The forms send the managed fields and what is
set here; a feed draft's `format` and `provider` decide its defaults. The feed presets for Change
preset… are `GET feed-presets`, those whose provider is of the provider's module.

## A-12 Presentation metadata — P1

**Issue:** #132.

Each schema property and enum value core exports carries: `title` (the label of the terminology
record), `description` (one sentence, user wording), and
`x-picket: { "enforcing": true|false, "scope": "installation|edge|profile|…", "unit": "ms",
"applies_when": {...}, "group": "basics|advanced", "enum_labels": {"before_answer": "Before answering"} }`.
The UI reads these before `lib/terms.ts`; the CLI and extension can read the same document.

**Settings, until then:** when a setting takes effect is read from its schema description where
the description says so (`web.session_idle`, `web.session_lifetime`); for the settings core reads
only at start (`web.port`, `web.bind`, `web.tls`, `web.cert_file`, `web.key_file`,
`downloads.port`, `downloads.bind`, `downloads.http_port`, `metrics.enabled`, `metrics.port`, `metrics.bind`,
`edge_api.port`, `edge_api.bind`) the page states "takes effect when picket-core is
restarted" from a list in `features/settings/model.ts`. Wanted in the schema:
`x-picket.applies: "now" | "restart" | "new_sessions"` per settings property, so that list goes.

**Served** in part: the schema marks the settings read at start (`x-picket.applies: restart`) and
fields that act only for some values of another (`x-picket.applies_when`). Labels and help stay in
`lib/terms.ts`: presentation text in core's schema would be a second source the UI cannot word
consistently (decision record 0070).

## A-13 Edge interface inventory — P1

**Issue:** #125 (stream 1B: "report + API").

- `EdgeStatusView.interfaces`: `{ "reported_at": "…", "state": "ok"|"stale"|"never",
  "items": [{ "name": "br0", "up": true, "kind": "bridge", "mac": "…",
  "addresses": ["192.168.1.1/24", "fd00::1/64"] }] }`.
- `POST /listener-checks` with a `ListenerDef` → `{ "edges": [{ "edge": "e-1", "name": "…",
  "state": "ok"|"problem"|"unknown", "inventory": "ok"|"stale"|"unavailable"|"never",
  "problems": [{code: "interface_missing"|"bind_not_permitted"|"address_missing"|"bind_conflict",
  "detail": "…"}] }] }`; `unknown` when the edge's inventory is stale/never, or is cut short
  and doesn't list something the listener needs. (Not `/listeners/validate`: that would take
  the listener id `validate`.)
- Selecting an interface must not change bind semantics silently: the form sends the same
  `interfaces`/`bind` fields; the inventory only feeds the picker.

**Served and used** (decision record 0032). `EdgeStatusView.interfaces` is `{state: ok | stale |
unavailable | never, reported_at, since, items: [{name, index, up, carrier, kind, mac,
addresses}], truncated}`: `stale` is the last report of an edge core has not heard from for 90 s
(offline, or core restarted and has not heard from it since), `unavailable` an edge that cannot
list its interfaces now (`items` are its last read, if core kept one), `truncated` a report that
leaves some interfaces or addresses out. `features/network/inventory.ts` reads it for:

- **The pickers.** They offer the names a current or stale report lists, sorted, each with its
  link state (up, up without a carrier, down), kind and addresses per edge, under when each edge
  reported. A chosen name a current, whole report does not list is flagged; a stale report's is
  "not known", never flagged as missing, and a report cut short flags nothing. Where several
  edges are chosen a row says which current edges do not report it, and that the names apply on
  every edge. Why nothing is offered is said before anything is typed.
- **Listener IP addresses.** The chosen edges supply choices for the bind address and the IP
  addresses devices use. Each field can also take a manually entered address.
- **The edge page** (`features/network/interface-inventory.tsx`): the report itself, each
  interface's link, kind, addresses and hardware address, under how current it is (`reported_at`,
  `since`), an unavailable edge's last read, and "None reported" for addresses a report cut short.
  Beside each interface, what the configuration uses it for (the listeners on this edge that
  accept queries from it or bind one of its IP addresses, the destination firewall, the port-53
  redirect check), worked out in the UI as A-6's fallback is. The report as core sends it is on the Advanced tab, under the
  edge's own reports: core keeps it out of the stored heartbeat, so it is named there separately.

The listener form asks `POST /listener-checks` for the draft (the edited listener's `id`, its
`bind`, `interfaces` and `edges`; debounced, read like a GET) and words core's answer per edge
(`features/listeners/checks.ts`): the page compares nothing itself, so a stale report is "not
known" and not a problem, as core judges it; an edge that has only some of the names chosen is
partly covered, not broken. After a save the page says what the edge reports (opened, failed with
its reason, refused) and, beside it, core's check of the saved listener
(`EdgeStatusView.listeners[].fit`, read only while its `bind` is the one the page holds, and its
missing names only those the listener still names): an interface or address the edge lacks, or
why that is not known where the listener needs the report.

Core sends no event when an edge stops counting as current, so the edge page and the listener
form read the status again then. A draft's check is read again when a session of one of its edges
starts or ends (`api/events.ts`) and when a chosen edge's report changes within a session (a
heartbeat carries it); a heartbeat with the same report asks nothing.

**Edge settings.** The overview and settings form send the names used by `firewall.interfaces`
and `unifi.redirect.interfaces` to `POST /edges/{id}/interface-checks`. Core returns the
inventory state and a result per requested name. A current report can confirm a name even if
truncated. Only a current, complete report can establish that a name is missing. This check is
advisory and applies to the selected edge's own settings.

**Still wanted: when an unavailable report was last read.** With `state: "unavailable"`,
`reported_at` is when core last heard from the edge and `since` is the only time tied to the rows
core kept, so the page can say the interfaces are "as they had been since …" but not when the
list itself was last true. A field for the last successful read would let it.

Two ids are reserved for the API's own paths (`reserved_id`, a `422` issue on `id` or `name`):
the edge id `pending` and the client name `order`. The UI never sends an edge id (core makes
it); the client form refuses the name `order` before asking, and shows core's `reserved_id`
issue on the Name field like any other.

**An edge's release against core's** (#184, 1B). `EdgeStatusView.release_state` is `{core_version,
offered, running, relation, next}`; the edge page reads `next` (`none | automatic | update |
downgrade | updates_disabled`) and sends `POST /edges/{id}/update` with `{downgrade: true}` only
after its confirmation; without it core answers `409 conflict` for an edge that runs a newer
release (the page then reads the status again and asks). Wanted: a code of its own for that
refusal (`would_downgrade`), so the page need not read the status to tell it from core's other
`409`s there (no release offered, the edge's architecture unknown or not offered). **Served and
used:** core answers `409 would_downgrade`, and the edge page tells it by its code.

## A-14 Feed-provider activity — P1

**Issues:** #123, #130.

`GET /feed-providers/{id}/activity?from&to` →

```json
{ "range": {…},
  "checks":  [{"t": 1764398000, "ok": 3, "failed": 1, "ms_p50": 420, "ms_max": 2900}],
  "updates": [{"t": …, "accepted": 2, "held": 1, "rejected": 0, "added": 1200, "removed": 80}],
  "states":  [{"state": "paused", "reason": "rate_limited", "from": "…", "to": "…"}],
  "feeds_at": {"count": 12, "membership_complete": true} }
```

- Provider checks are counted once per provider check, not per feed; `updates` sums the
  provider's feeds as they were members at that time.
- `states` lets the chart shade idle / disabled / paused / rate-limited spans so they do not read
  as failures or missing history.
- Each bucket is drillable: `/feed-providers/{id}/checks?from&to` and
  `/feeds/{id}/runs?from&to` (A-1).

**Until then:** a provider's Activity tab draws checks per hour, worked and failed, from the rows
of `/feed-providers/{id}/checks` read so far (`checksPerHour`), and says how many rows that is
and how far back they reach; "Load more checks" extends both the table and the chart. An hour
without a check is drawn as zero and the page says it cannot tell why (off, paused, nothing
due). Updates over time and the provider's states are not drawn.

**Served** (`apps/picket-core/src/feeds/activity.rs`): `GET /feed-providers/{id}/activity` over a
range answers `checks` per step (ok, failed, median and longest duration), `updates` per step of
its feeds' runs (accepted, held, rejected, expired, rules added and removed), `states` (spans it
was off or paused, with why) and `feeds_at` (the provider's feeds now, and whether the membership
is complete). Difference: `feeds_at.count` is the provider's feeds now, not over time: core keeps
no history of membership.

## A-15 Host resource attribution — P2

**Issue:** #130 (resource comment). New series, each with A-2 boundaries where a limit exists:
`host_mem_total`, `host_mem_available`, `host_cpu_busy_ratio`, `host_cpu_count`,
`fs_total{location}`, `fs_used{location}`, `fs_reserved{location}`, `cgroup_mem_limit`,
`cgroup_cpu_throttled_ms`, for core and per edge, and a `scopes` object in `/metrics` answers
naming the accounting boundary of each line (`process | service | host | filesystem`). Unavailable
measurements are absent with a reason, never zero.

**Served** (heartbeat `host`, `apps/picket-core/src/metrics`): heartbeats carry host memory, CPU
ticks, cgroup limits and throttling (v1 and v2; neither: the fields are absent and the chart says
unavailable) and file system totals. Core charts host and cgroup series for each edge and itself,
the CPU share from the deltas of two readings (a counter that went backwards starts again rather
than spiking), each with the `scopes` its figure counts. Difference: sizes are named `size`, not
`total` (`host_mem_size`, `disk.<location>.size`, `core_disk_size`), since Prometheus keeps
`_total` for counters and the export follows its naming.

## A-16 Query preview — P1

**Issue:** #183 (plan: "read-only query preview API").

`POST /preview/query` (read-only; contacts no upstream or provider, creates no grant):

```json
// request
{ "edge": "e-1", "device": "aa:bb:…" , "source_addr": null, "listener": null,
  "qname": "ads.example.com", "qtype": "A",
  "sample_answer": {"cname": ["x.cdn.net"], "ips": ["203.0.113.7"]},
  "policy": "applied" }              // applied | published | draft ; draft: {profile body…}
// answer
{ "policy": { "kind": "applied", "edge_config": "c-88", "confirmed": true,
              "bundles": {"block-common": "h-71c0"}, "as_of": "…" },
  "profile": { "id": "kids", "reason": "client", "client": "kids-tablet" },
  "steps": [ { "step": "allow", "bundle": "allow-common", "outcome": "none" },
             { "step": "block", "bundle": "block-common", "outcome": "block",
               "matches": [{feed, rule, line, role}] } ],
  "decision": "block", "reply": {"type": "nxdomain"},
  "could_change": [ {"what": "lookup_provider", "provider": "q9", "timing": "before_answer"},
                    {"what": "answer_cname"} ],
  "firewall": { "would_grant": false } }
```

`confirmed: false` when the edge's state is unconfirmed. Calling it twice with `applied` and
`draft` gives the before/after comparison.

**Fields the answer must also carry**, found while building the fallback against the edge's ladder
(apps/picket-edge/src/dns/filter.rs:303-388, pipeline.rs):

- Steps before any bundle: `special_name` (a name the edge answers itself or refuses), and
  `forward_zone` with the zone and where it goes. Both end the ladder: no list is consulted.
- A step's outcome is one of `none | allow | block | exception | rewrite | host_mapping |
  in_scope`; `rewrite` and `host_mapping` carry the replaced answer, and the `decision` then is
  "answered with a replaced answer", not "block". An `exception` passes over **that bundle only**.
- Per bundle step: whether the edge holds the bundle and at which head (`held: {head, built_at}` or
  `held: null` with why), so "the rule exists in the feed but the edge does not have it yet" is a
  state and not a guess.
- Trials: each bundle on trial with `eligible` and why not (a trial does not count a name an
  earlier step already decided).
- Lookups: each attached provider with `asked: true | false` and `skipped_because` (`allowed`,
  `out_of_scope`, `qtype`, `sync_only`…), since a lookup is skipped after an allow.
- `complete: false` with the reason when a bundle's pattern rules were cut by the reader's cap
  (Explain reads at most 200,000 pattern rules: "no rule" is then not guaranteed).
- A policy kind `current_feeds` (today's feed content, built or not), beside `applied`,
  `published` and `draft`: it is what Explain answers today, and the one the fallback can label
  truthfully.
- The response checks that can still change the reply after an answer arrives (`could_change`
  already; it should say for each whether it applies to this profile).

**Investigate area, until then:** `/check` (`features/check/`). One pure function,
`previewFromLists` (`preview.ts`), composes `GET /bundles/{id}/explain` for the profile's allow
bundles, block bundles, trial bundles and the bundles its lookup scopes name, in the edge's order,
into the shape above (`steps`, `decision`, `could_change`), so #183's answer replaces it one for
one; `preview.test.ts` is the case table. The client entry's name and tags and an optional source
address are passed to Explain (`client`, `tags`, `source_addr`), because rules can ask for them;
without an address the page says that rules limited to one do not match. Where the edge skips,
the fallback skips: a bundle Explain answers 404 for and a lookup provider that is not in the
provider list are "not consulted", and a provider is "asked" only for the query types of its
scope (`scope.qtypes`; never for ANY). What it cannot know there is said: outside its query types
a verdict the provider already gave for the name still applies from the edge's cache
(`pipeline.rs` `run_lookups`, `call: false`), which only the preview API can answer. A trial is
counted after a rewrite that answers with records, not after one that refuses (core
`logs/trial.rs` `eligible`). The bundles are asked one at a time, once per check: each Explain
reads up to 200,000 pattern rules, so the answers are not read again on a return to the window. What the page says is a statement about the
profile's lists today ("With today's list content, the lists of profile Kids block …"), never a
decision badge: it does not know the edge's held versions, temporary allows, the cache or the
upstream's answer, and says so. Each bundle row says whether the bundle as built matches today's feed content
(`Explanation.feed_runs` against `BundleStatus.feed_runs` and `head`). A special name (one the
edge answers itself) and a forward zone (from the forward zones the UI can read) are said first;
an address typed as a name is refused.

## A-17 Investigation context on a query record — P1

**Issues:** #123 (query vs Explain comment), #183.

- `LogDetail.context`: `{ "profile_selection": {"reason", "listener", "client"},
  "policy": {"edge_config": "c-88", "bundles": {"block-common": "h-71c0"}},
  "since": {"bundle_changed": ["block-common"], "profile_changed": true, "complete": true} }` —
  typed, instead of the untyped `versions`.
- `GET /bundles/{id}/explain` takes `head=<head>` (the version of the record) as well as "current
  feed content", and answers `represents: {kind: "head"|"current_feeds", head, built_at}` so the
  page can label "as decided then" against "with today's lists" and say when the historic head is
  no longer retained (`410 {code: "version_not_retained"}`).
- The versions typed and with **full ids** (the record's `versions.bundles` holds what the edge
  logged; a shortened head cannot be compared with `BundleStatus.head` for certain), and
  `since.complete: false` when the journal no longer reaches back to the record's time.

**Investigate area, until then:** a record's "Since then" (`features/queries/context.tsx`)
compares each recorded bundle version with that bundle's head now, for the bundles the record's
profile uses now (`versions.bundles` lists every bundle the edge held, of every profile): "same",
"built again since" when core built the head after the record, "the edge was using an older
version than core had built then" when the head's `built_at` is before it (a staged rollout, an
edge that was offline), "the edge was between versions", "cannot be compared". It lists the
profile's changes among the newest journal rows read, saying how far back those reach. "Why this
profile" chooses from the client list as the edge does (`features/queries/chooser.ts`, after
`apps/picket-edge/src/dns/profiles.rs` `Chooser::choose`): the MAC entry, then range entries by
the most specific range, then the default, passing over a profile that is missing or does not
admit the device. Two things a record does not hold limit it: the MAC of a device an entry named
(the MAC entry is found by the logged name), and the listener endpoint, which can name its own
profile before any of this. `profile_selection` above would say both.

**Served** (`apps/picket-core/src/logs`): `LogDetail.context` says how the profile was chosen
(`selected`), the configuration and bundle heads the record was decided with (whole ids), and
whether a bundle or the profile changed since. `GET /bundles/{id}/explain?head=` explains with a
version core still keeps (`410 version_not_retained` otherwise), and each explanation says what it
represents (`head` or `current_feeds`).

## A-18 Timing trace and cache provenance — P1

**Issue:** #124 (both comments).

`LogDetail.trace`:

```json
{ "state": "recorded",        // recorded | truncated | not_recorded | not_retained
  "total_us": 18400, "end": "reply_sent",
  "spans": [ { "id": 3, "parent": 1, "kind": "upstream_attempt", "label": "cloudflare-1",
               "start_us": 310, "dur_us": 17020, "outcome": "answer",
               "attrs": {"hedge": false, "retry": 0, "proto": "dot"} } ] }
```

Each span is the retained object the UI shows in "View details / Copy JSON". And
`LogDetail.served`: `{ "from": "cache"|"upstream"|"local", "stale": false,
"origin": {"group": "default", "upstream": "cloudflare-1", "at": "…"} | null,
"origin_state": "recorded"|"not_recorded" }` so a cache hit can say "originally answered by …"
without implying the upstream was contacted now.

## A-19 Trial result completeness — P1

**Issue:** #128 (both comments).

`TrialResults` gains: `complete: bool`; `partial: [{ "what": "total"|"names"|"devices", "reason":
"partition_cap"|"name_cap"|"device_cap"|"row_cap", "limit": 200000 }]`; `coverage: {
"query_log": "all"|"blocked_and_problems"|"none", "records_checked": 91244, "records_pending": 12,
"state": "complete"|"pending"|"unavailable", "pending_until": "…" }`; `observing_since` (when the
bundle went on the profile's trial list; records from before are never checked: logs/trial.rs);
`devices_total` and `names_total` (distinct counts before the 100-row cut, or `null` with the cap
that prevents them); `unattributed` (matches whose record names neither a device nor a client
address: they are in `total` and under no device). The "no allowed queries" limit text is split:
`blocked_and_problems` = "a selective subset of allowed queries", `none` = "no new records".

It also takes `device=<key>` (the device view links here and wants that device's share) and the
range of A-1.

**Partly served** (#128 comments, `logs/query.rs` `trial_results`): `TrialResults` has
`complete`, `partial: [{what: "names"|"devices", reason: "row_cap"|"name_cap"|"device_cap",
limit}]`, `names_total` and `devices_total` (`null` when that part is partial), `unattributed`,
and `coverage: {query_log: "all"|"blocked_and_problems"|"none"|null}` (the profile's `query_log` now; `null`
for a profile that doesn't exist). `total` is now always whole (each hour is counted in full; the
200,000 cap only bounds the pass that fills the names and devices), and a name past the 10,000
cap still counts for its device. `limits[0]` is worded for the query log: `blocked_and_problems` says
the trial sees a selective subset of allowed traffic, `none` that it observes nothing new. Not
served yet: the rest of `coverage` (`records_checked`, `records_pending`, `state`,
`pending_until`), `observing_since`, and `device=`.

**What the UI knows without it** (`features/profiles/model.ts`, from logs/query.rs): the total
is exact below 200,000 matches per hourly partition and "at least" at it; the names table can
lose rows and counts above 10,000 matches in the range; device counts are whole only up to 5,000
matches; both lists are cut at 100 rows, so a list of 100 is "100 or more". These numbers are
copied from core's source: when a limit changes there, the UI's wording is wrong until this need
lands.

**Until then:** the trial page states the total with those thresholds, says "100 or more" for a
full list, states no device count past the caps, and says that device rows are not a breakdown of
the total. "On trial since" is read from the newest 200 rows of the change journal (A-32), else
"not known". A bundle without a built version shows "waiting for its first build" from
`bundle-status` rather than 0; how many records wait is said to be unreported. Coverage is today's
query log of the profile, worded as "now". Only the preset windows are offered.

**Served** (`apps/picket-core/src/trials`): trial results take `device=` and a range, and say
`observing_since` (from the journal) and their coverage (complete, or records pending).
Difference: `records_checked` is not served: core counts matches, not the records it looked at.

## A-20 Attention summary and exact counts — P0

**Issues:** #123 (information-hierarchy comment), #130 (three-figures comment).

- `GET /attention` → the items that need a person, across areas, already grouped:

  ```json
  { "items": [ { "id": "feed_held:hagezi-pro", "area": "lists", "severity": "warning",
                 "title": "Update held: HaGeZi Pro",
                 "effect": "Previous content stays in use",
                 "subject": {"kind": "feed", "id": "hagezi-pro"},
                 "since": "…", "count": 1, "alert": 5512,
                 "next": "Confirmed automatically if the next download matches (≈ 02:00)" } ],
    "counts": { "state": "ok", "by_area": {"traffic": 3, "lists": 2, "health": 1},
                "by_severity": {"critical": 0, "warning": 4, "info": 2} } }
  ```

- `GET /alerts/counts?state=open` → exact totals by area, severity and kind (no 20,000 ceiling;
  `state: "partial"` if core itself had to cap).

**Until then:** Overview assembles attention items in `ui/src/features/attention/` from open
alerts, feed statuses (held, failing), bundle statuses (failed builds), edges (offline, missing
heads/secrets), config issues and the review queue, and shows counts as "at least N" when the
alert list was not read to its end, and "unknown" while a source is loading or failed.

**System area, until then:** the top bar and Overview read one hook
(`features/attention` `useAttention`): open alerts grouped by cause, plus what waits without an
alert (configuration errors and warnings, edge keys to approve, secrets without a value, core's
clock not synchronised). Each source that failed is named ("Could not check: secrets"), and
"Nothing needs your attention" is said only when all were read. When the read of open alerts
stops at its bound the count reads "at least 20,000" and the list says it may be incomplete.
The hook also reads the edges, for conditions on their way to an alert (an offline edge, or a
condition an edge reports, inside its delay): while there is one, an empty list reads "No alert
is open and nothing waits for you; 1 condition is being watched", in the top bar too, and
Overview names each. `GET /attention` should carry these as `pending` items with `alert_after_s`.

Core sends no event when an edge key starts waiting for approval or when the configuration's
problems change, so the hook reads `GET /edges/pending` and `GET /config/issues` again every
60 s on every page. An `attention` event (or the two as events of their own) would end the
polling.

**Served** (`apps/picket-core/src/web/attention.rs`): `GET /attention` groups open alerts by cause
(kind, area, severity, count, since, the newest alert), says what waits without an alert
(`waiting`: configuration errors and warnings, edge keys to approve and since when, secrets
without a value, core's clock), lists conditions on their way to an alert with when one opens
(`watched`), and carries exact counts; `GET /alerts/counts` counts by area, severity and kind with
no ceiling; `POST /alerts/resolve` resolves a selection in one transaction.

## A-21 Sessions — P0 with #142

What the UI expects from F1: `GET /session` → `200 {user, expires_at, idle_expires_at}` or
`401 {error: {code: "unauthenticated"}}`; `POST /session` (login), `DELETE /session` (logout);
any API call on an expired session → `401 {code: "session_expired"}` (distinct from
`unauthenticated`), and the event WebSocket closes with a dedicated close code. The UI keeps
drafts in memory, shows a sign-in sheet over the page, and resumes.

**Built** (core: `web::session`, docs/decisions/0009; UI: `ui/src/api/session.ts`,
`ui/src/features/session/`). Core's `GET /session` answers `{user, provider, created_at,
expires_at, idle_timeout_s}`: the idle limit as a duration, since every request moves the idle
end.

- Any `401` whose JSON body has `error.code` `unauthenticated` or `session_expired` opens the
  sign-in over the page; once a page saw `session_expired`, a later `unauthenticated` keeps the
  "Your session ended" wording. Any other `401` (a wrong password at `POST /session`:
  `invalid_credentials`) does not. Core's `401`s set no cookie (#131): a late `session_expired`
  for a request sent before a sign-in or password change must not clear the cookie that
  replaced it. The page likewise ignores a `401` for a cookie it has since replaced, and holds
  one that arrives while such a renewal is in flight until the renewal's outcome is known
  (`api/session.ts`).
- The shell reads `GET /session` once at startup: a `401` asks for the password at once, a `200`
  offers sign-out.
- Sign-in sends `POST /api/ui/v1/session` with `{"user": "admin", "password": "…"}`; a `401`
  there is shown as "That password was not accepted.", a `429`/`503` with core's message and
  `Retry-After`. After success every query is read again.
- Sign-out sends `DELETE /api/ui/v1/session`; only core's `204` confirms it, and then the page
  drops the query cache and shows the sign-in. When the request fails, its answer is lost or it is
  anything else (a `200` page from a proxy), the page stays as it is and says the sign-out wasn't
  confirmed (this browser may still hold the session), with *Try again* (#131). A `401` answering
  the DELETE is the sign-out's own failure, not news about the page's session (other answers keep
  telling that). The warning belongs to the session it was sent for: once the session ended, the
  cookie changed here (a sign-in, a password change), or core tells of another session (another
  tab replaced the shared cookie: another account, provider or `created_at` in a `GET /session`
  answer, the socket's checks included), it is no longer shown. *Try again* is bound to that
  session: clicked after it (a closing popover) or queued behind a change that replaced it,
  nothing is sent. A fresh *Sign out* goes with whatever cookie the browser holds when its turn
  comes. An unanswered check (offline) is no evidence of another session. The page orders what it
  learns by when each request was sent. A replacement core shows counts from the request that
  showed it on, so a warning about a sign-out sent after that request stands. An answer to a
  request sent before the latest view of the session is older news. A `401` is decisive only when
  sent with the cookie held now, after the latest view, with no sign-in, password change or
  sign-out out. Any other `401` is checked once more with core (`GET /session?activity=false`,
  once those are settled), and that answer decides. A check's view of the current cookie also
  becomes the page's session view (later reads still out land after it), so a startup read that
  got no answer doesn't keep the sign-out hidden. Checks in close succession wait for each other
  (250 ms, doubling to 8 s, reset after a quiet spell), so asks coalesce and none is lost. Asks
  that come while a check waits to be sent are covered by it, and a `401` after it is sent gets
  another round. A check belongs to the shell that started it. Once that shell unmounts, the check
  ends at once, whether it is waiting for its turn, a cookie change or core, and its answer
  changes nothing and tells nothing. A page a `401` signed out is signed in again only by a
  successful read of the session sent after that `401` arrived, or by a sign-in here. A `401`
  names no session, so a read sent before it arrived proves nothing, whichever session it shows.
  Such a read instead arranges one check of the session (`activity=false`, paced like the others),
  sent after the `401` arrived, and that check decides. A failed or unreadable answer (an HTML
  page, say) changes nothing, and nothing polls. A sign-out made here keeps the page signed out.
  The cut-off is the arrival of the latest decisive `401`, whatever order the requests were sent
  in. When the event socket connects and no read of the session has answered yet (core was out of
  reach at startup), the page checks the session then. If that read is still out, the page waits
  for it, and runs one check only if it settles without an answer. When the page is signed in
  again, the view that signed it in stays its session view even if the re-read that follows gets
  no answer. A session view that can't be read (a page, or one missing any of its fields) leaves
  what the page knows of the session as it is. A sign-in whose answer isn't a readable session
  view keeps the page signed out and says so; signing in again works. Settings shows the session's
  times only for the cookie held now: after a password change whose re-read fails, the old times
  give way to a retry. A password change also cancels a read of the session still out (sent with
  the cookie before) and reads it again for the new cookie. When shell lifetimes overlap in one
  page (a remount, StrictMode), the newest mounted shell does the checks, and an older one still
  mounted takes over when it unmounts. The page's check of its session waits at most 10 s for
  core's whole answer; past that it counts as no answer, so a broken socket still reconnects. A
  lock's check that couldn't decide (a sign-in was out when it was answered, or its shell
  unmounted first) goes again once it can, while the page is still signed out. A sign-out waits at
  most 15 s for core's whole answer; past that it is unconfirmed, the page and its session stay as
  they were, the changes queued after it go, and a late answer is ignored. Try again names the
  session the failed sign-out was for (`DELETE /session?session=<id>`, the `id` of `GET
  /session`), and is offered only when the page knew it: core ends only that session, and answers
  `409 session_mismatch` without ending anything when the browser presents any other session too.
  The page then says it wasn't signed out and checks its session. A `503` says when to try again
  (`Retry-After`). A `400` (more session cookies than core reads: it ended the sessions of those it
  read, not any beyond) also leaves a warning with what to do (clear the site's cookies; change the
  password or restart core to end the rest) that outlasts the session: in the shell, in the
  sign-in dialog, and after signing in again, until dismissed.
- Sign-in, password change and sign-out change the session cookie. A tab sends them one at a time,
  in the order asked. The tab applies the outcome to the page before sending the next request
  (`api/session.ts` `changeCookie`). A password change waits up to 30 s for core's whole answer. A
  timeout, a lost response, a gateway timeout (504), or a successful HTTP response other than
  core's 204 leaves the outcome unknown. The tab discards its previous session view, checks the
  current session, releases the queue, and ignores a late response. Core can still commit the
  password change after the tab times out. That commit ends every session, including one created
  by a sign-in between the timeout and the commit. Until the page receives its first session view
  after a local cookie change, it cannot identify the session a sign-out used. It retires that
  sign-out's Try again button. Sign out sends a new request. A sign-in waits up to 30 s for core's
  whole answer. Past that, or when its answer is lost or can't be read, its outcome is unknown:
  the dialog stays and says so, the queue goes on, and while a 401 still holds the page out one
  check of the session follows. That check finds a session core made only if the browser received
  its cookie (the headers arrived, the body didn't); if the cookie never arrived, the dialog stays
  and signing in again works.
- While signed out the page stays mounted (drafts kept) but hidden and inert, and cached
  answers no open page shows are dropped.
- The event socket closes with 4401 when its session ends. The shell then asks `GET /session`
  (after any sign-in or password change made here has answered): a `401` asks for the
  password; a `200` (the browser that changed the password holds the new session) reconnects.
  A browser shows a refused upgrade only as an abnormal close (`1006`) of a socket that never
  opened, so such closes are checked the same way; with no answer (offline) the socket keeps
  reconnecting with its backoff (#131). These checks send `activity=false`, so they don't renew
  the session's idle time: an idle page retrying its socket doesn't keep its session alive.
- Every `/api/ui/v1` answer carries `Cache-Control: no-store` (#131).
- `403` is shown where the action was taken as "This sign-in is not allowed to do that."
- The password change (`POST /account/password`) is on the Settings page's Password tab.

## A-22 Queues — P2

**Issue:** #121. As that issue specifies: `GET /queues` (one row per queue: `id, name, lane,
ready, delayed, in_flight, oldest_ready_s, status: {state, waiting_reason}, dropped: {window_s,
by_reason}}`) and `GET /queues/{id}`. `waiting_reason` uses the same words as component status
(A-23).

**Delivered in System → Queues.** Both reads take `window=1h|6h|24h|72h` (default 24h)
for drops. A queue drop recorded without a synchronised Core clock contributes to the process
counter only. Windowed history requires a reliable event time. Attribution and retro-match return the last complete background sample, with
an optional UTC `sampled_at` timestamp. Until the first successful sample, their status
is `sampling` and the UI displays a dash for depth. Other queues report live counts.
A failed queue read sets that row’s state to `unavailable`. A failed history read sets
`dropped.unavailable` while the other counts remain available.
The collection returns an array. The detail adds
`retries, next_retry, wait_ms, run_ms, heavy`. Times without an observation are null.
For a heavy queue, `heavy.running` and `heavy.waiting` carry the kind, target, effective
priority, completed step count and wait duration. Waiting jobs are in selection order.

## A-23 Application logs, operations, component status — P1

**Issue:** #130.

- `GET /app-logs?from&to&component&level&edge&entity&q&cursor&limit` → rows
  `{ts, component, subsystem, level, event, message, fields, operation_id, request_id, edge,
  entity: {kind,id}}`, plus `range` and `dropped: {count, since}`; `follow` over the UI
  WebSocket (`app_log` frames, coalesced).
- `GET /operations?kind&entity&from&to` → retained outcomes of background work:
  `{id, kind, subject, started_at, ended_at, execution: "finished"|"interrupted"|"cancelled",
  outcome: "ok"|"failed"|"partial"|"superseded", reason, links: {logs, alerts}}` — execution and
  outcome are separate fields (#130: "Step::Done" is not success).
- `GET /status/components` → `[{component, state: "ok"|"waiting"|"degraded"|"stalled"|
  "disabled"|"not_configured", waiting_reason, last_attempt, last_success, last_error,
  backlog_age_s, drops}]`, including DNSSEC audit progress and coverage (#130 DNSSEC comment).
- API errors carry `request_id` in the error body so the UI can link "show logs for this error".

**System area, until then:** Status has a "Now" panel that says outright that core serves no
status per part of Picket, and shows what core does report: open alerts about system health by
kind, whether core's clock is synchronised, whether the audits are on with their queue depths,
and this page's own connection to core. There is no application log page.

## A-24 Secrets — P1

**Issues:** #122, #136. `SecretMeta` gains `used_by` (A-6 shape) and `source: "local"|…`,
`writable`. Fields that take a secret reference are marked in the schema
(`x-picket.secret_ref: true`, A-12) so the form offers the picker and "Create secret" in place.

**Until then:** the Secrets page and the secret picker work out what uses each secret the way
core does before it refuses a delete (`config/model.rs` `collect_secret_refs`): a reference
anywhere in a feed provider's settings or change notifications, in a lookup provider's settings,
or in a proxy's sign-in (`lib/secret-refs.ts` `secretUsers`). Delete is disabled for a secret
that is used, with links to what uses it; when the providers cannot be read it says "not known"
and leaves the refusal to core (`409`), and the picker leaves the counts out. Names that are used
but not stored are listed as "Not stored". A secret is created on the Secrets page or at the point
of use, in the "Choose a secret" dialog. Which fields take a secret, and of which kind, the UI
reads from each field's description (a reference named in it; "… or `${secret:name}`" for text
or a secret) and, for headers, from the header's name (credential headers, and an http feed's
headers but the six it sends in clear): the schema marker above would replace that. The SQS
trigger's access key id is typed or a secret (core accepts a literal id of 16 to 128 letters and
digits); its secret access key is always a secret.

## A-25 Import, backup, recovery — P2

**Issue:** #143. `POST /config/import` (stage + validate) → `{candidate, issues, changes:
{added, changed, removed by kind}, missing_secrets}`; `POST /config/import/{candidate}/apply`;
`POST /backup`; all long work as `/operations/{id}` (A-23) with `accepted | restarting |
completed | failed`. `IdentityInfo.dataset_id` changes when the dataset is replaced, so every tab
(including one that was offline) drops server-derived state on reconnect.

**Until then:** Settings → Backup and restore sends the file whole (`PUT /config/export`) after
showing what it would do. The page reads the file in the browser (up to 32 MiB) and compares it
with the current state: stored secrets the file does not name (deleted), edges it does not contain
(removed, their sessions refused), pending edge keys (dropped), `web.*` settings that differ (this
browser may lose access) and `lanca.zones` that differ (core refuses; the restore is not offered).
A larger file gets the general statement only. A secret the file carries a value for
(`SecretExport.value`, which an export never writes) is said to take that value; the value is
never shown. Two things it cannot do without core:

- **Whether a restore whose answer was lost ran.** The file is sent with `XMLHttpRequest`, whose
  upload events say whether the last byte had been sent (`features/settings/restore-upload.ts`).
  A request that ended before that changed nothing, because core starts only once it has the
  whole document, and the page says so. When the whole file was sent and no answer of core's came,
  the page says it is not known, reads everything again and reports a restore when core's
  `restore` event arrives (one that came while the request was out counts). A browser reports
  upload progress a moment after the bytes left, so "not sent whole" can be wrong in the instant
  after the last byte; core's `restore` event overrules it. An operation id (A-23) answered before
  the body is read, or `GET /config/restores/last`, would settle both cases without the event.
- **A stale tab after a restore** (`dataset_id` above).

## A-26 Create a temporary allow from core — P1

**Issue:** #123 ("appropriate actions" for a blocked query). Today core can only revoke.
`POST /edges/{id}/allows` body `{ "device": "…" | "source_addr": "…", "target":
"ads.example.com", "kind": "dns", "duration_s": 3600 }` → `RequestMade`; it appears in
`/temp-allows` as `requested` until the edge confirms. Until then the query detail explains that
temporary allows are made from the block page or the extension on the device.

- The body should take the record's `block_id` (so the allow is for exactly what was blocked, and
  core can refuse one whose block is no longer current) and `subdomains`.
- Core enforces the profile's limits (self-service permitted, longest duration, the names a
  profile never allows), and answers which limit refused it.
- `/temp-allows` rows carry `subdomains`: today the page cannot say whether an allow covers names
  under the target, so its link to the queries says "this name and below".

**Served** (`apps/picket-core/src/edges/grants.rs`, edge `bypass`, decision record 0070):
`POST /edges/{id}/allows` takes a query record's id (`record`), `duration_s` and `subdomains`.
Core refuses what the edge would refuse or revoke (`409 not_a_block`, `profile_gone`,
`too_long`; `403` for a profile without self-service bypass) and answers a record's live grant
again (`created: false`) rather than making a second. Each grant is keyed by an id that becomes
the allow's, listed in the edge's object until the edge reports it made or refused, or it expires
or is revoked; at most 64 wait per edge (`409 too_many_grants`). `GET /allow-grants` lists grants
with their state (`requested`, `made`, `refused` with the edge's code, `expired`, `revoked`).
Differences: the body names a record, not a device and a name (core takes both from the record,
so the allow is exactly what was blocked); `/temp-allows` keeps listing only what an edge holds.

## A-27 Effective lookup scope and limit scope — P2

**Issues:** #132, #123 (lookup-limit comment). `ProfileDef` view adds, per attachment,
`effective_scope: {include_bundles, exclude_bundles, qtypes}` as core combines provider and
attachment. `LookupProviderStatus` reports usage per running instance (`instances: [{where:
"core"|edge id, rate, in_flight}]`) so the page can show the limits are per instance.

**Until then:** a profile's Protection tab combines the two scopes itself as the edge does
(`effectiveScope` in `features/profiles/model.ts`): skipped when the name is in any excluded
bundle of either, asked only when it is in one bundle of each non-empty include list, for the
provider's query types.

**Served** (`apps/picket-core/src/lookups/api.rs`): `GET /profiles/{id}/lookup-scopes` says each
attachment's combined scope (its own and the provider's), and a lookup provider's status lists
its limits and running instances, and edges report the calls each has in flight (the series
`lookups.inflight`, charted on the provider's page against `max_inflight`). Difference: no
per-instance rate; the chart has it.

## A-28 Device list — P2

`/devices` takes `q`, `profile`, `client`, `edge`, the A-1 range, `cursor`/`limit`, and each row
carries `protection.configured` (A-4) and `blocked` count.

**Served** (`apps/picket-core/src/logs/api.rs`): `GET /devices` takes `q`, `profile`, `client`,
`edge`, a range, `cursor` and `limit` (at most 1,000), and each row carries its blocked count and
configured profile. `GET /devices/{key}` gives one row from all the device's retained records
(`404` when none is retained): the device page reads it, not the list.

## A-29 Honest statistics — P2

**Issue:** #130. `FeedStatus.delay: {median_s, p90_s, sample: {exact: 41, interval_only: 212}}`
(the figures cover exact-timestamp changes only); percentile lines computed from merged
histograms with fractional counts fixed; heartbeat-derived series carry `stale_after_s`.

**Served**: `FeedStatus.delay` says the population its figures cover; heartbeat-derived chart
series carry `stale_after_s`; the rollout item says published and applied per edge (A-3).
Difference: percentile lines keep core's merge of histograms; what was wrong was the label, not
the arithmetic.

## A-30 Decoded DNS in alert evidence — P2

**Issue:** #123 (alert-evidence comment). Evidence copies carry `decoded: {question, answer:
[{name, type, ttl, data}], authority, additional, flags}` next to `wire`, and a `source` saying
whether it is a captured message or reconstructed. PCAP export is a decision record
(interoperability; must not fabricate a network exchange).

**Served** (`apps/picket-core/src/logs/query.rs` `decode_message`): an evidence copy
(`response_decoded`), evidence answers and a record's reply (`decoded`) carry the message decoded:
id, rcode, flags, the question and each section's records as name, type, class, TTL and
presentation data, at most 256 a section (`complete: false` when cut or unparsable). Evidence
answers are upstream answers as captured; a record's reply keeps its `source`. Difference: no
PCAP export: it would present a network exchange core never saw.

## A-31 Query log filter: would have been blocked by a bundle on trial — P1

**Issues:** #128, #123 (journey 5). `/logs` gains `would_block=<bundle>`: the records a trial of
that bundle counted (with `profile=` for one profile's trial). Today `bundle=` matches the
deciding bundle only, so nothing lists the queries behind a trial's figures.

**Until then:** on the trial page a name opens all queries for that name under the profile in the
range, a device opens all its queries under the profile, and both links say so ("not only the
matches"). The single record still shows its would-block.

**Also wanted:** totals by decision for the same filters and range (`GET /logs/totals` →
`{total, by_decision: {allow, block, …}, complete}`). The query log has no count of what a filter
matches: the page says how many rows it has read and "at least" when more remain, and the Queries
navigation entry counts nothing.

**Served** (`apps/picket-core/src/logs`): `/logs` takes `would_block=<bundle>` (the records a trial
of that bundle counted); `GET /logs/totals` counts by decision for the same filters, over at
most 74 hourly partitions (newest first: the default 72 h retention whole), with `complete: false`
and the `from` counting began at past that. Both read `[from, to)`.

## A-32 Change journal by object — P2

**Issues:** #123 (object page: History), #128. `/config-changes` gains `entity=<kind>` and
`entity_id=<id>` (and the range of A-1). Today it takes `cursor` and `limit` only.

**Until then:** a profile's History tab and "On trial since" search the newest 200 rows of the
whole journal and say so; an older change, or an older trial start, is "not among the changes
read", never guessed.

**System area, until then:** History is one page for every kind of object (`/history`, in the
System group), newest first, paged; it has no filter by object, because filtering the pages read
so far would present a partial result as the object's history.

**Served**: `GET /config-changes?entity&entity_id` reads one object's changes (core.db indexes the
journal by object). The journal keeps `retention.config_changes` (72 h by default): a range says
`retained_from`, is clipped to it, and one wholly before it is `422 range_not_retained`.

## A-33 The new LAN CA root in the answer that makes it — P1

**Issue:** #123 (LAN CA comment), #160. A `lanca.zones` change makes the new root inside the
`PUT /settings` that changes the zones, and with `web.tls` managed core re-issues its own web
certificate from it right after the commit. The browser that made the change therefore needs the
new root before its next TLS handshake with core, and nothing can be installed beforehand.

- The `SettingsView` a rotating `PUT /settings` answers with carries the root it made:
  `lanca.root_pem` (the certificate as PEM), in that answer only (not on `GET /settings`).
- Until then the UI fetches `/lanca/ca.pem` the moment the answer arrives, which works only while
  the browser keeps the connection the answer came on. When the answer itself is lost (a proxy
  timeout, a dropped connection) there is nothing to fetch with; the page then lists the ways back
  in (the certificate warning, `downloads.http_port`, `lanca/ca.crt` on core's host).
- Related, smaller: the names a zones change would orphan are known to core alone when the UI
  cannot read the listeners. A dry run (`POST /settings/validate` with the patch, answering the
  422's names as a list) would let the page list them without sending the change. Covered by
  A-6's impact preview if that includes settings.
- Changed under it by #160 (decision record 0041): a rotation keeps no previous root and nothing
  blocks the next one. `lanca.previous`, `lanca.can_rotate`, the `409 conflict` of `PUT /settings`
  and the `previous_dropped` value of the `lanca` event are gone; `lanca.listeners` lists each
  assigned managed listener as `current | other_root | none | offline` (from the edges' live
  reports, nothing about devices), a `lanca_served` event says when it may have changed, and
  `lanca_listener_other_root` alerts when an online edge's listener stays off the current root.
  The UI follows: the LAN CA page's Edge certificates table is `lanca.listeners`, read again on
  `lanca_served`, and the confirmation lists the listeners that are behind without waiting for them.

## A-40 Safety findings by feed and by kind — P2

**Issues:** #123 (journey 3), #129. `GET /bundles/{id}/safety-findings` gains `feed=<id>` and
`kind=warn|allow`, and its answer `counts: {"warn": 12, "allow": 3, "complete": true}`; the same
filter on a reference bundle's findings. `ReferenceSafetyFindings.open_findings` counts only one of the two
kinds and only per reference bundle.

**Until then:** a bundle's Safety findings tab lists both kinds together, each row saying which
it is and what that means for blocking, a page at a time with "Load more findings"; no total per
kind is shown. A feed's page says which reference bundles it is checked against and links to the
findings of the block bundles it is in; it cannot list its own.

**Served** (`apps/picket-core/src/compiler/api.rs`): `GET /bundles/{id}/safety-findings` takes `feed=`
(the block feed or the reference feed that raised the finding) and `kind=warn|allow`, and answers
`counts` by kind for the feed filter (always complete). The UI counts a block bundle's findings
by kind and narrows them with `kind=` (`features/bundles/findings.tsx`); it does not filter by
feed yet.

## A-41 Files a provider selects that got no feed — P1

**Issue:** #123 (journey 9). Core makes no feed for a selected file once the provider has
`feeds.max_per_provider` feeds, or the installation has reached its feed limit. It says so in two
alerts: `feed_added` with the key `feed_added:provider:{id}` (`details.skipped`: the first 100
paths, `details.count`) and `feed_limit_reached:{id}` (`details.files`: 20 paths,
`details.skipped`: the count). Wanted, as part of A-8's `discoveries` or by itself:

`GET /feed-providers/{id}/skipped?cursor&limit` →
`{ "items": [{"file": "adblock/x.txt", "reason": "provider_cap" | "install_limit", "since": "…"}],
   "counts": {"provider_cap": 112, "install_limit": 0}, "cap": 50, "next_cursor": null }`

and the two reasons in the provider's status, so the page does not depend on an alert that can be
acknowledged or aged out. The same reason on each row of `GET /feed-providers/{id}/listing`
(`no_feed: "provider_cap" | "install_limit" | "pending" | null` beside `selected` and `feed`)
would let a file's row say it for every file, not only the ones an alert names.

**Until then:** `skippedFiles` (`features/feed-providers/data.ts`) reads the two alerts' details
and the Files tab lists what they name under each reason as "the first N of M", saying that core
keeps only those names; with neither alert open nothing is shown, which is not proof that every
selected file has a feed. In the listing, `whyNoFeed` says for a selected file without a feed
what those names tell: the cap or the limit when an alert names the file, "it may be one of the
files skipped for lack of room" when an alert counts more files than it names, "not made yet"
otherwise, and that why could not be read when the alerts failed.

**Served** (`apps/picket-core/src/feeds/discovery.rs`): `GET /feed-providers/{id}/skipped` lists
every file a provider selects without a feed, paged, each with why (`provider_cap`,
`install_limit`, `pending`) and counts by reason. Difference: no `since`: core cannot know when a
file first went without a feed.

## A-42 Whether a safety check ran — P1

**Issues:** #123 (journey 3), #129. The compiler compares a block bundle's feeds with a reference
bundle only when the bundle is built, skips a reference bundle that holds more than 2,000,000
names and only logs that, and re-checks later when a reference bundle changes; none of it is
served. Wanted on `BundleStatus` (or `ReferenceSafetyFindings`), per pair of block bundle and reference
bundle:

`"safety_checks": [{"reference": "warn-common", "state": "checked" | "pending" | "skipped",
  "reason": "reference_too_large", "names": 2400000, "limit": 2000000, "checked_at": "…",
  "feeds": ["hagezi-tif"]}]`

and the same for allow bundles (an allow bundle's findings come only from its provider feeds).

**Until then:** the Safety checks page and a bundle's Safety findings tab say what is compared,
worked out from the configuration (a feed is checked only where it blocks, against the bundles
its `safety_check_against` or its category names), which feeds are therefore not checked, the 2,000,000-name
limit, and that "no findings recorded" is not proof that a check ran.

**Served** (`apps/picket-core/src/compiler/warn.rs`): a build's warning check and a re-check record
per pair of block bundle and reference bundle how the check ended (checked, with the names the
reference held, or skipped as `reference_too_large` with what passed which limit: `over`,
`names`, `limit`). `BundleDetail.safety_checks` serves each pair the configuration makes, in both
directions, `pending` while a re-check is recorded (`recheck_waiting`), the block bundle builds
(`build_waiting`) or it was never checked (`not_checked_yet`). The UI shows each pair beside the
findings, on a bundle's Safety findings tab and with each reference bundle on the Safety checks
page, and no longer says that core does not tell whether a check ran.

## A-50 `PUT /settings` precondition — P1

**Issues:** #138, #123 (Settings comment), #127. Two admins or two tabs editing settings overwrite
each other without notice; a form opened an hour ago reverts a change made since. The Settings
form sends `base_version` (`api/queries/core.ts` `useSaveSettings`): on `409 settings_changed` it
reads the settings again, keeps the draft and says what changed (DESIGN §11, Settings). The
default profile (Devices) is one key saved for its own sake and goes without a base; a LAN CA
rotation has its own precondition (`lanca.rotate_from`).

**Served** (`apps/picket-core/src/settings.rs` `Snapshot::version`, `config::store::check_settings_base`):

- `SettingsView` (the answer of `GET` and `PUT /settings`) has `version`: a hash of every key's
  effective value and of which keys are stored (`stored`). It changes with every write that
  changes a value, a restore and a LAN CA rotation included, or that pins a setting at its default
  or removes such a pin (#249), and stays with a write that changes nothing.
- `PUT /settings?base_version=<version>` refuses the write (`409`, `error.code`
  `settings_changed`, nothing changes) when the settings' version is no longer `base_version`,
  checked in the write's own transaction (a rotation's too). Without it the write is
  unconditional, as before.
- Differences from what was asked: the base is a query parameter (as the feed file saves'
  `base_version`), not `If-Match`; the check is on the whole settings, not per key, so a stale
  form is refused even when the keys it sends weren't touched (the UI knows the keys it changed:
  reload, re-apply them, save again; "Save mine over it" is the same keys without
  `base_version`); the `409` carries the usual error, not the current `SettingsView` (read it with
  `GET /settings`). No precondition on `PUT /config/export` yet.

## A-51 When core started, and since when an edge counts as offline — P2

**Issues:** #127, #130. `edge_offline` opens after its delay counted from the edge's last
heartbeat, or from when the edge was added if it never connected, but never from before core's own
start (edges/status.rs `last_seen`). The UI knows the first two and not the third, so for an edge
offline longer than the delay with no alert open it can only say "core counts the delay from its
own start if it restarted since".

- `IdentityInfo.started_at`, and on an edge's status `offline_since` (the time core counts from)
  and `alert_after_s`; or the `pending` items of A-20.

**Until then:** Overview lists such an edge under "conditions being watched" with that sentence,
so it never says "Nothing needs your attention" above an edge that is offline without an alert.

**Served**: `IdentityInfo.started_at`; an edge's status carries `offline_since` (the time core
counts from) and `alert_after_s`, and `GET /attention` lists such an edge under `watched` with
when its alert opens (A-20).

## A-52 Alerts whose answers no query record holds — P1

**Issue:** #186 (decision record 0042). A profile whose `query_log` keeps no record of a query still
gets core's after-answer checks: the edge sends a `check` record (no client, stored nowhere
searchable) for what they take. Nothing to configure, so nothing on the profile form. What the UI
needs:

**Served:**

- `category_answered` alerts with `details.by = "provider"` carry `evidence_retained` (false
  unless a profile alerting on the provider logs every query, `query_log: all`: with `query_log: none`
  the alert holds no evidence at all, and with `query_log: blocked_and_problems` only the few real answers such a
  profile logs, rewrites and answers whose sync lookup failed or whose on-disk lookup was unchecked) and `unrecorded_answers` (how
  many of the answers of the latest raise came from `check` records, whose evidence no rule can
  copy). `answers` and `unrecorded_answers` are the latest raise's (each raise replaces them);
  the alert's `count` adds up every raise's answers. The edge sends a name's `check` record at
  most once per 10 minutes, so a profile without `query_log: all` counts far fewer answers than one
  with it: one per name and window, not one per query. The alert's page
  (`features/alerts/alert-page.tsx` `EvidenceGaps`) says "Evidence not retained" for
  `evidence_retained: false`, with why (no profile that alerts on the provider logs all
  queries), how many answers of the latest raise have no record, and what would keep it (Query
  log: All queries on such a profile); with `evidence_retained` true and
  `unrecorded_answers > 0` it says "Some evidence not retained" and the number. Either note
  stands above the copies core does hold, so an empty or short list does not read as a failure.
  The profile form's Query log help says the same of "Blocked and problem queries" and "No queries".
- Series `log_checks{edge}` (core counter, in the metrics catalogue): `check` records received,
  each once (a resent batch's count no more).
  Never part of `log_records` or `queries_by_transport`, so query counts stay "queries logged";
  System status draws it beside `log_records` in "Query records received" as "names sent for
  checks only" (`features/status/status-page.tsx`).

## A-60 `/logs?device=` matches the device key — P1

**Issue:** #123 (journey 1: from a device to its queries). The parameter's description says it
takes a device key (apps/picket-core/src/logs/query.rs:151-152), and the filter compares the
record's device name or MAC only (:298). A device known by its source address alone (no client
entry, no MAC seen) has a key that `device=` never matches, so its page's "Its queries" link found
nothing.

- `device=<key>` matches the same key `/devices` lists the device under (the coalesce of client
  name, MAC and source address).

**Served** (`apps/picket-core/src/logs/query.rs`): `device=<key>` matches `coalesce(device,
client_ip)`, the key `/devices` lists, using the device and address indexes. An address-keyed
device finds its unnamed records only; a named device is found by its name, not by an address it
used (`client=<address>` still finds every record of an address, named or not). The UI sends
`device=<key>` for every device, an address key included (`features/queries/search.ts`
`logFilters`), from the device's page, an alert, a temporary allow and a trial's devices; for an
address key the list says it holds the queries attributed to no named device, and links to every
query from the address (`source=`, sent as `client=`).

## A-61 One evidence copy, one DNSSEC result, and a cut history — P2

**Issue:** #123 (alert evidence; journey 7).

- `GET /alerts/{id}/evidence/{record}` and `GET /dnssec/results/{id}`: a link that names a copy
  (`/alerts/7?copy=…`) or a result (`/dnssec?result=41`) opens it only if it is among the pages the
  browser has read. Otherwise the sheet says "not among those loaded: it may be older, of another
  outcome, or no longer kept", which is true and not helpful.
- `AlertDetail.history_truncated` (or `history: {rows, complete, kept}`): core keeps the first
  row and the newest, 1,000 in all (alerts.rs `MAX_HISTORY`). `count` cannot say whether rows
  were dropped: one row can stand for several raises (`occurrences`), and condition notes and
  severity changes are rows that are not raises. So the page marks a gap after the first row only
  when it got 1,000 rows, which is right except for an alert with exactly 1,000; core knows it.
- An alert's `details` can be `{"truncated": true}` alone (alerts.rs: oversized details are
  replaced whole); the page says "Core did not keep this alert's details: they were too large."
  A size beside it would say how much was dropped.
- Alerts are listed newest seen first and change in place (raised again, resolved, deleted), so
  a list with several pages loaded cannot refresh by its first page alone. For an `alert` event
  the page reads every loaded page again, at most once per 15 s. With `GET /alerts?area=` (A-9)
  a tab of resolved or filtered alerts reads only its own area's pages.

**Served**: `GET /alerts/{id}/evidence/{record}`, `GET /dnssec/results/{id}`, and
`AlertDetail.history_dropped` (how many rows core dropped between the first and the newest);
oversized details say their size.

---

## Not needed from the backend

- **`/profiles/new` collision** (#123 comment): solved in the UI. Creation lives at
  `/new/<kind>`, a prefix no entity path uses; `/profiles/new` now opens the profile whose id is
  `new`. Core already serves the UI document for any non-asset path.
- **Tooltip contrast** (#123): theme tokens; see DESIGN §8.
