# Picket web UI — design

The information architecture, route map, shared interaction patterns and acceptance journeys of
the redesigned UI (#123). Vocabulary is fixed by
[`docs/decisions/0002-product-terminology.md`](../docs/decisions/0002-product-terminology.md),
and the Core API surface is documented in [`src/api/openapi.json`](src/api/openapi.json)
(remaining UI-side adoption items are tracked in GitHub issues #661, #809, #824 and #825).

This document is the contract for the area workstreams (§11). The code it describes lives in the
files listed in §10; those are shared and frozen.

## 1. Principles

1. **State, effect, action — in that order.** Every page leads with what is happening, who or
   what is affected, and what the person can do next. Diagnostics, raw configuration and build
   internals stay reachable one step further in.
2. **Show the relationship where it is.** A page that displays a relationship (a bundle's feeds,
   a device's profile) is where that relationship is changed. No "add them under Settings".
3. **Never show a schema.** Labels, choices and help come from the vocabulary, not from field
   names. Controls that cannot affect the object in front of the user are not rendered.
4. **Say what it is, where it applies, when it takes effect, whether it changes replies** — the
   four questions of the terminology record. Enforcing and observing are always told apart.
5. **Unknown is not zero, published is not applied, a finding is not traffic.** Missing, stale
   and partial data, unconfirmed edges and advisory findings each have their own wording.
6. **One investigation context.** A time range and a scope (edge, device, profile) chosen once
   follow the user through charts, totals and records, and live in the URL.
7. **Refresh never costs the user their place.** Live data updates in place; expanded rows,
   loaded pages, drafts and scroll position survive.

## 2. Navigation model

A left sidebar with six groups, ordered by how often an operator needs them. The groups are
tasks, not schema objects. On narrow screens the sidebar becomes a sheet behind a menu button.

| Group | Items | What the person is doing |
|---|---|---|
| — | **Overview** | Is everything all right? What needs me? |
| **Investigate** | Queries · Alerts · *Check a name* (A-16) | Why did this happen? |
| **Protect** | Devices · Profiles | Who gets which protection? |
| **Lists and lookups** | Feed providers · Feeds · Bundles · Safety checks · Lookup providers | What do we block, and where does it come from? |
| **Network** | Edges · Listeners · Networks · Upstreams · DNSSEC audit · *LAN CA* | Where is it enforced, and how do answers get resolved? |
| **System** | Status · Secrets (#122) · *Queues* (A-22) · Proxies · *Application logs* (A-23) · Browser extension · Settings · History | Is Picket itself healthy? |

Items in italics appear when their page exists. Changes from today:

- "Warninglists" is gone as a destination: reference bundles are bundles; their findings are
  **Safety checks** (terminology §3).
- "Clients" becomes **Devices**: the page is about observed devices, with the clients that name
  them shown as their configuration.
- "Check a name" is under Investigate, not hidden in a bundle tab: checking why a domain is
  blocked is a routine task.
- The top bar carries **Find a setting** (also Ctrl/⌘ K; `features/find-setting/`): a setting by its
  name, where it is, or core's path for it, from any page. It opens the setting's page at its part
  with the cursor on its control, after asking which object where there are several and none of
  that kind is open. It has no list of its own: it reads the labels the forms use and the parts of
  `patterns/steps.tsx`, so a setting added to a form's labels is found.
- The top bar also carries the **attention button** (count of items that need a person, §6.5), the
  **connection indicator**, the theme menu, and, where this browser signed in with a session
  (§3), **Change password** (when the session was checked against Picket's own password) and
  **Sign out**. The connection indicator says in words and with an icon whether core's updates
  arrive: *Connected*, *Connecting*, *Reconnecting*. It is not called "Live": that word belongs
  to the time range (§6.1).

Sidebar items show a count only for things that need action (open alerts on Alerts; discoveries
to review on Feed providers). Counts that could not be read show "?", not nothing. The top bar's
panel and the sidebar count the same alerts: the panel says "4 causes, from 6 open alerts" when
it groups them.

An item is declared by the area that owns the page, in that area's `routes/<area>.tsx` (§10):
its group, its position, the paths that belong to it besides its own (`owns`: a create page
under `/new/…`, an object reached from its collection) and, if it has a figure, a hook that
gives it. The shell reads these declarations and is not edited when an area adds a page.

## 3. Page hierarchy

Three page kinds, each with a fixed skeleton (`components/patterns/page.tsx`):

- **Collection** — title, one-sentence description of the concept (first use explains it), a
  primary "create" action, filters, and a table whose first column is the object and whose other
  columns are *state* (what it is doing) rather than configuration.
- **Object** — breadcrumb, one line with the title and paired badges for its defining facts (what
  the kind is, `about`, opens from a button beside the title: the page is about this one), a **summary band**
  (current state, attention, status chain where the object is delivered to edges), then tabs:
  *Overview* first, the object's own relationships next, then *Settings*, then *History*, with
  diagnostics last under *Advanced*.
- **Investigation** — the shared time-range bar and scope filters on top, summaries and charts
  that follow them, and records below. Panels that show current status rather than the selected
  range are labelled "Now".

Detail that belongs to a row (a query record, a feed update) opens in a side sheet over the list
(`patterns/detail-sheet.tsx`) and has its own URL, so it can be linked and the list keeps its
scroll, filters and loaded pages. Closing it returns focus to the row's link.

An object's tabs are places in its address (`patterns/tabs.tsx`): `/profiles/guests/settings`, and
`/profiles/guests/settings/firewall` for the open part of Settings (§6.8 "Steps"); the first tab is the
bare path. Inside, the tab and the part are search state (`tab`, `step`), so a page and its draft stay
as they are while they change, and a `Link` names them as any other search. The router translates
each way (`lib/addresses.ts`), from one table of the pages with tabs: a page that gets tabs is added
there. No place may take an address an object could have, so the edges that wait for approval are at
`/waiting-edges`.
Below `sm` the strip is one line that scrolls inside its own box, with the open tab brought into
view, so a tab marked as holding unsaved changes never pushes the strip onto a second line; wider,
it wraps. A tab that an old address named opens the tab that holds its content now (a bundle's
`?tab=warnings` is Safety findings, a feed's `?tab=runs` is Updates, a provider's `?tab=review` is
its Files tab showing what waits), read by the page's `validateSearch` (`features/lists/search.ts`).
Two orders follow the object and not the rule above: a manual list leads with its **File**, which
is what one opens it for, and its overview is a named tab; a feed provider's **Files** (its feeds,
what waits for a review, every file it lists, as one tab with a counted filter) comes before
Settings because it is the provider's own relationship.

Every page names the browser tab: "`<page title>` · Picket" (`PageHeader`, or `useDocumentTitle`
for a page without one).

**States of the shell** (`components/layout/route-states.tsx`, `features/session/`):

- **A page that cannot be shown.** A page that fails to load or to render is replaced, inside
  the shell, by a statement of that with *Try again* and *Go to Overview*; the navigation stays
  usable. When the page's code is gone because core was updated after the tab was opened, it
  says "This page needs a reload" and offers the reload; it never reloads by itself (another
  part of the tab may hold a draft) and never shows the raw import error.
- **Signed out.** When core answers `401` with the code `unauthenticated` or `session_expired`,
  a sign-in dialog opens over the page. The page stays mounted behind it, with its drafts; after
  signing in, everything is read again. The dialog cannot be dismissed, because nothing behind it
  can be read or saved. There is no `/sign-in` route and no request at startup: a core that
  uses the browser's basic authentication never sends those codes, and nothing changes for it.
  `403` is said as "This sign-in is not allowed to do that." where the action was taken.
  **Sign out** counts only once core confirms it. When the request fails or its answer is lost,
  the page stays as it is and says "Sign-out not confirmed", that this browser may still be
  signed in, with *Try again*.

## 4. Concepts and how relationships are shown

```
Feed provider ──lists──▶ File ──added as──▶ Feed ──member of──▶ Bundle ──used by──▶ Profile ──selected for──▶ Device
     (source)                               (rules)           (purpose)          (protection)        ▲
                                                                                                     │ named by
Lookup provider ───────attached to (before / after answering)──────────────────▶ Profile          Client
Edge ◀──serves── Listener        Edge ◀──applies── published bundles and configuration
```

- Every object page has a **Used by / Uses** strip: paired badges linking in both directions
  (`Bundle | block-common` on a feed; `Profile | kids` on a bundle), with the role
  (`block`, `allow`, `trial`, `safety check`, `lookup scope`). From A-6; computed in the UI until
  then.
- A **device** has one page, in Client Devices or UniFi Devices. Overview is what it is and gets
  now: its access, temporary allows, what the controller reports, and Preview a query. Activity is
  what its records say: its queries over time, the names asked for and blocked, and each profile
  they got with how the edge chose it (`GET /devices/{id}/protection`). On a gateway, whose page is
  its edge's, these are the tabs DNS access and Its own queries.
- A **bundle** page states its purpose and reach: "Blocks for 2 profiles · 14 devices seen in the
  last 72 h", and its delivery as a status chain (§6.4).
- **Safety checks** and **traffic alerts** are never on the same screen without their origin:
  each finding or alert carries `Origin | list check` or `Origin | traffic`, and says whether any
  device made a matching request.
- Changing a shared object shows its **impact** before saving (§6.9).

## 5. Route map

Rules:

1. Collections are plural nouns; an object is `/<collection>/$id`; an object's sub-view is a
   further segment or a `tab` search parameter.
2. **Creation never shares a path position with an id.** All create pages live under
   `/new/<kind>`. No collection is called `new`, so `/profiles/new` is simply the profile whose
   id is `new` (#123 comment).
3. Investigation state (time range, scope, filters) is in search parameters (§6.1), so Back,
   reload and shared links restore it.
4. A record opened over a list is a search parameter (`?record=…`) on the list, plus a canonical
   standalone path for links from elsewhere.
5. Ids are URL-encoded as one segment. Device keys (MACs, addresses, client names) may contain
   dots and colons; core serves the UI document for any non-asset path.

| Path | Page | Area |
|---|---|---|
| `/` | Overview | System |
| `/queries` | Query log (`?record=` opens a record) | Investigate |
| `/queries/$recordId` | Query record (standalone) | Investigate |
| `/alerts`, `/alerts/$alertId` | Alerts (Traffic, `/alerts/lists`, `/alerts/health`; on an alert `?copy=` opens an evidence copy) | Investigate |
| `/check` | Check a name (`?name=&qtype=&profile=&client=&address=`; A-16) | Investigate |
| `/devices` | Seen devices | Protect |
| `/devices/$id` | Opens the device's page, on its Activity: a record names a device by the controller's ID alone | Protect |
| `/profiles`, `/profiles/$profileId` | Profiles | Protect |
| `/profiles/$profileId/devices` | A profile's devices and activity | Protect |
| `/profiles/$profileId/trials/$bundleId` | Trial results | Protect |
| `/feed-providers`, `/feed-providers/$providerId` | Feed providers (tabs: Overview, Files with `show=review\|all`, `prefix=`, `q=`; Settings; Activity; Advanced) | Lists |
| `/feeds`, `/feeds/$feedId` | Feeds (tabs: File for a manual list, Overview, Entries, Settings, Updates, Advanced; `?update=` opens an update) | Lists |
| `/bundles`, `/bundles/$bundleId` | Bundles (tabs: Overview, Safety findings, Settings, Advanced) | Lists |
| `/safety-checks` | What is compared with each reference bundle, its findings (`?bundle=` opens one), and what is not checked | Lists |
| `/lookup-providers`, `/lookup-providers/$providerId` | Lookup providers (tabs: Overview, Settings, Activity) | Lists |
| `/edges`, `/edges/$edgeId` | Edges | Network |
| `/listeners`, `/upstreams`, `/lan-ca` | Network objects | Network |
| `/trust-stores`, `/trust-stores/$storeId` | Trust stores: each store's certificates, first expiry and what uses it; a store's page shows the certificates as core read them, "Used by" and the PEM form (`/new/trust-store` creates one) | Network |
| `/networks`, `/networks/controller` | Per-edge network, group and tag assignments, previews and controller settings | Protect |
| `/client-devices`, `/unifi-devices` | UniFi clients and infrastructure, with offered DNS access, current location and read-back status; a client's page lists its temporary allows and revokes them; a device's activity is at `/client-devices/$edgeId/$id/activity` | Protect |
| `/dnssec` | DNSSEC audit (`?outcome=`, `?result=` opens a result); in the Network group of the navigation | Investigate |
| `/system`, `/system/queues`, `/system/logs` | Status, queues, application logs | System |
| `/secrets` | Secrets: which have a value, what uses each, names used but not stored | System |
| `/settings` | Settings (tabs: Identity, Access, Retention, Alerts, Audits, Downloads and lookups; apart from the form: Password, Backup and restore) | System |
| `/history` | The change journal for every object (A-32) | System |
| `/browser-extension` | | System |
| `/new/<kind>` | Create: `/new/profile`, `/new/bundle` (`?purpose=`), `/new/feed` (`?start=manual\|import`), `/new/feed-provider` (`?start=preset\|url\|module`), `/new/lookup-provider`, `/new/network` today; `listener`, `edge`, `upstream`, … as their areas land. Each is its own route, declared by the area that owns the kind. | owner of the kind |

Rows without a page yet (`/system/queues`, `/system/logs`) are reserved names, not routes.

Redirects kept for old links: `/query-log` → `/queries` (with its `window` and `qname`
read into the new names),
`/profiles/$id/trial/$bundle` → `…/trials/…`. Old pages keep their current paths until their
area replaces them; `window=` is still read where `range=` is expected.

**Routes are typed.** Each area declares its routes in `src/routes/<area>.tsx` with `page()` and
`moved()` (`routes/route.tsx`); `routes/index.ts` lists the areas and `router.tsx` assembles
them and registers the router's type. Every `Link`, `navigate` and `useSearch` with a literal
target is then checked by the compiler: an unknown path, a missing parameter or a search value
of the wrong type does not build. A target held in a `string` variable is not checked, so
`routes/routes.test.ts` also resolves every literal target in the sources against the route
tree. A page's `validateSearch` is the single reader of its URL state.

## 6. Shared interaction patterns

Each pattern has one component or module. Pages do not re-implement them.

### 6.1 Time range and scope (`lib/time-range.ts`, `patterns/investigation.tsx`, `patterns/time-range.tsx`, `patterns/scope.tsx`)

One model for charts, totals, top lists and records (#123, #130). A page calls
`useInvestigation({ sources, windowsOnly })` once and takes everything from its result: the
interval, what a read sends (`bounds()`), whether and how often reads repeat
(`refetchInterval`), the part of a query key that names the range (`key`), the search of a link
that keeps the context (`linkSearch(scope)`), `selectSpan` for a chart, the retention of each
source, and the props of the range bar. Panels cannot disagree because none of them reads the
URL itself. `parseInvestigationSearch` is the one parser of range, zone and edge; a page's own
search type extends it.

- **Model.** A range is *relative* (`15m`, `1h`, `6h`, `24h`, `72h`, `7d`, `today`,
  `yesterday`) or *absolute* (`from`, `to` instants). A single contiguous interval.
- **URL.** Relative: `?range=1h`. Absolute: `?from=2026-11-29T06:36:52Z&to=2026-11-29T06:41:10Z`
  — always UTC instants with seconds, so a link means the same interval in every timezone.
  Scope: `edge`, `device`, `profile`. The picker's **Copy link** menu offers "this moving
  window" and "exactly this interval" (the relative range resolved now).
- **Resolution.** A page resolves the range to one `[from, to)` pair and passes that pair to
  every panel, so totals and records agree. Absolute ranges never move.
- **Live and Paused.** A relative range is **Live** by default: the interval moves forward, reads
  are sent without an upper bound, and they repeat every 30 s (and when core's events say so).
  **Paused** holds the interval as it was at that moment: reads carry both bounds, are not
  repeated, and nothing newer appears until the reader resumes. An absolute range has nothing to
  follow. A page whose reads take only a preset window ending now (`windowsOnly`, until A-1)
  cannot hold an interval, so its bar says **Ends now** and offers no pause.
- **Timezone.** Shown in the picker ("Europe/Berlin, UTC+1"), default the browser's, switchable
  to UTC (a per-browser preference). A link made while reading in UTC carries `tz=utc`, so
  `today` and typed times mean the same to whoever opens it; without `tz` the reader's own
  preference applies. `today`/`yesterday` are midnight-to-midnight in the display zone, built
  with calendar arithmetic so a DST day is 23 or 25 hours and the instants sent to core match
  what is displayed. A typed time that the clock change skipped, or that happened twice, is said
  to be so next to the field; UTC is how the second occurrence is chosen.
- **Retention.** The picker knows the retention of each source the page reads (the query log,
  the metrics) and never merges them into one figure. Presets longer than what is retained are
  disabled with the reason; an interval reaching past it is accepted and labelled per source:
  "The query log before *T* is not retained (kept for 7 d); the start of this interval is
  missing there."
- **Resolution honesty.** A chart states its bucket under it ("Each point covers 5 min") and the
  zone its axis is in. Second-precision selection never implies per-second samples.
- **Carry-over.** `linkSearch(scope)` builds the search for a link; drilling from a chart or a
  count into records keeps the same interval, zone and scope. Dragging across a chart selects
  that span: on a page that can read an exact interval it becomes the page's range; on a
  `windowsOnly` page it opens Queries with the span, which can.
- **Until A-1:** absolute ranges reach `/logs` only. Pages whose reads take only preset windows
  offer those presets and say "Ends now".
- **Default.** An investigation page opens on the last 24 hours, Live, unless its URL names a
  range. The default is not written into the URL.

### 6.2 Paired key/value badges (`patterns/pair-badge.tsx`)

`Format | Adblock`, `Category | Security`, `Bundle | block-common`. Used wherever a value would
otherwise stand without its field. The key is muted text, the value normal weight, separated by
a rule; the whole badge is a link when the value is an object. Meaning never depends on colour:
a tone (neutral, attention, critical, ok, observing) only adds an icon and a border. A group of
badges wraps; it is read by screen readers as "Format: Adblock". No label syntax is asked of
users.

### 6.3 Fields, effective value, provenance, inheriting (`patterns/field.tsx`, `patterns/setting-field.tsx`)

A `Field` is a label, help that is always visible, the control, and its error. Help is a sentence or
two. What is true but not needed each time (what core still gets of a query it does not log) goes
under **Details** (`Details`, a term's `details`), closed until asked for. The control is a
function of the props the field hands it (`id`, `aria-describedby`, `aria-invalid`,
`aria-required`), spread on the focusable element itself, so a screen reader announces label,
help and error with the control and never with a wrapper. "(required)" stands beside the label,
not in it. `SettingField` is a `Field` with provenance.

In a form section a field is a row: its name with the value's source under it on the left, its help
and control on the right, so a section's names and sources read down one column. Where the section
is narrow (a phone, a dialog) the two stack. A field that is all of its section keeps its label
for a screen reader only (`labelHidden`) and takes the section's width.

Every setting shows the value in effect and, under its name, where it comes from: **Overridden**,
**Inherited from** preset _name_, **Picket default**, or **Managed by Picket**. Never "Not set". An
overridden one has **Inherit** under its control, with the value that comes back and its source
("Answer anyway, Picket default"). A list of choices marks the one that would be inherited
("Security (preset)"). An object that stores its defaults as a copy (a listener, a bundle's
sizing: `copied`) does not follow a later default, so it says **Changed** or **Default**, with **Use the
default**.
Saving unrelated edits never turns an inherited value into an override: an object that stores its
intent is sent its overrides only. Effective values that depend on runtime context say so instead
of showing a schema default. A collapsed form section lists the consequential settings inside it
that are overridden (or differ from the default, below), and any warning or validation error inside
it, so a section explains behaviour without being opened.

A block of settings that may be off (an optional object in a module's schema, such as a `dns`
provider's Self test) is switched like every on/off setting: the app's Switch, named by the
block's label and saying "On: with the settings below" or "Off", the block's fields shown while on.
Off stores null, which over a preset's block is an override, with its source and Inherit
for the whole block. A choice of a few values is `Choice` (radio rows, as a protocol or a
strategy), a preset's two-value parameter included.

**Live defaults (A-11: lookup providers, upstreams, upstream groups, feed providers, feeds, profiles, edge settings)**
(`features/lists/inherit.ts`, `features/lists/live.tsx`; `useListsForm`'s `inherit` for lookup
providers, feed providers and feeds, `liveFields` for the upstream and group forms). An entity that adopts live defaults stores its intent (#12, decision
record 0220): its managed fields (identity and the preset reference `{id, params}`) and the fields
set on it. Core resolves the rest from Picket's code defaults and the preset it names, on every
read, and a release that changes a default or a preset changes every entity that inherits it. The
form reads the entity's `/resolved` view and shows `effective`; it keeps what is set here beside
the values (the leaves of `stored` outside the managed fields; lists, scalars, `null` and a value of
another type are leaves, and so is an object a kind declares one: a feed provider's `trigger`, a
feed's `modes.dns`). An edit sets the leaves it changed and nothing else; inside a declared leaf, the
whole of it, and Inherit there brings all of it back. **Inherit** removes
what is set at the path and inside it and puts back the inherited value; a save sends the managed
fields and what is set here as a sparse object, `null` included as a value. "Save mine over it"
merges the stored intents path by path, and a save checks that the stored intent is still the one
the draft started from. Intents are compared strictly (`sameJson`): an explicit `null` is a value
set here, never the same as a key left out.

How it looks, the same on every page whose settings inherit, Settings included:

- **Every inheritable field is editable.** An inherited value shows muted in its control
  (`data-live="inherited"`). Typing or choosing a value overrides it at once; there is no unlock step.
- **Overrides stand out**: a bar at the section's edge beside the row (`data-live="override"`),
  "Overridden" under the name, and Inherit under the control.
- **Each section's head says where its values come from**, open or closed: "2 overridden · 3 from
  preset · 1 default".
- **"Inherits from"** (`InheritsPanel`) is one line above the settings: the chain — Picket's
  defaults → Preset: Quad9 (`quad9`) → this group (2 overridden) — and, while there are overrides,
  **Compare overrides** (`patterns/overrides.tsx`): each override beside what it would inherit, with
  Inherit for one or all of them, as one change of the draft. More is said under it only when it has
  to be: why a named preset is not applied (`preset_problem`), what saving a chosen one does. Where a
  kind has presets, its **Preset** menu (`PresetMenu`) has **Change preset…** (the presets with their parameters, previewed through core's
  draft endpoint before anything is saved, listing each inherited value that changes and which ones
  are overridden and keep their value) and **Remove preset** (confirming what stops being inherited,
  from core's view of the draft without it, and, for a group, that its members go). Both change the
  draft; the save sends the reference. A new entity chooses its preset in a "Start from" section
  instead.
- **The save bar says what a save does to the overrides**: "Unsaved changes · 1 new override · 2
  back to inherited".
- **What is the object's own choice is no override**: a `dns` provider's upstream group, a group's own
  upstreams and the members it leaves out.
- A preset is always named **"Preset: _title_ (`id`)"**, never "Inherits from _title_" (next to an
  object of the same name that read as one object inheriting from another), and the name links to
  the preset's entry in the **preset picker** (`features/presets/preset-link.tsx`).

Lookup providers: a new provider names its preset by reference only; `POST
/lookup-modules/{module}/resolve` with `{preset}` says what it inherits, and the draft follows it
under the paths set here. A module setting shows where its value comes from under it. **Inherit
the whole connection** saves the intent without the module settings at once, keeping the
upstream group a `dns` provider names. A `dns` provider's servers are an upstream group and only
that (`servers_group_only`): one required group picker, no server list and no transport (it
follows the group's members). Its "New upstream group" starts on the group preset of the same
service as the provider's preset (`quad9`, `nextdns`).

Feed providers (`features/feed-providers/inherits.tsx`, `settings.tsx`; #70): the provider's page
shows the chain (Picket's defaults → Preset: OISD big (`oisd-big`) → this provider), **Change
preset…** (the feed presets of its module, previewed through `POST
download-modules/{module}/resolve`) and **Remove preset**, which keeps what the preset gave, set
here, so the provider goes on reading the same files on the same schedule. Each module setting and
the trigger show their source under them, with Inherit; the trigger is one value (`FEED_PROVIDER_LAYERS.leaves`).
`files` and `exclude` are the provider's own: a preset's were copied once, at its install, and the
feeds a `files` entry adds take its settings as their own. A new provider asks core what a provider of
the chosen module inherits, and choosing another module puts its defaults in place of the old
module's settings.

Feeds (`features/feeds/feed-page.tsx`, `new-feed.tsx`, `settings.tsx`, `rule-handling.tsx`; #70): the parsing settings and update
gates show their source by core's view (`GET feeds/{id}/resolved`), with Inherit; the
three keep-or-drop choices are no longer compared with their defaults. The format is the feed's own;
a format chosen in the draft is resolved through `POST feed-drafts/resolve` (a plain list's names
match exactly unless set otherwise), and a `domains_as` set here goes when the format is no longer
`plain`. A rule type's mode and its expiry are one setting with one source and one Inherit; a mode
that does not keep adding drops the expiry. A new manual list sends only what is set on it, and a
`files` entry's feed settings leave an option "not set" out rather than sending `null`. The Review
tab's Turn off and Delete change a feed's or a provider's own fields from its stored intent.

Upstreams (`features/upstreams/upstream-page.tsx`): a standalone upstream may name an upstream
preset (a service's address by slot, over DoT or DoH); protocol, address, port, TLS name, path,
operator and block page addresses each show their source with Inherit; the name stays the
upstream's own. A group's member (`owner`, `<group>--<slot>`) is read-only: a banner says it is a
member of the group, built from its preset, and how to leave it out; there is no Save or Delete.
The Upstreams list badges members "From group _X_" after the admin's own upstreams.

Upstream groups (`features/upstreams/group-page.tsx`): a group may name a group preset. The
preset's members are read-only rows (slot, address, protocol, TLS name, a link to the member),
each with **Leave out / Include** (`exclude`); the group's own upstreams are a separate ordered
list (the stored `upstreams`); strategy and the cache setting show their source with Inherit. The
group picker lists each group by name and id, with its member count, transport and preset badge;
**New upstream group** starts from a preset choice (the group presets, or "Start empty"), its
parameters, a name and id, and a preview of the members core will build. The API gives a group's
members by id only, so a member core has not built yet (a draft's, one left out) is described from
core's view of its upstream preset (API-NEEDS A-11, "Upstreams and groups").

**The preset picker** (`features/presets/preset-picker.tsx`): the presets a page's objects can
start from, in a sheet over the list, opened by the same **Presets** button in the header of
Upstreams (groups and single upstreams), Lookup providers, Feed providers and Feeds (the presets
that make a manual list). `?presets=all` opens it and `?presets=lookup-dns-quad9` opens it on one
preset, where every preset badge leads. An entry says what the preset is (core's `description`)
and **Used by** (from the entity lists' `preset` fields), and starts an object from it: **Use**
opens the create page with the preset chosen (`?preset=quad9`, with `module=` for a lookup
provider), **Install** or **Restore** sets a feed preset up in place and keeps what it did under
the entry. **Details** has the parameters and what it sets: a group preset's members and an
upstream preset's endpoint from the draft endpoints with default parameters (a NextDNS preset once
a profile ID is typed), a lookup preset's settings from `POST lookup-modules/{module}/resolve`, a
feed preset's provider and feeds. Core is asked for them only when Details opens.

Profiles and edge settings (#71) keep their own forms: `$overrides` in the form's values holds the
paths set here (`features/profiles/model.ts`, `features/edges/settings.tsx`), a change sets its
path, Inherit takes it out and writes back what core says is inherited, and a save sends the
managed fields and those paths only.

**Elsewhere, until A-11 covers the kind** (`lib/provenance.ts`: listeners, bundle sizing). The other kinds store a default
the same way as a value typed in and core does not say which fields the admin set.
`schemaProvenance(component, path, value)` therefore answers only what the document can tell:
**Default** when the value equals the default the OpenAPI document states, **Changed** when it
differs, with the default in words. **Use the default** writes that default back; it is
offered only where core would accept the result. What this cannot tell is a value typed in that
happens to equal the default (shown as Default), and a default that changes with a core upgrade
(the stored value stays and turns into "Changed"). A field gets no provenance where a default is
not a setting: a name, a reference to another object (a profile's upstream), or a list core
resolves (lookup providers for alerts). The **managed** and **preset** sources of these kinds are
an object's own rules and stay with its feature until A-10 serves them
(`features/profiles/model.ts` holds what Picket fixes on the DNSSEC validator's profile).

### 6.4 Saved / built / published / applied (`patterns/rollout.tsx`, `features/rollout/`)

A four-step status chain for anything delivered to edges (bundle, profile, listener, edge
configuration). Each step is done, in progress, waiting, failed, or unknown, with text:
"Applied on 2 of 3 edges". Below it, one line per edge that is not on the published version, with
the reason (offline since…, activating, unconfirmed). A build that succeeded never implies edges
run it. Feed content uses its own words (accepted, held, rejected) and joins the chain at
"Built".

**Following a change** (`features/rollout/follow.ts`) is one mechanism for every kind of change.
The page that saves calls `startFollow(key, { what, baseline })`; whichever page shows the
object next reads it with `useFollow(key)` and shows the chain for *that change* until the
reader dismisses it. Keys are `client:<name>`, `clients:list`, `settings:default-profile`,
`bundle:<id>`; an area adds its own. Rules:

- Each edge's state and why it is not applied yet are core's rollout items (`RolloutItem`: the
  edge status's `rollout`, a bundle's `edges`, A-3), worded from `reason` (`ROLLOUT_REASON`); the
  page derives nothing from events.
- An edge counts for a followed configuration change only once core names a configuration newer
  than the save (by the baseline taken before the save, or by time where the edge's status had
  not been read yet). The old configuration being applied says nothing about the change. Once
  the save's answer is in, its `effects` (`followEffects`) say which edges it changes: one it
  leaves out is "not affected", and one waiting for a bundle the save builds says so.
- Polling is bounded: every 3 s until the rollout settles, at most 2 minutes. After 45 s an edge
  with nothing new (and no `effects` to say) is said to be unaffected or unpublished, not left
  "in progress"; after
  2 minutes the page says it stopped checking and where to look.
- An **offline edge** is "Offline, not applied yet", with when it was last seen. The Applied
  stage then *waits* in words ("On 2 of 3 edges; waiting for 1 offline edge") and does not spin:
  it can take days. The rollout counts as settled when only offline edges are left.

### 6.5 Attention (`patterns/attention.tsx`, `features/attention/`)

An **attention item** is something that needs a person. It always has: what happened; the
**effect** ("previous content stays in use", "2 devices have no filtering"); what happens next
without action; the action(s). Items appear in three places with the same component: the
Overview list, the top-bar button, and the summary band of the object they concern. Repeating
causes are grouped (one item per provider for discoveries, per feed for repeated failures), with
the count shown. Informational records do not become attention items; they stay in Alerts.
An item that stands for one alert opens that alert, whose page says what corrects it. One that
stands for several opens the list of their kind, or the provider's review for new feeds.

The top bar and Overview read **one list** (`features/attention` `useAttention`), so they cannot
disagree: open alerts grouped by cause, and what waits for a person without being an alert
(configuration errors, configuration warnings, edge keys to approve, secrets without a value,
core's clock not synchronised). The list is "complete" only when every source was read; a source
that failed is named above the list, and an empty list then reads "Nothing found in what could be
checked", never "Nothing needs your attention". The count of open alerts is core's, exact
(`GET /attention` `counts`, A-20); a read of open alerts that stopped at its bound says the items
past the first 20,000 may be missing ("at least 20,000" only when core's count could not be read).
Core's `GET /attention` is a source too, for **conditions being watched**
(`features/attention/watched.ts` `watchedFromCore`): an edge that is offline, or a condition an
edge reports, whose alert has a delay that has not passed, with the time core counts from (its own
start too, A-51) and when the alert opens. While there is one, an empty list reads "No alert is
open and nothing waits for you; 1 condition is being watched", never "Nothing needs your
attention", and the top bar's button says "1 watched"; Overview names each under the list ("Edge
Garage has been offline for 40 s; the alert opens in 4 min 20 s"). What no event announces (edge
keys waiting for approval, the configuration's problems) is read again every minute.

### 6.6 Missing, stale, partial, zero (`patterns/data-state.tsx`)

A displayed number is a `DataValue`: `ok` (with the value, which may be 0), `loading`,
`no_data`, `not_retained`, `stale` (value + age), `partial` (value + what cut it), or
`unavailable` (why). Each renders differently — "0", "…", "No data yet", "Not retained", "12 ·
3 h old", "at least 20,000", "Unavailable". Charts draw gaps as gaps, shade spans where the
source was disabled or paused, and never draw a missing bucket as zero. A health statement needs
sufficient data: neither a non-zero counter nor an empty error list is "healthy" by itself.

**Trial results** (`features/profiles/trial-page.tsx`, limits in `model.ts` `TRIAL_CAPS`) are
the first figures stated under core's read limits, and set the rule for others. A total that
reached the per-hour read limit is "at least N"; a list cut at 100 rows is "100 or more", with
no share computed from it; a device count past the cap is not stated. A trial counts from when
it was added and never back-fills, so the page gives its start from the change journal, or says
the start is not among the changes read, and never implies the whole window was observed. A
bundle with no built version is "waiting for the bundle's first build", not zero. What a trial
can see follows the profile's query log, and the page says what that is now. A-19 would
let core state each of these itself.

**A held or rejected feed update** (`features/feeds/updates.tsx`, journey 4) is stated the same
way: only what core's behaviour makes true. A held update says why it waits (core's reason), that
the feed keeps what it had and the bundles stay as they are, the two ways core judges it again
(a later check that finds the same content after the confirmation time, or a newer download
that differs by no more than the change limit), that it can still be rejected then, and what can
be done now. When the hold began and the earliest time it can be confirmed are core's
(`FeedStatus.pending_update`, A-7), never the download time plus the confirmation time, which is
a different clock. An admin can **accept** the update (core applies exactly the download reviewed,
named by its content hash, judged by every gate but the change limit; the page says where the
accept stands and, when another gate rejects it, which) or **discard** it, each after a question
that says what it does. A rejected update is not tried again by itself, cannot be accepted by
hand, and says both. How each wait ended is on the update (`resolution`). An
outcome no gate judged (a download a newer one replaced, an import that went stale) has its own
words and no gate action. An update number from an alert or a link that no longer exists is
followed to the update that came of it, or said to be gone.

**Safety checks** (`features/safety-checks/`, `features/bundles/findings.tsx`, journey 3). A
finding says what it means for blocking: an entry also on a reference list **still blocks**; an
entry an allow bundle overrides **does not block** where both are used. The page works out from
the configuration which feeds are compared with which reference bundle and names the feeds that
are not checked at all (a feed is checked only where it blocks). "No findings recorded" is never
shown as "safe": beside the findings, each pair of block bundle and reference or allow bundle says
whether its check ran (core's `BundleDetail.safety_checks`, A-42): checked, with when and the
names compared; not compared, with what passed which limit; or waiting, with why. A block bundle's
findings are counted by kind and narrowed by kind on core's side (`counts`, `kind=`, A-40).

### 6.7 Graph boundaries (`charts/time-series.tsx` `boundaries`)

Charts draw labelled reference lines for three distinct things: an **alert boundary** (dashed,
with the direction: "alerts below 64 MiB for 5 min"), a **limit** (solid: "set size 65,536"),
and a **target** (dotted; user-defined, none today). Each has a legend entry with its unit and
value and "from current settings", and the panel header shows current value, boundary and
headroom in words. A crossing is not called an alert; when an alert of that kind is open the
panel links to it. No boundary is drawn for metrics without a meaningful one (blocked share).
Boundaries come from core (A-2).

Until core serves them, a page draws only a boundary whose value it reads from the settings
(Status: the evidence storage limit, with "Latest 49 MiB of 128 MiB (38 %); 79 MiB left"). Where
an alert exists but its level is not served (the disk), the chart draws no line and no copied
constant, and says so under the chart together with whether that alert is open and how long its
condition must hold (`features/status/status-page.tsx`).

### 6.8 Relevant controls only (`patterns/form.tsx`)

A form renders the controls that apply to this object: block-only tuning is absent on a reference
bundle; "browser changes" is absent on a plain-domain feed. A control that applies but cannot be
changed here is shown read-only as "Managed by Picket" with the reason. Sections are **Basics**
(always open) and named advanced sections (collapsed, with the summary of §6.3). Labels are never
duplicated with their field identifier; rule syntax (`$client`) appears only in help for people
who write rules. Applicability comes from A-10 and A-12; the known cases are encoded in
`lib/terms.ts` until then.

**A feed's format** (`lib/feed-formats.ts`). The formats offered are core's `FeedFormat`, and the
list is tied to that type so a new one cannot be missed. A provider's feed is read as one of the
formats its provider's download module writes (`download-modules` `formats`; core refuses
another): the new-provider form, a provider's file entries, the feed's own settings and the
format picker of "Add as feed" offer only those, and say why when they are fewer than every
format ("alphamountain_threat_1000 writes plain files, so its feeds read them as that."). A new
file entry starts from the module's `default_feed`; the picker starts on that feed's format when
the module writes it, else on the first it writes. A format already saved that the module does
not write stays in the list, marked, and core's refusal of it is shown at the format.

**Steps** (`patterns/steps.tsx`). The settings of a profile, a lookup provider, a feed provider, a
feed and an edge are laid out by what the object does, not as one long form: a card for each part,
and the open part's settings beside the cards (below them on a narrow page).

- A card says what its part does now, in a sentence of the values in effect, the draft's included
  ("Asks q9 before answering, for 150 ms at most"). Under it: how many of its settings are
  overridden, and whether it holds problems, a warning, unsaved changes or text that is not in the
  form yet. So nothing in a part that is out of sight goes unseen.
- Where things happen in an order, the cards are drawn in it, with what happens at the same time
  grouped, and what they lead to at the end. The order is the code's, named at the head of each
  `features/<area>/steps.tsx`; a change to the pipeline changes the cards.
- A card is a link (its part is in the address), so Back, a reload and a shared link keep the part
  open. What it says can be selected and copied.
- Beside the cards, the open part stays in view while they are scrolled through, and one taller than
  the window scrolls by itself. Below the cards, on a narrow page, choosing one scrolls to it.
- Every part stays mounted. `focusField` opens the part a field is in before focusing it: the error
  summary's links use it, and anything else that leads to a field must.
- Inside a part no section is collapsed. A page that creates an object has no cards: it shows its
  sections one after the other, the advanced ones collapsed.

Objects with a handful of settings (an upstream, a group, a forward zone) keep one form.

**The form shell** (`patterns/form-shell.tsx`). `useFormState({ initial, validate, save })` holds
a form's values, what is unsaved, and its errors by field: the form's own checks after the first
save attempt, and core's (`ApiError.fieldErrors()`, also for a path inside a list such as
`macs.0`). `FormShell` frames it:

- a **summary** of what keeps the form from being saved, focused after a failed save, each item
  a link that focuses its field (§8.6); a failure that belongs to no field is said there too;
- the **save bar**, which stays in view, with "Unsaved changes" and *Discard changes*;
- **the object changed elsewhere**: at save (core's 409, or the client's own stale check) or
  under an edit in progress, the form keeps the edit and offers *Load the latest* or *Save mine
  over it*. A form without unsaved changes follows the saved value silently. A save that was
  refused keeps saying "Not saved" when the changed value then arrives under the edit; it is not
  replaced by the milder "changed while you were editing";
- unsaved changes count as a draft: leaving the page asks first.

**One form across tabs.** An object is edited on one tab, Settings: two tabs over one set of cards
would be two ways to the same place. The page holds its `useFormState` above its tabs. Tabs are links,
so the page's draft guard is `usePageDraftGuard({ staysOnPage: true })`: a move that keeps the
pathname passes, leaving the page still asks. The rules that keep one draft honest over several
tabs:

- a tab that holds unsaved changes or problems says so in its label, and a problem's link in the
  summary switches to its tab and opens the part its field is in before focusing it;
- `FormShell` frames the Settings tab always, and the other tabs only while the form has
  something of its own to show (unsaved changes, a save in progress, a conflict, a failure), so
  a read-only tab never carries a lone Save button, and unsaved changes are never out of sight;
- what saving changes (§6.9) is stated beside the save bar on every tab while there are unsaved
  changes;
- an action that is not part of the draft (Enforce on a trial's page) never merges with one: it
  reads the object, states its impact, and when the object changed in the meantime it reads
  again and asks again;
- a tab's own content is never inside the form. A tab has forms of its own (a search, a
  backtest), and a form inside a form submits the outer one; `FormShell` answers only its own
  submit as well. In the Lists area (`EditFrame`) the form's summary, conflict choice and save
  bar sit above another tab's content while the form has something to show, and that content
  keeps its place in the tree whether the form shows or not, so a save or a discard made from
  another tab does not mount it again;
- an action on another tab that writes the object itself (a bundle's feeds, taking a provider's
  file, deleting a provider's feeds, resetting a lookup provider's connection to its preset) is off while the draft
  holds changes, with the reason where it is ("Save or discard your settings changes first"):
  done under a draft it would read as a change made elsewhere, and saving the draft over it
  would put the old lists back.

**Typed inputs** (`patterns/inputs.tsx`): address and range lists, a duration as a number with a unit, a schedule as presets or a cron
expression with its next run in words. Free text remains where the domain needs it.

### 6.9 Change impact (`patterns/impact.tsx`)

Before saving a change to something shared, the page says who is affected: profiles, clients,
devices seen recently, edges — including effects beyond the current filter ("this profile is
also used by 3 other clients"). `ImpactNote` is that statement beside a staged change, with what
is not known said as such. `ConfirmImpact` is the confirm step of a delete or rename: it lists
the consumers first, and says when they could not be read instead of claiming there are none.
After saving, §6.4 and §6.13 take over. What the consumers are comes from the feature until A-6
serves references.

A profile's reach (`features/profiles/data.ts` `useReach`) is core's count of the devices whose
queries got it in the last 24 h, and of those that named it in a DoH URL or DoT name
(`GET /profiles/{id}/reach`), stated in every statement of reach ("could not be counted" when the
read failed); the endpoints themselves are
listed on the profile's Overview. A protection change is put in
words from the saved value and the draft by one function (`changeLines` in
`features/profiles/model.ts`): what starts to block after Save, what a changed block order
changes and what it does not, what a trial records and that it changes no answer. It is used by
the note beside the save bar and by the question asked before saving over someone else's
change. Enforcing a trial is offered in two places (staged in the draft on Settings, confirmed
at once on the trial's page); both use one transform (`enforceTrial`) and one statement of whom
it reaches (`reachLines`), so they cannot disagree.

**Deleting a Lists object** (`features/lists/delete.tsx`). Where core would refuse (a bundle or
a lookup provider a profile names, a provider that still has feeds), the page names what refers
to it and where to change that, and offers no Delete. Otherwise the confirmation says what goes
with it: a feed leaves the bundles named, and its file is added to its provider's excluded files
so it does not come back.

**Changing how a feed's file is read** (`features/feeds/feed-page.tsx`, `data.ts`
`replacesEntries`). A save that reads the file as other entries replaces all the feed has, so it
is said beside the save bar and asked before it is sent. What counts is what the format reads
with (`lib/feed-formats.ts` `readsAlike`, as core compares): another format, or a plain list
whose names match another way. Spelling out a default (a plain list's names matching exactly) is
the same reading and neither warns nor asks. The warning does not promise that an export can be
merged back: Import takes an export only into a feed that reads the same way, so for a
provider's feed it names the two ways that work (change the settings back and merge, or import
the export as a new manual feed and add it to the same bundles). The import dialog shows the
format an export's entries were read in (the export declares it, and between a format edit and
its re-read that is not the feed's own), compares it with the feed's as core does, and does not
send an export core would refuse; when two plain lists differ, it names both ways of matching.

**Reviewing what a provider found** (`features/feed-providers/review.tsx`, journey 9). What
waits is read from the configuration, by core's own rule: a provider's feed that is on and in no
bundle. Nothing leaves the list by an alert being acknowledged or paged away, and a feed leaves
it only by being put in a bundle, turned off or deleted. A decision about several feeds is one
change wherever core has one: several feeds join a bundle with one save of the bundle; several
are deleted with one save of the provider, after a preview that names them, says how many of
the provider's 256 excluded files will be used, and that deleting makes room for files that got
no feed, which then appear here. The preview lists what core says the save deletes: the save is
first sent without its confirmation, core refuses it and names every feed it would delete, the
chosen ones and any other feed the provider no longer selects, and nothing changes until the
reader confirms that list. An action takes the rows that are listed and no others: each view
("Its feeds", "To review") has its own selection, and a row that left the list is not acted on.
After a decision the outcome is text on the page and takes the focus, since the rows it was
about are gone; it counts what core did, and says nothing was deleted when nothing was sent. A
dialog opened without a trigger returns the focus to what opened it when it is cancelled. Files the provider selects that got no feed (past
its cap, or at the installation's limit) stay listed under their reason as "the first N of M":
core keeps only some names (A-41). Under "Every file listed" such a file is selected already, so
its row does not offer "Add as feed": it says why it has no feed as far as those alerts tell
(the provider's cap, the installation's limit, possibly one of the files core did not name, not
made yet, or not known because the alerts could not be read) and links to what makes room. In
Needs attention the provider's skipped files are an item of their own, not one more new feed;
both open the provider's review. A settings save that would stop selecting feeds is refused
by core first; the form then names those feeds and asks before sending it again.

### 6.10 Live refresh, context and drafts

- Data follows core's events; polling is the fallback while the socket is down.
- Lists keep loaded pages and expanded rows by stable key; a refresh adds new rows at the top
  behind a "n new" marker when the user has scrolled, rather than shifting what they read.
- A dirty form keeps its draft when its data changes underneath and offers **Reload** or **Keep
  my changes** (`lib/merge.ts`); a clean form follows. Navigating away from a dirty form asks.
- Open sheets, selected tabs and the time range are URL state and survive reload.
- A core update never reloads the page by itself; a banner offers it.
- With #142: an expired session opens a sign-in sheet over the page; drafts stay in memory.

### 6.11 Explaining a decision (`features/queries/record.tsx`, `reason.ts`, `evidence.tsx`)

A query record leads with one sentence — decision, device, profile and why that profile — then
"what decided": the rule, its feed and bundle, or the lookup provider and verdict; then actions
with their reach; then evidence (reply, upstream answer, timing, checks, versions). Each
explanation is labelled with what it describes: **At the time** (the record, the versions the
edge ran) or **With today's lists** (a fresh check), never mixed (A-17). Timing is a waterfall
when a trace exists (A-18) and plain figures otherwise; unavailable parts say why.

### 6.12 Collections (`patterns/collection.tsx`)

`CollectionTable` is the one table of the UI. Each column says what it is to the row:

- `primary` — what identifies the row; `status` — its state or the reason for it; `action` —
  its main action. These are visible at every width.
  One exception a page can ask for: `hiddenBelowSm` on such a column, when the page shows the
  column's value inside another column at phone width (an allow's state under its name, where a
  name, a state and an action do not fit side by side). The column's cells are `display: none`
  there, and the row's disclosure neither spans nor lists it.
- `detail` — everything else. It is a column from the breakpoint it names (`from`) and, below
  that, a line in the row's disclosure ("More about *name*"), which lists the folded columns as
  label–value pairs. Nothing is lost and nothing scrolls sideways.

It is one table in the DOM at every width, with header cells. Below `sm` the column widths are
set rather than measured, so the table is exactly as wide as the screen whatever a cell holds.
Sorting is a button in the header cell with `aria-sort`; selection adds a checkbox column and a
bulk bar ("3 selected", the actions, *Clear selection*) above the table; `more` is the
load-more row for a paged list. Filters are the page's, in its URL state (§5); the table does
not own them. A row that opens a detail keeps a real link in its primary cell for the keyboard
and for "open in a new tab".

### 6.13 The outcome of an action (`patterns/outcome.tsx`)

An action reports its outcome where it was taken, and the report stays: `useOutcome().run()`
shows "Saving…", then what was done, or what failed with every issue core named, until the
reader dismisses it or acts again. A failure is an alert; a success is a status. Toasts are not
used for outcomes: one that is gone in a second cannot be read, and an error that names three
issues does not fit one (#123). After a save that goes to the edges, §6.4 shows the rest.

## 7. Design system

### Layout stability

Keep the background and its scroll position steady while overlays open and close.
Reserve space for the page scrollbar and for controls that load asynchronously.
Handle scroll locking in the shared UI so individual screens never need to offset
the page. Check movement during transitions as well as the final layout, with both
space-consuming and overlay scrollbars.

### Visual tokens

Tokens are CSS custom properties in `src/index.css`, exposed to Tailwind 4 through `@theme`.
Components use tokens only — no literal colours.

- **Colour roles.** `background`, `card`, `popover`, `muted`, `border`, `foreground`,
  `muted-foreground`, `primary`; status roles `ok`, `attention`, `critical`, `info`,
  `observing`, each with a `-surface` (tinted background) and `-foreground` (text on the
  surface or on the page) pair; chart series `chart-1…6` and `chart-boundary`.
- **A profile's colour** is the profile's own setting (`ProfileDef.colour`, core's list), shown with
  `data-profile-colour` beside its name. Its eight hues lie between those of the status roles, so a
  profile never reads as working or failed. A new profile starts with one that no other has.
- **Contrast.** Text tokens meet WCAG AA (4.5:1) on every surface they are used on, in both
  themes; non-text UI (borders of inputs, focus ring, chart lines) meets 3:1.
  `src/theme.test.ts` computes the ratios from `index.css` and fails on a regression. This
  covers the tooltip report in #123: tooltips use `popover`/`popover-foreground`.
- **Dark mode** is a full token set under `.dark`, chosen for the same contrast, not an
  inversion. Theme choice: light, dark, system; applied before first paint.
- **Typography.** System UI font stack (no web fonts: the CSP allows none). Scale: page title
  20/28 semibold, section title 15/22 semibold, body 14/20, secondary 13/18, caption 12/16.
  Tabular figures everywhere; `font-mono` for names, addresses, rules and ids. Numbers align
  right in tables. Inline monospace text inherits the surrounding size. Chart labels use the
  caption scale and code editors use the secondary scale.
  The classes are `text-title`, `text-section`, `text-body`, `text-small`, `text-caption`.
- **Density and layout.** 4 px spacing unit; content max width 1600 px; cards for sections,
  tables full-bleed inside cards. The app shell sets the width for collection, detail and create
  pages and their tabs. Limit individual fields and reading text within that shared width.
- **Tables at phone width.** One table, no horizontal scroll at 390 px. The identifying column,
  the status column and the row's primary action are always visible; lower-priority fields are
  reached through the row's disclosure or the record's page (§6.12). Filters wrap, and the
  summary band stacks. Nothing scrolls sideways except code, the figures table under a chart
  (inside its own box) and the technical tabs of pages not rebuilt yet.
- **Icons** (lucide) always accompany status colour; never colour alone.
- **Motion.** Only state transitions (sheet, popover); none on data refresh. Honours
  `prefers-reduced-motion`.

## 8. Accessibility rules

1. Every interactive element is reachable and operable by keyboard; focus is visible (2 px ring,
   3:1). Sheets and dialogs trap focus and return it.
2. One `h1` per page; sections are headings; landmarks `nav`, `main`, and a skip link.
3. Status is text plus icon; colour only reinforces. A chart has a `role="img"` label, a legend
   in which each series has its own dash pattern besides its colour, the bucket size and zone
   in words, its boundaries listed as text, and its figures as a table ("Show these figures as
   a table"). A decision keeps its colour on every chart (`DECISION_COLOR`), whatever order the
   series come in.
4. Live updates use `aria-live="polite"` for attention changes only — never for every refresh.
5. Tables have header cells and an accessible name; a row's folded fields keep label–value pairs.
6. Form fields have visible labels; help and errors are described-by on the control itself
   (§6.3); errors are summarised at the top of the form, and the summary takes focus after a
   failed save (§6.8).
7. Text from outside core is rendered as text with control characters escaped (`SafeText`).
8. **Target size.** Where the pointer is coarse (touch), every button, input, select and tab is
   at least 36 px high, and an icon-only button as wide; a checkbox or switch keeps its size and
   its touch area grows around it. One rule in `index.css` does this for every control, so no
   component decides it. With a mouse or trackpad, compact controls stay (28 px and up; WCAG
   2.2's minimum is 24 px). The rule follows the pointer, not the width: a narrow desktop window
   keeps compact controls and a tablet gets large ones.

## 9. Acceptance journeys

The redesign is accepted when each journey can be completed without knowing schema field names
and without leaving Picket. A journey names where it starts, what the person must be able to
learn, and where it ends. Journeys 1–3 are implemented and tested in phase 0; of journey 7, the
shared interval, the shareable link and the span selection are, on the pages that exist; of
journey 9, adding several feeds in bulk is.

1. **Why was this blocked, and what can I do?** From Queries (or a device), open a blocked
   request. Learn: the decision; the device, its profile and why that profile; the rule, feed
   and bundle (or lookup provider) that decided; whether this describes the time of the request
   or today's lists. Act: allow permanently with the affected profiles named, or see how a
   temporary allow is made; follow links to device, profile, bundle, feed. *(#123, #183)*
2. **What protects this device, and how do I change it?** From Devices, open a device. Learn: its
   effective profile and the reason; what that profile blocks; what it actually used recently.
   Act: assign another profile, seeing who else the change touches, then watch it go from saved
   to applied on each edge. *(#123, #129)*
3. **Add a provider's list and follow it to the edges.** From a feed, add it to a bundle in
   place. Learn: which profiles and devices this reaches; build progress; published version;
   which edges apply it and which are unconfirmed and why. *(#123, #119)*
4. **A feed update was held.** From Overview's attention list. Learn: which gate, the observed
   change against the limit, that previous content is still in use, when Picket retries and what
   confirms it. Act: wait, check now, or accept/discard if supported; see the outcome in history.
   *(#126)*
5. **Evaluate a bundle before enforcing it.** From a profile (or a device). Learn: what a trial
   does and does not do; its coverage given the profile's query log; would-have-blocked
   matches by name and device; whether results are complete, pending or partial. Act: keep
   observing, stop, or enforce — with affected clients and devices named — then follow it to
   applied. *(#128, #129)*
6. **Something is wrong — where?** From Overview. Learn within one screen: edges offline or
   behind, failed builds, held updates, failing providers, components waiting and why. Follow one
   item to its object, its history and (A-23) its application logs for the same interval.
   *(#123, #130)*
7. **Investigate an incident interval.** Select 06:36:52–06:41:10 on a chart. The same interval
   and edge/device/profile scope applies to totals, top lists and the query log; the link can be
   shared and reopened unchanged; a relative link stays relative. *(#123, #130)*
8. **Set up a listener on an edge.** Choose interfaces from what the edge reports, with addresses
   and freshness; see per-edge validation for a listener on several edges; handle a planned or
   offline interface deliberately; watch it apply. *(#125)*
9. **Review what a provider discovered.** One attention item per provider. Review new feeds
   together, add to a bundle / disable / delete per feed or in bulk; skipped files remain visible;
   nothing unresolved hides behind a completed review. *(#123)*
10. **Understand and tune an alert.** From a chart with a boundary or from an alert: see what the
    boundary means, the delay before alerting, the effective value and its source; change the
    delay with a typed control, restore the default. *(#127)*

LAN CA rotation (#123 comment, #160) is covered by the Network area's own acceptance: the page
states which connections a zone change interrupts and how to recover if this browser loses
access; edge certificate rollout is shown apart from device trust. The new root cannot be
installed first: core makes it inside the request that changes the zones
(`lanca/rotation.rs`), and with `web.tls` managed (the default) core's web certificate comes from
it at once. So the page says this before the change, lists the ways back in (the browser's
certificate warning, the optional `downloads.http_port` and `lanca/ca.crt` in Core's data
directory), holds the new root from the authenticated response to save or copy, and asks
before the page is left without it.
With `web.tls` `file` or `off` the browser is not affected and the page says that instead. Names
in use the new zones would not cover (`web.names`, listeners' LAN CA names) are listed before the
change, as core refuses it (API-NEEDS A-33 would put the new root in core's answer).

A rotation keeps no previous root and nothing waits for the edges (#160, decision record 0041), so
the page has no "previous root" and no state in which the zones cannot change, other than core's
clock not being synchronised. **Edge certificates** is a table of the assigned listeners with a
LAN CA certificate, one row per listener and edge, from `lanca.listeners`: the listener and its
edge, its state in words (Current root, Another root, No certificate yet, Edge offline; never
colour alone), the root it serves, and what happens next. A `lanca_served` event reads it again;
nothing polls. The table says nothing about devices, and it holds nothing up: the confirmation of
a zones change lists the listeners that are offline or not on the current root ("this does not
hold the change up") and offers the change all the same. A listener that stays off the current
root is the alert `lanca_listener_other_root`, linked from the table.

**An edge's release.** The edge page compares no versions: core says what brings the edge and
core back to one release (`EdgeStatusView.release_state.next`, #184), and the page words it
beside "Offered by core". `update` and `automatic` offer **Install update** (an update the edge
would install by itself can be asked for now); `updates_disabled` offers nothing and says the
edge's own configuration file turns updates off; `downgrade` (the edge runs a newer release
than core offers, after core was rolled back or the edge was updated alone) offers **Downgrade
to …**, which opens a confirmation naming both releases, that it replaces the newer one and
that core never does it by itself, and only then sends `POST /edges/{id}/update` with
`downgrade: true`. An ordinary update that core answers with `409` is read against the edge's
status again: when the edge turned out to be newer the same confirmation opens ("Core did not
request the update…") and the outcome stays on the page; any other `409` is core's refusal in
its own words.

**A listener draft on its edges.** Core checks the draft (`POST /listener-checks`, #125) once
the address, the interfaces and the chosen edges have stood for a moment; the form words the
answer per edge. "Nothing in the way" is said only of an edge whose current report holds
everything the draft names; a missing interface or address is a problem with what follows from
it; what core could not check is "Not known", with why (no report yet, the edge cannot list its
interfaces, it is offline, its report is cut short, or core could not be asked). Another listener
on an overlapping address (the same one in any spelling, or a wildcard that covers the other) is
core's finding too. The check never stops a save:
an interface may be planned. The interface pickers offer what the edges report
(`EdgeStatusView.interfaces`) with each interface's link, kind and addresses per edge and when
each edge reported; where they offer names, typing one by hand is behind **Add a planned or
unlisted interface**, so free text is a deliberate step and not how a name is normally chosen (it
is open from the start for a chosen name no report lists). They flag a chosen name an edge's
current report does not have, unless the report is cut short; against a stale report such a name is "not known" (and "offline" is said
only when the edge's status says so). The names chosen apply on every edge the listener is on:
an edge that has some of them is "Some of its networks are not here", not broken. Core is asked
again when a chosen edge's report changes while the form is open (a heartbeat with the same
report asks nothing), and a page reads an edge's status again when core would stop counting it
current, which core sends no event for. A saved listener says, per edge, core's check of it
(`EdgeStatusView.listeners[].fit`) beside what the edge reports, and the edge page lists the
interfaces the edge reports under how current that is, with an unavailable edge's last read.
Each reported interface lists the listeners assigned to the edge that bind an IP it holds or
accept queries from it.
A wildcard or loopback address that names no interface needs nothing of the report, so nothing
about it is "Not known". For one address the form offers the addresses the chosen edges report;
choosing one sets the address only, never the networks it accepts queries from.

**An option in effect while unset.** A select whose object names no value shows the option in
effect, not "Choose…", and writes nothing until another is chosen (a plain feed's "Names match"
is "The name itself"; `features/lists/settings.tsx`, a select's `unset`).

## 10. Code structure and frozen shared code

```
src/
  router.tsx                 assembles the route tree, registers its type        frozen
  routes/route.tsx           page(), moved(), the root route                     frozen
  routes/index.ts            the list of areas: one import and two lines each    append only
  routes/<area>.tsx          one module per area: its routes, redirects and sidebar items
  nav/types.ts               NavEntry, the sidebar's groups                      frozen
  api/
    queries/<area>.ts        query hooks and keys per area; api/queries re-exports them all
    http.ts, errors.ts, session.ts, events.ts, types.ts                          frozen
  components/
    ui/                      primitives (Radix wrappers)                         frozen
    patterns/                the patterns of §6                                  frozen
    layout/                  app shell, sidebar, top bar, page error             frozen
    charts/                  time series with boundaries, metric panel           frozen
    common/                  what the old pages use; re-exports of patterns/. Not for new code
  features/<area>/           new pages and their parts, by feature
  features/rollout/          following a change to the edges (§6.4)              frozen
  features/session/          sign-in over the page (§3)                          frozen
  features/attention/        what needs a person (§6.5)                          frozen
  lib/terms.ts               labels and explanations for every enum and status   frozen
  lib/time-range.ts          the range model, URL codec, resolution              frozen
  index.css                  tokens, focus ring, target sizes                    frozen
  pages/                     old pages, shrinking; an area deletes the ones it replaces
  test/                      mock core, contract checks, render helpers          frozen
demo/                        seeded demo core for `npm run demo` (not shipped)
```

"Frozen" means: area workstreams import from these and do not edit them. A needed change goes to
the lead as a small separate commit so parallel areas do not conflict. Areas add files under
their own `features/<area>/`, `routes/<area>.tsx` and `api/queries/<area>.ts`, and one import
plus two lines in `routes/index.ts`.

**Boundaries are checked** (`eslint.config.js`): code under `features/`, `components/patterns/`
and `components/layout/` may not import `components/common/` or `pages/`; `components/patterns/`
may not import `features/`. A feature may import another feature's public parts (Bundles reads
Devices' protection to say whom a change reaches); when two areas need the same thing, it moves
to `patterns/` or `lib/` through the lead.

**Not every shared pattern is used by a page yet.** `SettingField` with provenance, `When`,
`FormSection`, `DataValue`, chart boundaries and `MetricPanel`'s investigation props have no
caller in `features/` so far, because the three journeys built do not have a setting with
provenance or a metric chart; they are covered by `patterns.test.tsx` and their first real use
is the Lists and System areas. They may change with that first use, through the lead.

`SettingField` with provenance and `FormSection` are in use since the Protect area
(`features/profiles/`): a profile's settings show their source with Inherit, the DNSSEC
validator's fixed settings as Managed by Picket with the reason, and its advanced sections
collapse with their summary. Two parts written there are candidates for `patterns/` once a
second area needs them: `CopyValue` (`features/profiles/copy.tsx`, a value with a named copy
button that reports its outcome) and `OrderedIdList` (`features/profiles/ordered-list.tsx`, an
ordered list of references with Up/Down that announce the new position, a picker that gives the
reason an entry cannot be chosen, and remove as an icon or as words).

Chart boundaries, `DataValue`, `When` and `MetricPanel`'s investigation props are in use since the
System area (Overview, Status, Settings).

**The Lists and lookups area** shares one layer, `features/lists/`, across its five families so
their forms read the same: `useListsForm` (the form of a feed, bundle, feed provider or lookup
provider over `FormShell`: provenance from the schema, or for a lookup provider core's live
defaults and provenance (`inherit`, §6.3), validation, a refused save kept with
core's issues, a newer saved value, a save checked against the entity its draft started from
(`useFormState`'s `source`), a problem no control on the page holds said by its field's name
and not as a link (`unshown`, read from which controls the document has), and an optional
`save` override for a write that core asks to confirm); `Setting` and `SettingsSection` (a setting written as data: label, help, control
with its unit, source, Inherit, and whether it applies); `NameIdFields` (the id follows the
name until it is typed; a refused id stays at the field); `EditFrame` (one form above an
object's tabs, the tabs marked while it holds changes, counting text a control holds that is
not a value yet); `DeleteObject`; `AddToBundleDialog` (one or several feeds, one bundle save);
`useAsk`; and `search.ts`, the one reader of each page's URL state. A family keeps its
derivations in a `data.ts` without JSX (a feed's state in one word, what a held update waits
for, what waits for a review, which files a delete excludes, the checks per hour), tested as
units, and its pages on the patterns. The manual list editor is `patterns/code-editor.tsx`
(CodeMirror with a label, line numbers, and Escape then Tab to leave it with the keyboard).
Candidates for `patterns/` once another area needs them: `Setting`/`SettingsSection`,
`NameIdFields`, `EditFrame` and `DeleteObject`, none of which knows about lists.

**Demo data.** `npm run demo` serves the UI against a seeded core in the dev server
(`demo/`): three edges with one offline, devices, clients, profiles, bundles that build and
roll out over a few seconds, and a query log. It answers the reads the built journeys make and
the changes they save, and refuses everything else, so it never pretends. It is how the
screenshots in `rework/ui-screens/` are taken. An area adds what its pages read and save as its
own module beside `demo/api.ts`, called first from `handle` (`demo/protect.ts`: profile writes
with core's refusals, the change journal, and trial results counted from the demo's own query
log, so the log and a trial's page agree). The Protect area's screens are taken by
`rework/ui-shots-protect.cjs` into `rework/ui-screens/protect/`; like the shared script it
reports a page that scrolls sideways, a touch target that is too small, and any console error.
The Lists area's module is `demo/lists.ts`: three feed providers (one that lists files, two with a
single file, one of them checked on SQS messages) with status, checks and a file listing, new feeds that wait for a review, files
that got no feed, a held update with its history, safety findings, and the writes a review makes
answered as core answers them (a provider save that would delete feeds is refused until
`delete_unselected=true`; a new feed's alert resolves once the feed is in a bundle, off or
gone). Its screens are taken by `rework/ui-shots-lists.cjs` into `rework/ui-screens/lists/`.

The System area's module is `demo/system.ts`: settings kept per stored key as core keeps them
(a save is applied, `null` resets, a port out of range is refused with the issue at its key),
secrets that can be stored and deleted (52 of them, so the secret picker shows the many-secrets
case, one without a value; a delete is refused while the GitHub provider names the secret), the export download and a restore that replaces the settings and the secrets' names and
says in its warning that the demo restores no more than that, the password change (the current
password "wrong" is refused), the job queues, and plausible series for core's own resources so
the evidence limit has a value beside it. Its screens are taken by `rework/ui-shots-system.cjs`
into `rework/ui-screens/system/`. The browser extension builds come from `demo/extension.ts`:
an empty placeholder archive per browser, replaced by the real archives once `npm run package`
has run in `browser-extension/` (read on each request, so no restart), listed and downloaded as
core lists and serves its builds.

The Investigate area's module is `demo/investigate.ts`, the first one called. It keeps alerts
with their history and evidence copies (one history row per raise; resolve, reopen and delete, one or
many; an alert whose condition still holds is raised again a few seconds after a resolve),
temporary allows with a revoke the edge confirms a few seconds later (the offline edge keeps it
"Revoke requested"), the DNSSEC audit's results and queue, and Explain for the seeded lists, with
one name for each case Check a name words: a block, an allow over a block, an exception, a replaced
answer, a lookup scope, no rule. A rule added from a record goes into the manual list and builds
the bundles that hold it. The demo sends no events, so a confirmed revoke or an alert raised again
shows on the page's next read. Its screens are taken by `rework/ui-shots-investigate.cjs` into
`rework/ui-screens/investigate/`; the steps walk journeys 1 and 7.

Three smaller modules answer what no area owned. `demo/attention.ts` works out `GET /attention` from
the demo's alerts, edges and secrets as core does, so its counts are the Alerts page's.
`demo/diagnostics.ts` gives core's and each connected edge's diagnostic lines, some repeating up to
now so a narrow time window has lines; an export is refused. `demo/connections.ts` holds the
forward zones, proxies and SQS queues, which are read only. A configuration save answers with its
`effects`, and the edges' statuses with the revision they run, so the rollout panel follows it to
the online edges.
`test:layout` opens every page against the demo and fails when a read is refused.

**Dependencies.** None added. The demo server uses Node built-ins and Vite's plugin hooks;
screenshots use the Playwright installed on the machine and are not a project dependency.

**Tests** are named by feature (`features/queries/query-log.test.tsx`), not by review round.

## 11. Area workstreams

| Area | Owns | Journeys |
|---|---|---|
| **Investigate** | Queries, Alerts (areas, evidence), Temporary allows (on a client's page), Check a name, DNSSEC audit results | 1, 7 |
| **Protect** | Devices, Clients, Profiles, Trials, impact of protection changes | 2, 5 |
| **Lists and lookups** | Feed providers (discovery review, activity), Feeds (updates, held/rejected), Bundles, Safety checks, Lookup providers | 3, 4, 9 |
| **Network** | Edges (interfaces, rollout per edge), Listeners, Upstreams and groups, LAN CA | 8 |
| **System** | Overview and attention, Status and boundaries, Queues, Application logs, Settings (alert delays), Secrets, Backup/import, Sign-in | 6, 10 |

### What the System area built

`features/overview/`, `features/status/`, `features/settings/`, `features/secrets/`,
`features/history/`; routes in `routes/overview.tsx`, `routes/system.tsx`, `routes/settings.tsx`.
The old `pages/settings.tsx`, `pages/system.tsx` and the dashboard are gone (`pages/dashboard.tsx`
keeps `useWindowState` for the old pages that still import it).

- **Overview** answers three questions in order: what needs a person (§6.5), whether each part
  works right now (edges, lists, configuration, Picket itself; a figure whose source failed says
  so), and the traffic of the chosen range (totals from the edges' counters, charts, upstream
  health, the three top lists, whose links carry the range and the edge).
- **Status** starts with "Now" (open system-health alerts by kind, core's clock, the audits and
  their queues, this page's connection), then the job queues ("short jobs", "long jobs"; the
  long jobs that finished are "since this page opened", because core keeps no history of them),
  then the charts over the chosen range, with boundaries as §6.7 says. The processor chart says
  "100% = one core"; the disk chart's lines are "Picket's files" and "free on that disk".
- **Settings** is one draft across its form tabs. A tab's label says "· changed" or "· 2 problems"
  as text; above the save bar a list names the changed settings by tab and what of them takes
  effect only after a restart. A save sends the changed **stored keys** only, each whole (the
  cross-check, the resolver and the map of alert delays are one key each); Inherit sends a key as
  `null`, and a value typed in that equals the default is sent as typed. A change that can cut
  this browser off (`web.*`) is confirmed first. The page's own checks keep core's bounds
  (settings.rs `validate`; `model.test.ts` holds them), so a value core stores never blocks a
  save, and a problem in a setting that is not shown now (the audit's while it is off) is said
  with why, at the switch that shows it. A save names the `version` of the settings the draft was
  started from (`base_version`, API-NEEDS A-50), and core refuses it when the settings moved
  since, whichever setting moved. The page then reads them again, keeps the draft and lists under
  the form's "changed elsewhere" choice what changed elsewhere, what each setting holds now and
  which of them the draft changes too. A setting set here at the value it already had, or reset to
  a default that is the same value, counts as changed and is said in those words (#249). "Save
  mine over it" sends only the draft's keys, without a base, and "Load the latest" drops the draft. When nothing the form holds moved (the default
  profile, the LAN CA's zones), the save is sent again on the new version without asking.
  `lanca.zones` is not in the form (it is a new root: the LAN CA page), nor is the default
  profile (an assignment: Devices). Core's own resolver and the cross-check name a shared
  upstream group (#11, decision record 0220; `features/upstreams/group-picker.tsx`): as the
  proxy picker (#38), the chosen group shown read-only (name, id in mono, its upstreams' count
  and kind, its preset badge) with Change, never a select, opening a searchable dialog (by name,
  id or an upstream's address or TLS name) that
  lists every group and offers only those core takes (DNS over TLS or DNS over HTTPS, at most 8
  upstreams), the others with why, and makes a new group at the point of use with the group
  page's own form; under it, the chosen group's upstreams in order (the cross-check's with their
  operators, beside the independence rule in words and the conflicts the page can see from the
  forwarding groups) and a link to open it. As for every choice with a field under it, the error
  summary's link lands on the group picker. The endpoints are
  the group's: none is typed in Settings any more. A `dns` lookup provider's servers are its own
  list or such a group (plain or encrypted, at most 8, with the plain-DNS warning for a plain one;
  its `transport` does not apply then and is not shown), and an upstream group's page lists core's
  resolver, the cross-check and those providers among what uses it, and warns before a save that
  one of them would refuse a plain upstream or more than 8. A trust store (#11, decision record
  0220; `features/trust-stores/trust-store-picker.tsx`) is chosen the same way where something
  checks a certificate: a searchable dialog with the default, "Public certificate authorities
  (Mozilla's list)", first, the saved stores (each with its certificates and first expiry), and a
  new store made in place with the store's own form, which is then the one chosen. It sits in an
  upstream's Advanced section (DoT and DoH only), beside a feed provider's proxy, in an HTTP lookup
  provider's Connection section (not a `dns` provider's: its servers carry their own trust; a
  managed field, never shown as inherited) and in an HTTPS proxy's dialog (for the proxy's own
  certificate only). Under the chosen store: a warning when one of its certificates has expired
  or expires within 30 days, and a link to open it. Settings → Access groups listener ports with their
  bind addresses. Show the active download and metrics URLs independently of the draft.
  Metrics start disabled. Network isolation belongs to the host or VLAN firewall.
  The administration API still requires authentication.
  A stored secret (#122,
  `features/secrets/secret-fields.tsx`) is chosen with one pair of fields everywhere a setting
  takes one, and the reference syntax is never shown or typed (descriptions from core's schema
  are put in the UI's words, `lib/secret-refs.ts`). A field that always takes a secret (a proxy
  password, the GitHub token, the SQS secret access key, a credential header such as
  Authorization, Cookie, X-Api-Key or Proxy-Authorization, and an http feed's headers other than
  the six it sends in clear) shows the chosen secret read-only, `🔒 github_token`, with Change, or
  "Choose a secret…" while empty; one that may be empty also has Remove. Never a chip with ×, never
  a dropdown. A field that takes text or a secret (a proxy username, another header's value, the
  SQS access key id) is a text box with "Use a secret"; a chosen secret replaces the box, with
  Change and "Type a value instead". Both open the "Choose a secret" dialog, as the group and
  proxy pickers: a search box (focused), the secrets filtered as typed, each with "No value"
  when it has none and how many places use it (counted as the Secrets page counts), "No secret"
  only for a field that may be empty, and "+ New secret", a name and a value written once that is
  stored and chosen in place. At phone width the dialog is a sheet the screen's full height, its
  list taking the room left. Password and Backup and restore sit after a divider in the
  tab row and outside the save bar. At phone width the tabs are one row that scrolls.
- **Delay before alerting** (Settings → Alerts) offers a typed duration for the kinds that honour
  one, with the default and Inherit; see API-NEEDS A-9 for how the kinds are known today.
- **Backup and restore**: "Export configuration" says what an export leaves out. "Restore
  configuration (replaces the current one)" reads the chosen file in the browser and lists, before
  anything is sent, what is replaced, removed and kept compared with what core has now; it is
  offered once the current configuration was exported from this page or the admin ticks that they
  go on without. Each refusal says nothing was changed, and so does a request that ended before
  the whole file was sent (the file goes by `XMLHttpRequest`, which says so); only an answer lost
  after that says it is not known whether the restore ran, until core's `restore` event settles it
  (API-NEEDS A-25). After a restore the outcome stands alone and takes the focus, with the secrets
  that need a value. The tab works when the settings cannot be read: a restore is the way back.
- **Password**: the session's facts, then the form (hidden account name, `current-password` and
  `new-password` for password managers). It is not shown when the session was not checked against
  Picket's own password. A change made elsewhere at the same moment (`409`) ended every sign-in:
  the page says so and the sign-in dialog opens.
- **Secrets** and **History** are their own pages in the System group; their old addresses as
  Settings tabs lead on to them.

### What the Investigate area built

`features/queries/`, `features/check/`, `features/alerts/`, `features/temporary-allows/`,
`features/dnssec/`; routes in `routes/queries.tsx`, `routes/alerts.tsx`,
`routes/dnssec.tsx`. The old `pages/alerts.tsx`,
`pages/temporary-allows.tsx` and `pages/dnssec.tsx` are gone.

- **A query record** (§6.11) adds to what the Foundation built: *Since then* lists the bundles the
  record's profile uses now, each recorded version against that bundle's head: the same, built
  again since, or "the edge was using an older version than core had built then" when core's
  build is older than the record; then the profile's changes among the newest journal rows, with
  how far back those reach (A-17). *With today's lists* asks the deciding bundle about what it
  matched: for a block of the answer that is the name the answer pointed to or the address in it,
  not the name asked for. And the reach of an action is said before it is taken. "Allow permanently" and "Block this name"
  (`name-rule.tsx`) add one rule to a manual list and name, before the rule is added, the
  profiles it changes and the bundles of another kind that hold the same list, where the same
  line does something else (an allow line in a block bundle is an exception for that bundle
  only). An exception in the record's reason is worded as that, not as an allow.
- **Above the list** is how many queries the filters match, as bars over time by decision, from core's
  count with the same filters and range (`GET /logs/totals`). Dragging across it zooms the page to that
  span. *Top names and devices*, read when it is opened, lists the most asked and most blocked names and
  the busiest devices; each narrows the page to itself and keeps the other filters.
- **A device is shown by its name in UniFi** wherever a record names one by its MAC (`devices/names.tsx`):
  the MAC is on hover and in the record, and stands in for a name no controller has.
- **A device is named by the UniFi controller's ID of it** (`device=`, `/devices/$id`), so no MAC is
  in an address. The filter is a picker over the clients and UniFi devices the edges' controllers
  list, by name or MAC; core finds the MAC the records hold. A source without an ID (no MAC, or a MAC
  no controller lists) has no device page: an alert or a trial's device then links
  to the queries from its address (`source=`) where that is known, and the list says "including any
  attributed to a named device".
- **Check a name** (`/check`) says what a profile's lists say about a name with today's list
  content: one statement, then the steps in the edge's order (special name, forward zone, allow
  bundles, block bundles, bundles on trial, lookup scopes), each with the rule that matched, its
  feed and line, and whether the bundle as built holds that content yet. It follows the edge where
  the edge skips: a bundle or a lookup provider the profile names that does not exist is "not
  consulted" with that reason, a lookup provider is "asked" only for the query types of its scope,
  and a trial counts after a rewrite that answers with records. Rules limited to certain
  clients do not match here, and the page says so: a device's own page previews with its address,
  MAC and tags. It is never worded or badged as a decision: under the statement it lists
  what can still differ on an edge (the bundle versions the edge has applied, a temporary allow,
  the edge's own names, a lookup provider, the checks of the answer, Explain's cap of 200,000
  pattern rules, for every statement). The bundles are asked once per check, not again on a
  return to the window ("Check again" asks anew), and the statement is announced when it arrives.
  The composition is one pure function shaped like A-16's answer (`preview.ts`), so the preview
  API replaces it without changing the page.
- **Alerts** are listed by origin: Traffic (a device's request), Lists (a check of list content),
  System health (Picket itself). The tab is the alert's own area (`Alert.area`), and core's
  catalogue of kinds (`GET alert-kinds`, A-9; `features/alerts/kinds.ts` `useKindCatalogue`) says
  for a kind its area, whether it is raised from query records and whether it keeps evidence: the
  UI holds no table of these. The labels stay in `lib/terms.ts`; a kind core adds later is shown
  with the catalogue's title, on the tab of the catalogue's area, with its area's sentence for
  what it means. Each tab counts its open alerts ("at least N" past the read's bound, "not known"
  when the read failed). The open alerts are one read for every tab; resolved alerts, and open
  ones past that read's bound, are asked from core by area (`GET alerts?area=`), so every page
  holds this tab's alerts and "Load more" reads the next. A link that names a kind alone (or
  with another tab) is led to the kind's tab once the catalogue is read; when it cannot be read,
  the tab the address names stays and the kind filter offers the kinds on screen. Every
  row and every alert's page carries `Origin | …` and `Kind | …` as paired badges. A kind is
  filtered by its label, among the kinds of the tab. Selected rows keep their order while a
  selection exists, so an alert raised again does not move under the pointer; actions take the
  selected rows on screen only ("Resolve N" counts the open ones among them). A list read from
  core a page at a time (resolved alerts) with more than one page loaded is not read again for
  every alert event, one request a page: it reads every page again at most once per 15 s
  (`useAlerts`). Every page, because an alert raised again moves to the top and one resolved or
  deleted leaves its place, so a fresh first page cannot be joined to the others as in a list
  whose rows never change. "All alerts" in the top bar and on Overview opens the tab
  that holds most of the open alerts (Traffic when none is open), so it never lands on an empty
  tab beside a full one.
- **An alert's page** is one column, in the order a reader needs: what it means and whether a
  device asked for anything; **what you can do** (`features/alerts/fix.tsx`): what corrects the
  cause, links to the tabs where it is corrected, and what then ends the alert, from core's
  catalogue; a held feed update is accepted or discarded there. Every kind has an entry, which a
  test checks against the catalogue; an alert core resolved has nothing left to correct. An alert
  resolved by hand offers Reopen until core sees its cause clear (`Alert.resolved_by_hand`). Then
  who asked for what, with links to the device, the profile, the
  queries for the name, Check a name and the request that last raised it (the name is the one
  asked for, which is what lists match; the domain core groups it under has its own row); what
  blocked it; the evidence; the history; the alert as core recorded it. An evidence copy opens
  over the page by its record's id in the URL and says what decided it in the words of the
  record's page; the evidence says which copies core keeps (the first half and the latest half of
  what Settings allows per alert). The history names each change core records (raised, raised
  again, resolved, severity changed, a condition the edge reported or reported gone) and marks a
  gap only when it holds core's limit of 1,000 rows, past which the rows between the first and
  the newest are dropped: one row can stand for several raises, so the rows are not counted
  against the times raised. Evidence is asked for when the catalogue says the kind keeps it. Where
  it keeps none, the evidence's place says **Evidence not retained** and why (the kind is not
  raised from query records, or it is and keeps no copy), so a missing list is not read as a
  failure. A lookup provider's "answered" alert says the same above its copies when the profiles
  alerting on the provider do not log every query (`details.evidence_retained`,
  `unrecorded_answers`, A-52), with what would keep it: Query log, All queries.
- **Temporary allows** are a panel on the client's page in Client Devices, of a limited height the
  rows scroll in. It says where an allow is made (the block page or the browser extension: A-26),
  and lists the ones in force: the name or address, the profile a name is allowed under (an
  address's allow holds under any), the state, and Revoke. The ended ones are read when they are
  opened. A revoke is confirmed with when it takes effect; one the edge has not confirmed is
  "Revoke requested" and stays with those in force. Each state has its own word and time, the
  same words on the device's activity. A revoke core refuses because the allow has ended reads the
  lists again, so the row is not left "Active" with a Revoke button.
- **DNSSEC audit** starts with "Now" (whether the audit runs, and the open alerts about failed
  validation), then results in the reader's words with the validator's beside them (Failed
  validation, Could not be checked, Not signed, Valid), failed validation first; a result opens
  over the list by its id in the URL with what the outcome means and where to look next; then
  what waits to be checked and the audit's activity over the chosen range.
- **One name per alert kind**, in `lib/terms.ts` (`ALERT_KIND`), used by the Alerts pages, the
  attention list and Settings' alert delays; what each kind means is one sentence per kind in
  `features/attention/attention.tsx` (`alertEffect`).

Shared code changed for it, each in its own commit: `ObjectTab.count` can be "at least N" or "not
known", and a tab change can drop the search parameters that belong to the tab left
(`patterns/tabs.tsx`); a `DetailSheet` takes focus itself when it opens, so Escape closes it
whatever its first focusable part is (`patterns/detail-sheet.tsx`); `alertEffect` is exported
and has words for every kind (`features/attention/attention.tsx`).

## 12. Decisions that differ from the issue text

- **No separate Goals workspace** (#123 graph comment): boundaries live on the charts they
  qualify. User-defined targets wait for a decision record.
- **Perses is not adopted** (#130 comment): it brings Material UI/Emotion and React 18/TanStack
  Query 4 peers beside this stack, and the investigation model here (one range in the URL, gaps,
  boundaries from core) is small enough to keep in the existing recharts component.
- **"Client" is kept** as the name of the configured entry (terminology §7).
- **A record opens in a sheet with a URL**, not an expanding table row: expanded rows lose their
  place on refresh and cannot be linked.
- **Paired badges are presentation only**; users never type `key::value`.
- **Target size follows the pointer, not the width** (§8.8). The first draft said "36 px on phone
  widths"; a width is the wrong test for a finger, and 36 px everywhere would undo the density
  the tables need on a desktop.
- **The client list is reordered with buttons, not by dragging.** Up and down work with a
  keyboard and at phone width, and report their outcome; drag-and-drop did neither.
- **Sign-in is a dialog over the page, not a `/sign-in` route** (§3), so an expired session does
  not cost a draft. Changing the password is Settings → Password, linked from the top bar.
- **History is a page, not a tab of Settings.** It is the journal of every object, not a setting;
  it moves to each object's own History tab when core can filter it (A-32).
- **No free-text alert delay.** The old page took any alert kind as text and stored a delay core
  might never read (#127). The page now offers a delay only for kinds known to honour one.
- **A restore asks for an export first, and has no Cancel once the file is on its way.** The
  page learns that the last byte was sent a moment after it was, so a cancel could race it and
  could not promise that nothing changed.
- **"Keep my changes" became "Save mine over it".** The old settings page merged the other
  change into the draft section by section; with one stored row per key there is nothing to
  merge, and the new wording says what happens: only the settings this draft changed are sent
  again.
- **No toast for outcomes** (§6.13).
- **An alert page has no tabs.** §3 gives an object page tabs; an alert is read once, top to
  bottom, during an incident, and its parts (meaning, who asked, evidence, history) are each
  short and each needed. Tabs would hide the evidence behind a click and give Back nothing
  useful to return to.
- **Check a name states what the lists say; it does not predict a decision.** Until core serves
  the preview (A-16) the UI cannot know which versions an edge holds or what a lookup would
  answer, so the page has no decision badge and no "would be blocked".
- **The DNSSEC alerts are under Traffic.** A failed validation and a resolver that disagrees are
  about a name a device asked for and keep that request as evidence; the audit that finds them is
  under Network, because that is where it is configured.
- **An allow's state is under its name at phone width**, not a column: at 390 px a name, a state,
  Revoke and the row's disclosure do not fit side by side without breaking the name mid-word. It
  is one table in one document; the state is written twice and a stylesheet shows one
  (`hiddenBelowSm`, §6.12, so the row's disclosure does not span or repeat the hidden column). An
  evidence copy's time is under its name the same way.
- **Resolving a selection is one request per alert**, with its progress and how many failed;
  deleting a selection is one request. Core has no bulk resolve (A-9).
