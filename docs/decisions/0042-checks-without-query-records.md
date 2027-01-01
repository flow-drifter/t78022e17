# 0042: Core's checks for queries a profile doesn't log

Issues: #186; the setting's name, #21; `query_log: none` removed, #2321.

## Context

A profile's `query_log` (`all`, `blocked_and_problems`; `query_reporting` until #21) decides
which of its queries core keeps as records, and the edge sends no `q` record core would not keep,
to cut the traffic from edge to core. Core's after-answer checks learned names only from the `q`
records it ingests, so logging fewer queries also turned off, without saying so, the checks that need
those names: async lookups (an `after_answer` attachment), re-checks, retries of failed sync lookups, and
`category_answered` for answers a provider's Block marks bad.

### Internal processing and external privacy

Inside Picket, `query_log` controls how much work the edge and Core do to
send, index and store query records. Its purpose is performance. Send Core
only what it will use. Turning down logging leaves configured checks running,
including [replay during a rule update](0043-transition-replay-without-query-records.md).

Privacy still applies whenever data leaves Picket. Choose upstream resolvers,
forwarders and lookup providers with care. A resolver can see the name and
type it resolves, and a lookup provider can receive a name in its configured
scope, whatever the `query_log`. A name can itself contain sensitive
information. Encrypted transport protects the connection but the recipient
can still read its request.

Do not forward internal records as external requests. The
[DNS query writer](../../crates/picket-wire/src/upstream.rs) builds a new
question without the client's EDNS Client Subnet. The
[lookup client](../../crates/picket-lookup/src/client/mod.rs) passes the
name to the provider module. Neither needs the requesting device's address,
MAC, alias, switch port, group membership or policy tags. Review any new
outbound integration separately for what it sends, to whom and why.

## Options

(a) A profile option to send names for checks (an operator choice, a new field, new terms).
(b) Core derives, per profile, which queries its checks need, and the edge sends only those, in a
record of their own that carries only what the checks use.

## Decision

(b). The operator has nothing to configure: what a profile enables decides.

- **The setting's name** (#21): `query_reporting` became `query_log`, labelled **Query log**.
  "Reporting" named what crosses to core, which `check` records no longer match; the setting
  decides which queries core keeps as records, and so what reads them: the query log, device
  views, traffic alerts other than a provider's `category_answered`, the DNSSEC audit, trials and
  alert evidence. The checks are processing, not logging: turning the query log down doesn't turn them
  off, and they have no opt-in of their own. The UI's help says what core still gets (name, type
  and profile, never the device) and keeps (Consequences below) for queries it doesn't log; during
  a rule update the transition replay gets more, the device's address included (decision record
  0043).

- **Derived checks** (`lookups::profile_checks`, rendered as `EdgeConfig.checks`, profile →
  `{allowed_late, answers}`): `allowed_late` lists the query types core's lookups take,
  the `scope.qtypes` of the providers the profile attaches `after_answer` or with re-checks on (empty:
  none); `answers` when it alerts on the Blocks of a provider it attaches or names in its
  `traffic_alerts.lookup_providers` (`lookups::unrecorded_alert_providers`: while that list is unset, the
  `security` providers it attaches; never every security provider there is, which would send
  every real answer of a profile as soon as one security provider exists). Nothing for `query_log: all` (every record goes
  anyway).
  A separate map rather than a field of `EdgeConfig.Profile`, because that struct is also the
  operator's profile entity (flattened into `ProfileDef`): a field there would show in the profile
  API as if it were a setting.
- **The `check` record** (api.md §5 `t: "check"`): `profile`, `qname`, `qtype`, and what is asked:
  `late`, `answer`. No client, device or listener: nothing needs them. The
  edge sends one only when `query_log` doesn't keep the `q` record and a check of the profile takes the
  query, by picket-api's `allowed_late` and picket-wire's `checked_answer` (see Answers below),
  the rules core applies; `late` only
  for a query type `allowed_late` lists. A profile without checks costs one read of a `Copy` value
  per query, and the record is built only when it goes. One per (profile, name, query type) and
  what it asks per 10 minutes (`CHECK_WINDOW`, a bounded map of keyed hashes), so a TXT query
  never holds back the A's lookup.
  The window notes a record only once it is in the buffer: one the full buffer drops holds
  nothing back. Spool class `bulk`.
- **Retries of failed sync lookups** need no `check` record: a query with one is a problem, so its
  `q` record is always kept. The same goes for blocked and rewritten queries.
- **Late answers** (`lookup` records) go for every profile: a late answer settles core's retry and
  may be the Block an answer meets.
- **Sync lookup verdicts** stay on the edge: a `check` record carries no `lookups[]` verdicts.
  Sharing them is not a check, and the query they decided is either blocked (no answer to check)
  or allowed (checked as above).
- **Core** applies a `check` record like a `q` record to lookups (queue, re-checks),
  under the same once-per-record ledger, and stores it nowhere else: no partition, so no search,
  no evidence copy, no `log_records` or `queries_by_transport`; it counts in its own series,
  `log_checks{edge}`, once (a resent batch's records count no more).
- **Answers without a record**: no Block scan of the partitions finds a `check` record's answer,
  so core notes it in `lookup_unrecorded`, one row per (name, profile, edge) with a count and the
  first and last time, for the profile's alerting providers above; kept for the log retention
  window and at most 10,000 rows (the rows seen longest ago go first). A Block of one of those
  providers for the name raises `category_answered` for the rows when it is stored (both callers
  of `lookups::store::record`: core's lookup, retry or re-check, and an edge's late answer or sync
  lookup in a log batch), and when the answers arrive while such a Block exists. So it raises
  whatever brings the Block: a sync-only attachment, an async lookup that found the name clean
  before a later one found it bad, a provider the profile only names. Each row keeps per provider
  how many of its answers that provider's alert has counted, so each counts once.
- **Answers** in profiles alerting on providers are real answers whose names a provider could
  block (`picket_wire::log::checked_answer`, the rule for `q` and `check` records alike): not a
  managed name the edge answered itself (step 0 `local`) or a forward zone's (step 0 `forward`),
  which Picket never filters, nor a private-range reverse name,
  whose PTR answers come from the LAN. Nor is one that leads nowhere (`picket_wire::log::leads_nowhere`):
  only `0.0.0.0` or `::`, as an upstream answers for a name it blocks, or an HTTPS or SVCB answer
  without an address or a target.
- **Evidence**: a `category_answered` alert for a recorded answer gets an evidence rule. Its details
  say `evidence_retained`, true only when such a profile has `query_log: all` (`query_log: blocked_and_problems` keeps
  only some real answers: rewrites, answers by which the upstream blocked the name, and those whose sync lookup failed or whose
  on-disk lookup was unchecked), and count
  `unrecorded_answers`.

- **No `none`** (#2321). `query_log` had a third value that kept no query records at all. It was
  meant to save work, but it also hid every block from core, so such a profile silently had no
  `category_blocked`, `possible_overblock` or cold share and no block attribution. Sending its
  blocks would have made it nearly `blocked_and_problems`, so it went.

## Consequences

- Retained, though `query_log` keeps no record: the edge's memory buffer and spool hold `check` records
  until acked, up to `logging.retention_h`; core keeps the names its lookups, retries and
  re-checks send to the provider, with the asking profiles, while pending and for days of
  re-checks (`lookup_queue`, no client), the record ranges applied (`lookup_ingested`, no names),
  the names with real answers in profiles alerting on providers per profile and edge, with a
  lower-bound count, the first and last time and how many each provider's alert counted
  (`lookup_unrecorded`, for the log retention window after the last time), and the verdicts. The
  identities of counted answers (`lookup_answers_counted`) are those of recorded answers only.
- Counts of `category_answered` from `check` records are lower bounds, and far lower than a
  `query_log: all` profile's: the edge sends at most one check record per (profile, name,
  query type) and 10 minutes. A and AAAA requests can therefore count separately in one window;
  under `blocked_and_problems`, logged query records can add further answers. Under `all`,
  every answer counts. Past the table's bound the rows seen longest ago go. Counts compare
  across profiles only with that in mind. An alert's `details.answers` and
  `details.unrecorded_answers` are its latest raise's (each raise replaces the details); its
  `count` adds up every raise's answers.
- The UI shows the alert-detail state "evidence not retained" and the `log_checks` series
  (ui/API-NEEDS.md A-52).
- The transition replay (#153 §4) is a check too, and was left reading only kept records: decision
  record 0043 sends it every query of an activation attempt, with the client, as `transition`
  records it alone reads and drops once checked. During an update the edge therefore sends more
  than the `check` records above for a profile that doesn't log.
