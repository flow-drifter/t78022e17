# 0032: The edge's interface report

Issue: #125. UI need: `ui/API-NEEDS.md` A-13.

The listener check below went with the listeners
([0270](0270-one-dns-setup-for-every-edge.md)). The report stands.

## Context

A listener names a `bind` address and, optionally, the interfaces whose traffic it accepts. Core
knew neither which interfaces an edge has nor which addresses they hold, so the UI could only
offer free text, and a typo or a wrong VLAN name showed up after the config was applied, as a
listener that accepts nothing. The edge already reads its links and addresses over rtnetlink for
its own checks.

## Options

- (a) The edge sends its interface table in every heartbeat.
- (b) The edge sends it in `hello` and afterwards only when it changes.
- (c) Core asks the edge on demand when the UI opens a picker.

## Decision

(b), with a periodic resend, and a report that is facts only.

**What is reported.** `InterfaceReport { since, available, items, truncated }`; each item has
`name`, `index`, `up`, `carrier`, `kind` (`loopback`, `ethernet`, or the kernel's kind of a
virtual link), `mac` and `addresses` with prefix lengths. It is what the edge found, never what
a config asks for: no listener changes because of it, and a listener may name an interface that
isn't there yet.

**When.** Whole in `hello`; in a heartbeat when it differs from what this session last sent, and
again every 10 minutes whether it changed or not. The resend exists because "only when changed"
loses a change for good if core drops that one heartbeat (a database error), and nothing would
send it again.

**Bounds.** At most 128 interfaces, 16 addresses per interface, 512 addresses per report: under
64 KiB of JSON at the bounds, so a hello stays far below core's 1 MiB message limit however many
addresses the device holds (the edge's own table allows 4,096). The edge applies the bounds and
sets `truncated`; core applies them again to what it receives, drops names and kinds that aren't
plain labels and addresses that don't parse, and sets `truncated` for what it left out. A report
never ends the session.

**How core keeps it.** Apart from the heartbeat. A heartbeat replaces the last one whole and most
carry no report, and core stores only some heartbeats; the report is merged into its own field
(`EdgeLive::interfaces`, `edge_status.interfaces_json`). A report that arrives in a heartbeat
core doesn't store still updates the live copy and is saved with the next stored one; a report
in a heartbeat whose write failed is kept the same way. A hello without a report (the edge
hasn't read its tables yet) clears the last one, so nothing from an earlier boot reads as
current.

**Freshness follows the session, not the report's age.** An edge sends a report only when
something changed, so an old report from a live edge is current. `interfaces.state` is:

| state | meaning |
|---|---|
| `ok` | this core heard from the edge within the last 90 s; the items are what it sees now |
| `stale` | it didn't (the edge is offline, or core restarted and the edge hasn't come back) |
| `unavailable` | the edge is there but can't read its tables; the items are its last read |
| `never` | the edge reported none |

An interface missing from an `ok` inventory is absent on the edge. Missing from any other state
it is unknown, and the UI must say so rather than call it missing.

**The listener check.** `POST listener-checks` takes a listener draft and returns, per edge it
is assigned to (every edge when it names none, for a picker's preview), `state` (`ok`,
`problem`, `unknown`), the `inventory` state the check used, and `problems` with a `code` and
what it concerns:

- `bind_not_permitted`: the edge's `allowed_binds` doesn't permit the bind. Judged from the last
  hello whatever the freshness: the edge's own file decides it.
- `interface_missing`, `address_missing`: judged only against an `ok` inventory. A wildcard or
  loopback bind needs no address. A report that was cut short (`truncated`) proves nothing
  missing: what isn't in it may be among what was left out, so it gives `unknown`, not a
  problem.
- `bind_conflict`: another listener saved on the edge already binds the draft's port on an
  overlapping address, so the edge couldn't open both; `detail` is that listener's id. The same
  address overlaps in any spelling (an IPv4-mapped address is its IPv4 address), `[::]` overlaps
  every address (the edge opens it dual-stack) and `0.0.0.0` every IPv4 address.
  The listener with the draft's own `id` doesn't count, so an edit doesn't clash with itself. A
  save is refused for the same clash. Only the comparison is canonical: a bind is kept and sent as
  written, because `allowed_binds` is matched as text.

It changes nothing and refuses nothing. A saved listener carries the same check as
`EdgeStatusView.listeners[].fit`, without `bind_conflict` (no saved listener has one), so the edge
page and the listener form agree.

**Privacy.** The report names the device's networks. It is shown in the edge's status and used
by the check, and goes nowhere else: it is taken out of the heartbeat before the heartbeat is
stored or shown, and it is not in exports, events or metric labels.

## Consequences

- Cost on the edge: the inventory is built from the table the edge already reads; a session
  sends it when it changes and six times an hour otherwise. No new timers, no extra netlink
  traffic.
- A-13 is served by one field in the status the edge page already loads (`interfaces`) and one
  cheap call for a draft; neither reads the database.
- `(c)` would have given the freshest answer but needs a request path from core to the edge that
  doesn't exist, and an answer only while the edge is online.
- The check has a path of its own, not `listeners/validate`: a literal segment beside
  `listeners/{id}` takes every method of the listener with that id (reading, replacing or
  deleting a listener named `validate` would answer 405). The paths that already do this,
  `edges/pending`, `feeds/import` and `clients/order`, keep their place; the edge id `pending`,
  the feed id `import` and the client name `order` are reserved instead, refused with
  `reserved_id` when saved.
