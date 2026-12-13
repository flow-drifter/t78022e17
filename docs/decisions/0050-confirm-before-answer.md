# 0050 — Confirming the firewall before answering

> [Decision 0260](0260-network-assignments.md) supersedes the related parts of this record.
> UniFi now owns permanent exceptions. A UniFi exception cannot waive strict DNS confirmation.

Status: built (#133).

## Context

On an edge whose firewall enforces, a device reaches an address only while the kernel's set holds
an entry for it. The edge adds the entry when it answers a DNS query, and waits up to
`firewall.ack_wait_ms` (20 ms by default) for the helper to confirm it. After that wait the
answer left whether or not the entry existed: the device got an address it could not connect to,
and the only trace was the `fw_ack_late` counter. #133 asks for a per-profile opt-in under which
the device gets a failed query instead, with the cause visible, and without a helper round trip
for every answer.

What the code did before, checked against the issue's claims:

- The shadow map marked a key *unconfirmed* only while an op for it had failed. An entry whose
  extension was queued but not acked counted as live at its new expiry.
- A re-query after the answer's TTL extends the entry's expiry. That op was sent and not waited
  for when the entry was still live.
- An op the full queue refused was failed at once, out of order with ops already queued for the
  same key, and triggered no reconcile.
- The reconcile re-sent keys it found missing or short in the kernel, in chunks, but left them
  confirmed meanwhile.
- The firewall's SERVFAILs (`on_full: servfail`, an address that moved to another device) carried
  no EDE, and a profile logging at `blocked` kept no record of them.

## Options

- **A. Wait only for new entries.** An entry already live answers at once, as before. This meets
  the issue's acceptance list but not its aim: when the helper stops answering, every (device,
  address) pair gets one more answer whose entry then runs out within `grace_s`.
- **B. Wait whenever the kernel isn't known to hold the entry for as long as the device holds the
  answer** (chosen). No helper op is added: the extension was already sent at each re-query; B
  waits for it when the confirmed expiry doesn't cover the new answer.
- **C. Cut the answer's TTL to the confirmed expiry.** Replies are written before the firewall
  step at four places and the TTLs are read back from them, so this rewrites four sites, breaks
  `ttl.min`, removes the grace margin, and needs the same knowledge of the confirmed expiry as B.
  The issue also specifies SERVFAIL at the deadline. (Since 0090 the TTLs come from the answer's
  facts and the rule each reply was written with, not from reading the reply back; the replies
  are still written before the firewall step, so this still holds.)

## Decision

**The setting.** `firewall.confirm_before_answer` on a profile, off by default. Core refuses it
with `add_entries` off (`confirm_without_entries`). The profile editor shows it next to "When the
firewall set is full", with the Enforcing marker, and sends it off when entries are turned off
(the field is hidden then).

**When an answer must be confirmed.** Only where the rules decide what the client reaches, worked
out per answer and only for a key that isn't already known to be held:

- the client's interface is in `enforce` and the client isn't in `exempt_sources`;
- a client whose interface is unknown counts as enforced if any interface enforces, and so does a
  link-local client (its address matches several interfaces). Remote, VPN and routed clients of
  such a profile are therefore held to it; `exempt_sources` is the way out;
- the address is one the rules would stop: not in `always_reachable`, not one the edge never gates
  (its own addresses, loopback: `bypass::allowable_ip`), and not in a local network of the
  interface. For this the last snapshot of local networks is used even while the helper is away,
  so LAN-local answers don't fail in a helper outage. An entry for such an address is still
  sent, but the answer waits for it no more than any other profile's would.

On a monitoring interface, or with the firewall off, the setting changes nothing.

A `per_device` entry needs an address of the client in the answer's family. A client the edge
knows only by an IPv4 address gets no entry for an AAAA answer, under any profile; there is then
nothing to confirm, and the answer leaves.

**What "confirmed" means.** For each key the answer needs, the kernel is known to hold it until
at least now plus the answer's TTL plus one second. The edge counts in whole seconds and so do
the kernel's timeouts, which leaves the two up to a second apart; a profile with the setting
therefore sends its entries with one second on top of TTL and `grace_s`, so an answer's own
entry always reaches that far. These make the knowledge exact:

- *A tag per entry.* Each ensure that takes a place in the fast queue stamps the entry with a
  new 16-bit tag, and only that op's own ack clears it. An entry is held when it isn't
  unconfirmed, carries no tag and its expiry covers the answer. An older op's ack therefore
  never vouches for a later extension that is still queued or failed. The tag uses spare bytes:
  an entry stays 64 bytes, and there is no side map.
- *An ensure the full queue refuses takes no tag.* It marks the entry with a value no op
  carries, so no ack can clear it; the next ensure the queue takes for the key replaces it.
  Tags thus go only to ops that are in the queue (16,384 places, and one bulk chunk of 256),
  far fewer than the 65,534 tags, and an op is acked long before its tag comes round again.
  (Tagging before the queue was asked let refused ops use tags up: 65,535 refusals while an op
  was out would have given a later one the same tag.)
- *The reconcile unconfirms what it re-sends.* Keys it finds missing or with a shorter expiry in
  the kernel are unconfirmed until their re-send is acked. Ops a full queue refused start a
  reconcile once the queue drains, and the queue's holder fails them even if its caller panics,
  so no key is left waiting on an op that will never complete. Such reconciles keep 30 seconds
  apart: a reconcile's own re-sends fill the queue, and what is refused meanwhile would ask for
  the next at once. The re-sends also take their places in the queue 256 at a time (it was
  1,024): while a chunk waits for its places, answers' ops are refused as soon as fewer than a
  chunk's worth are free.
- *Joiners check what the flight carried.* An answer that joins another answer's wait learns the
  expiry that op sent. If it needs longer it runs the check once more, within the same deadline,
  and waits for an ensure that carries its own expiry.
- *An ack from before a set was recreated vouches for nothing.* Acks come on the fast
  connection and `rules_repaired` on the control connection, so the edge can see the event
  before the ack of an ensure the helper applied to the set that is gone. Each op carries how
  often its set had been recreated when it was queued; when that has changed by its ack, the
  key stays unconfirmed and is sent again, and a confirming answer waits for that.
- *Seeding doesn't overwrite what an answer was acked for.* A key recorded while the startup
  dump was out keeps the map's expiry. The dump's is older, and where the two had different
  owners it replaced the newer one, which the next reconcile then cut the kernel's entry
  back to.

**When it fails.** The answer is replaced by SERVFAIL, with one of five causes:

| cause | when | EDE |
|---|---|---|
| `ack_timeout` | the helper is connected but didn't confirm within `ack_wait_ms` | 14 Not Ready |
| `helper_unreachable` | the fast connection is down: refused without waiting | 14 Not Ready |
| `helper_error` | the helper refused the entry for any other reason (`no_set`, `busy`, …) | 0 Other |
| `set_full` | the set, or the device's share of it, has no room; under this setting whatever `on_full` says | 0 Other |
| `address_changed` | the source address belongs to another device now (as before, any profile) | 0 Other |

The EDE text is `cause=fw_<cause>`. 15 is not used (clients and the browser extension read it as
a block) and 23 is `no_upstream`. The existing `on_full: servfail` and ownership SERVFAILs get the
same EDE and cause. With several causes in one answer, the one lowest in the table is the one
reported.

There is no gate before seeding: nothing is held then, so every answer waits for its own ack,
which works as soon as the fast connection is up. A blanket gate would fail queries for the
length of a long dump.

**Names.** The query record has `fw.servfail: <cause>` and, for `helper_error`, `fw.helper` with
the helper's own word (cut to 64 bytes). The counter is `fw_servfail` by `cause`, with all five
causes always present, from the edge's heartbeat through core's metric store to the edge page.
`fw_ack_late` keeps its meaning: answers that *left* before their entry was confirmed. A refused
answer counts in `fw_servfail` only. A firewall SERVFAIL is kept at log level `blocked`, with the
answer the device didn't get. #130's diagnostics should use the same five cause names when it
reports the firewall's state; nothing was built for it here.

**The grace warning.** An entry is confirmed until the answer's TTL plus `grace_s` (and the
second above). A device asks again as its TTL runs out, for an answer it may hold up to
`ttl.max`. The confirmed entry covers that new answer when `grace_s ≥ ttl.max`; below it, such
re-queries wait for a new ack each time and fail when it doesn't come, and at `grace_s: 0`
nearly every answer waits. (A device that asks again later than that, with less of the grace
left than the new TTL, waits for an ack whatever the grace.) Core
warns (`confirm_short_grace`, on `firewall.grace_s`) when the setting is on and `grace_s <
ttl.max`, and the editor says the same. The defaults (120 and 300) warn: turning the setting on
is the moment to raise the grace.

## Cost

- **Setting off:** nothing. The held check isn't made, and the tag is written where the entry was
  already being written.
- **Setting on, entry held:** one comparison. The enforced-path lookup isn't reached.
  `tests/fw_alloc.rs` holds this at no extra allocation over the setting off (2 allocation
  operations per address either way: the key list), and its hand-run measurement gives the time
  per answer at the ensure point on a release build. Three runs on a shared, loaded machine, off
  then on: 289 and 294 ns, 253 and 243 ns, 242 and 243 ns. The difference is inside the spread
  between runs.
- **Setting on, entry not held:** the enforced-path lookup (allocation-free;
  `LocalNets::contains` no longer builds a `String` per call), then the wait every answer for a
  new entry already made: a watch channel, a `Vec` and a task wake per key.
- **Memory:** none added in the map.

`tools/workload` was not used for this: its profile has `firewall.add_entries` off and no helper
runs (its README leaves the firewall path to #156), so its edge never reaches this code.

## Consequences

- With the setting on and `grace_s < ttl.max`, a re-query at the end of a TTL can fail at
  `ack_wait_ms`. This bends "an entry that is live answers at once" for entries due an extension;
  it is what the setting is for, and the warning says how to avoid it.
- The map keeps one expiry per entry, the newest sent. While an extension is queued and not yet
  acked, another confirming answer for the same key waits for an ack of its own, even where the
  expiry acked before would have covered it.
- An answer of a profile without the setting, for a key another answer is waiting on, joins that
  wait as it always did, including a wait this setting started for an extension. It is never
  refused for it. This only arises for keys two profiles share (global granularity, or a device
  seen under two profiles).
- After the helper goes away, the first confirming answer finds out by its op failing; the ones
  after it are refused at once, until the fast connection is back. The fast connection counts
  as up from its `hello`, before startup is told the helper answered, so a config that goes
  live on that `hello` doesn't refuse its first answers.
- A profile with the setting holds its entries one second longer than TTL plus `grace_s`.
- If something outside Picket destroys a set, answers whose entries were held keep leaving until
  the helper reports the repair (`rules_repaired`) or the next reconcile finds the keys missing.
  Closing that would take a kernel check per answer.
- Confirming says the entry exists, not that the connection will work, and not which name or app
  uses the address afterwards: an address opened for one name is open for anything else at it.
  It does not stop DNS sent another way (encrypted DNS straight to a resolver's address). The
  setting's help text says so.

## For the release notes

Changes that reach profiles without the setting:

- A SERVFAIL the firewall asks for (`on_full: servfail` with the set or the device's share full,
  or a source address that has moved to another device) now carries EDE 0 with
  `cause=fw_set_full` or `cause=fw_address_changed`, counts in `fw_servfail` by cause, and is
  recorded at log level `blocked` with `fw.servfail` and the answer the device didn't get.
  Before, it had no EDE and was recorded only at `full`.
- `fw_ack_late` no longer counts an answer that was replaced by SERVFAIL; it counts answers that
  left before their entry was confirmed.
- A link-local client is treated as on an unknown interface (enforced if any interface
  enforces) when the edge decides whether an address is blocked for it, for temporary IP allows
  too. Before, it counted as on an arbitrary one of the interfaces with a link-local network.
- A key the reconcile finds missing or shorter in the kernel counts as absent until its re-send
  is acked: an answer for it meanwhile sends its own entry and waits up to `ack_wait_ms`, where
  it used to leave at once.
- Reconciles started because the fast queue refused ops are new, at most one per 30 seconds.
  Bulk re-sends go out 256 entries at a time, not 1,024.
- A key an answer was acked for while the startup dump was out keeps its expiry.
