# 0350: UniFi ids that change

Issue: #2847.

## Context

UniFi Network 11 gives nearly every object a new id: the site, networks, zones, NAT rules, client groups and
clients. Everything Picket keeps for a network hangs on its id: the profile, the destination access, redirects,
allows, history. Core took the console for another one, so an ordinary update left a home without DNS until all
profiles were assigned again.

Network 11 also says what the old ids were: `legacy_id` of the site and of each network.

## Decision

**Picket goes on with the id an object had first.** The edge turns UniFi's id into this *kept* id as it reads,
and back as it writes to UniFi. Core never sees that an id changed. DNS goes on through the update, and also when
Network 10 comes back.

- **One place translates:** `apps/picket-edge/src/controller/ids.rs`. UniFi's own id has a type of its own
  (`LiveId`), which only this module turns into the kept one.
- **Never guessed.** `legacy_id` counts only in the form of the old ids. A read in which two objects claim one kept
  id, one's old id is another's now, an old id isn't the one known before, or networks have an old id but the site has
  none, doesn't count: the last snapshot stays in force.
- **Remembered.** The edge keeps the pairs of the reads that Core took in `state.json`, in case UniFi drops
  `legacy_id` later or leaves out a network for a while. They count for the same controller generation with the same gateway connected, and for
  nothing else.
- **The same console.** Core also gets the site's current id. When it changes, Core takes the read only with the
  recorded gateway connected: a backup restored on another gateway names the same old ids. The edge itself takes no
  old id it doesn't remember while no gateway is connected.
- **Redirects** have no old id. The edge takes a recorded rule for the one under another id only if exactly one rule
  has an id of the other form, old or new, Picket's prefix, and the same network, family and target. If a copy
  exists, neither is touched, and the edge reports a conflict. A pass between the update and the first complete read
  changes nothing. The firewall policies are found by the marker in their description, a minute
  after the old ids are gone: a list may lack one by mistake.

**The guard takes over the new ids.** `picket-unifi-guard` knows its firewall groups, WAN SLA and NAT rules by
their ids alone, and UniFi names the old ones of none of them. It would have made all of them again, and its group
of gateway addresses no longer followed a change of address.

- It records what it writes into each object (`contents` in `unifi-state.json`), and the administrator's WAN SLA
  that an uninstall brings back. The object under a new id is the recorded one if it is the only one that holds exactly
  that and isn't recorded already. A name alone proves nothing.
- Every command that goes by the records does this first, so `cleanup-orphans` doesn't delete rules in use. Taking
  over an id changes nothing in UniFi.
- Provisioning changes nothing while the guard can't tell its own objects for certain: it would make them a second time.
- If UniFi has no group of gateway addresses that the guard knows as its own, the regular check fails, whatever the
  cause.

## Considered

| | Core moves the ids | `external_id` as the key | the edge keeps the old id |
|---|---|---|---|
| Core's data | about 12 tables to rewrite, with their history, and the edge's own state | another meaning, nothing to move | unchanged |
| DNS during the update | refused until the move has reached the edge | goes on | goes on |
| The site | by `legacy_id` | has no such id: needs `legacy_id` too | by `legacy_id` |
| UniFi leaves the field out | no matter after the move | the network looks deleted, as `external_id` is missing at times | remembered |
| Back to Network 10 | refused again | goes on | goes on |

## Limits

- A network whose `legacy_id` is missing in the reads after the update counts as a new one: nothing tells it from a
  network made since. It is refused DNS until a read has the field. For 24 hours after UniFi called the site by another
  id, Core deletes no network's settings, so its profile and destination access apply again with that read. Later they
  go once every read for an hour has lacked it. Its redirect may be left as a conflict until a person deletes the
  rule in UniFi.
- A first read after the update without any `legacy_id`, not even the site's, looks like a console set up anew once
  a gateway is connected: every network has to be confirmed by a person.
- The guard doesn't follow the way back to Network 10. A person removes its objects with `cleanup-orphans` and
  provisions them again. The WAN then has UniFi's default SLA, not the one the administrator had before the guard.
- Client groups and tags are matched by name, so their new ids only show in the history.
- What the guard can't tell for certain stays for a person: the check names the commands. An administrator's WAN SLA
  that was changed since is found by its name.
- `cleanup-unifi` goes by `legacy_id` alone. Under a UniFi that no longer has it, the redirects are left for a person.
- If the console does count as another one, `unifi_profiles_lost` names the networks that lost their settings.
