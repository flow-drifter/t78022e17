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
  id, one's old id is another's now, or an old id isn't the one known before, doesn't count: the last snapshot
  stays in force.

## Considered

| | Core moves the ids | `external_id` as the key | the edge keeps the old id |
|---|---|---|---|
| Core's data | about 12 tables to rewrite, with their history, and the edge's own state | another meaning, nothing to move | unchanged |
| DNS during the update | refused until the move has reached the edge | goes on | goes on |
| The site | by `legacy_id` | has no such id: needs `legacy_id` too | by `legacy_id` |
| UniFi leaves the field out | no matter after the move | the network looks deleted, as `external_id` is missing at times | remembered |
| Back to Network 10 | refused again | goes on | goes on |

## Limits

- A network whose `legacy_id` is missing in the very first read after the update counts as a new one: nothing tells it
  from a network made since. It is refused DNS until a read has the field. Core deletes no network's settings in the
  read that first shows the new ids, so the profile comes back with that read. Its redirect may be left as a
  conflict until a person deletes the rule in UniFi.
- Client groups and tags are matched by name, so their new ids only show in the history.
- `cleanup-unifi` goes by `legacy_id` alone. Under a UniFi that no longer has it, the redirects are left for a person.

