# 0260. Network assignments and device evidence

Issue #729; since #741 each edge has its own single-site controller, and since #769 every edge
runs on a UniFi gateway. This decision
supersedes the address lists in
[0220](0220-shared-configuration-and-live-defaults.md) and the manual exemptions in
[0050](0050-confirm-before-answer.md). It leaves profile filtering and confirmation
modes independent of how an edge selects the profile.

## Which profile applies

A profile is shared. Its assignments belong to an edge, whose own controller has
one site. A change to the profile affects every edge using it. A membership change
belongs to the controller that reported it. Creating or choosing an object establishes its binding by ID. A name
like `Picket:Profile:work` helps operators recognise the object. Copying that name
does not grant access. Report a deleted or misleadingly renamed binding and require
explicit selection of any replacement.

Start with an unassigned network, including the built-in Default network. An SSID
identifies a wireless connection and has no role in admission. Treat an unverified
local source, unknown network or conflicting source binding as unresolved. A routed
client without a device match needs a single trusted network mapping. Never use a
listener address, a vendor prefix or the last known switch port as proof.

| Verified source | Ordinary DNS and unnamed DoH or DoT | Named DoH or DoT |
| --- | --- | --- |
| Client with no mapped group | Network profile, otherwise refuse | That profile and explicitly allowed additional profiles |
| Client with one distinct mapped profile | Group profile, even on an unassigned network | Only the group profile |
| Client with several mapped profiles | Network profile if among them, otherwise refuse and alert | Only those group profiles |
| Adopted infrastructure, including a gateway | Sole mapped tag profile | Only that profile |
| Pending adoption, ambiguous identity or infrastructure without a unique profile | Refuse | Refuse |

Collapse duplicate grants for the same profile. Additional network profiles require
an ordinary network profile. A named request must never fall back to an ordinary
profile. Selection refusal returns REFUSED on DNS and DoT and HTTP 403 on named DoH.
Check a temporary allow against the requesting device and the authorised profile
again after a policy change.

## Every edge has a controller

The assignment is the only way an edge chooses a profile (#769). Earlier, an edge without a
controller chose one by address rules on the client list, a default profile and each profile's
admitted sources, on UniFi or on Debian. That was a second selector to keep in step in the edge,
core's preview and the UI, for a host nobody runs an edge on. An edge whose controller is not
connected yet has no assignment and refuses DNS.

There is no switch for controller writes. Whether Picket can write follows from the API key's role
on each read. A key that is refused or may only read is reported, and the remedy is a new key.

Tests need no UniFi gateway. `picket-test-edge` (`apps/picket-edge`, feature `testkit`) is the same
edge with the kernel's interface and neighbour tables replaced by one LAN on the loopback link, and
`picket-test-edge controller` serves the controller that lists it. Core, assignments, bundles and the
DNS path are the real ones.

## While a configuration is held

Core can hold an edge's new configuration back, for example over its memory budget, while
assignments keep changing. An assignment that names a profile the held configuration lacks would
stop DNS for the clients it applies to (#747). Core keeps sending the previous assignment instead,
and the networks page says which profile is missing and why.

A read confirms only the assignment built from it, so nothing renews the previous one. Past its
lease the edge would refuse every client. Core therefore sends the current assignment two minutes
before that, and once the edge applies it only the clients of the missing profile lose DNS. An edge
that can't reach core then refuses every client until it can. Switching earlier would survive a
longer outage of core, but take DNS from the moved clients sooner. Core also sends the current
assignment when there is no usable previous one, as after a change of controller. Every other assignment change waits too while
the previous one is in use, including one that takes access away.

## Investigating a query

Keep the exact applied assignment revision and reason with the permitted record.
A later membership edit, a rename and a delayed controller report all have different
meanings. Replay uses the recorded policy. A controller correction may improve the
location evidence without changing the policy used at query time. A device-free
lookup remains device-free, including when its name and time happen to match a
known device.

For a wired guest, follow verified parent observations to the switch and port.
Prefer a timestamped port event over a stale client attachment. Keep a bridged
guest distinct from its parent. For translated traffic show only the visible
source. For wireless clients show the access point and identify any wired port
as its uplink. Keep gaps explicit when a move, address reuse or clock uncertainty
prevents attribution. The first observation after the query cannot prove where
the client was earlier.

The query window needs the last state at its start and the changes that followed.
An alert can outlive that window. Its saved evidence must still explain the event
after ordinary query history expires.

## Operating boundaries

- Only an edge communicates with its own controller, and only with a single-site
  controller (one that lists more than one site is refused). Read access covers
  the site, networks, known and active clients, groups, device tags, adoption,
  topology, port history and firewall state. Renames, membership edits and managed
  redirects need an admin's key. Verify writes by reading back.
  A controller accepting an edit and an edge activating it are separate events.
- Treat internal Network API capabilities as version-dependent. Partial reads
  cannot replace a complete snapshot. Failure to read adoption state cannot
  turn infrastructure into an ungrouped client. Reconcile after reconnects.
  Webhook delivery cannot prove a membership or port change.
- Verify redirects separately for each address family. Leave owned redirects in
  place on an unexpected stop. A planned decommission must account for each
  owned rule. Never remove a rule solely because its name looks familiar.
- An existing UniFi block still applies in Monitor and Off. Enforce requires a
  verified matching block and safe placement for that network and family.
  Withhold a grant that could skip a matching administrator deny.
- Configure permanent exceptions in UniFi. They do not bypass DNS interception,
  IPv6 rejection or strict confirmation. Strict confirmation can yield SERVFAIL
  even if a static rule would permit the connection. A late acknowledgement
  alone cannot establish whether a connection failed.
- A gateway resolver can forward other clients' traffic. Loopback alone never
  proves gateway origin. Blocking the gateway's own outbound traffic is handled
  separately by `picket-unifi-guard` (`apps/picket-unifi-guard/README.md`).
