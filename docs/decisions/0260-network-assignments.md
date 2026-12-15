# 0260. Network assignments and device evidence

Issue #729; since #741 each integrated edge has its own single-site controller. This decision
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

## Standalone edges

An edge without a UniFi controller uses the local client rules and default profile.
A shared address range can select a profile for many devices. Count and
group each device by the observed MAC on that edge, or by its address
when no MAC is visible. The client rule’s display name identifies the
rule only. For a routed source the address alone cannot distinguish two
successive holders without additional evidence.

Set **Admitted sources** on the profile using IP addresses, prefixes or
MAC addresses. The default covers IPv4 and IPv6. An empty list admits
nobody on standalone edges. Edges with a UniFi controller ignore this
list, the client rules and the default profile. Use **Networks** to
preview their permissions before enabling the new assignments.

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
  topology, port history and firewall state. Enable write access separately for
  renames, membership edits and managed redirects. Verify writes by reading back.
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
  proves gateway origin. Keep gateway destination access Off until the local
  egress path, management reachability and automatic rollback are verified.
