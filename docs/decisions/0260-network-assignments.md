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
belongs to the controller that reported it. A network is bound to a profile by its
controller ID, so a rename keeps the binding and a same-name replacement is not bound.

A client or UniFi device gets profiles of its own through client groups and device tags that
Picket owns (#782). For every profile, every controller has two of each kind:

| Name | What it gives its members |
| --- | --- |
| `Picket:Default:<profile ID>` | The profile: plain DNS, and that profile by name. It replaces a client's network's profiles. |
| `Picket:Allow:<profile ID>` | That profile by name over DoH or DoT, besides what the member has already |

Here the name is the mapping. Earlier, an operator bound each group by its ID and a name granted
nothing, so every profile needed a group made, verified and bound by hand on every edge. Anyone who
can create a group in UniFi can add members to one, so a second step in Picket protected nothing. A
name counts only with exactly a profile's ID. Renaming such a group therefore takes the profile from
its members, as deleting it does.

Picket makes the groups and tags that are missing. UniFi's API accepts two groups of one name: both
count until Picket has moved the members of one into the other, read that back and deleted the
emptied one. Deleting a profile deletes its groups and tags, members or not, by the IDs recorded with
the deletion. A group or tag with one of the prefixes and anything but a profile's ID after it, in
any case, is reported (`unifi_profile_object`) and never used, merged or deleted.

Start with an unassigned network, including the built-in Default network. An SSID
identifies a wireless connection and has no role in admission. Treat an unverified
local source, unknown network or conflicting source binding as unresolved. A routed
client without a device match needs a single trusted network mapping. Never use a
listener address, a vendor prefix or the last known switch port as proof.

| Verified source | Ordinary DNS and unnamed DoH or DoT | Named DoH or DoT |
| --- | --- | --- |
| Client without a Profile group | Network profile, otherwise refuse | That profile and the network's additional profiles, and those of its Allow groups |
| Client with a Profile group | That group's profile, even on an unassigned network | That profile and those of its Allow groups |
| Adopted infrastructure, including a gateway | Its Profile tag's profile, otherwise refuse | That profile and those of its Allow tags |
| Several Profile groups or tags | Refuse and alert | All of theirs and those of the Allow ones |
| Pending adoption or ambiguous identity | Refuse | Refuse |

Infrastructure never takes its network's profile: a gateway is on every network, and what it may
use should be a deliberate choice. `$ctag` in a filter rule is the profile that answers
(`picket_<profile ID>`), however it was chosen.

Named DoH and DoT requests identify a profile by its editable `dns_name` label (which defaults to
its ID), while UniFi groups and tags, network bindings, `$ctag` and browser lists keep using the
immutable internal ID. Changing `dns_name` therefore does not rename UniFi groups or tags, and
clients still using the previous DoH URL or DoT name are refused once edges apply the change.

A device's first plain DNS query from a new address, such as a rotated IPv6 privacy address, can
come before the gateway knows the address's MAC. When only that is missing, and the source is an
address of the network the query came in on, the edge has the kernel resolve it, waits up to 250 ms
and chooses once more (#2175). A source still without a MAC is refused, as is one past the limit of
32 addresses resolved at once or 8 queries waiting for one address: a UDP source can be forged.

Additional network profiles require
an ordinary network profile. A named request must never fall back to an ordinary
profile. Selection refusal returns REFUSED on DNS and DoT and HTTP 403 on named DoH.
Check a temporary allow against the requesting device and the authorised profile
again after a policy change.

A device's network may have no address on the edge yet, for example during boot. Its allow then
waits, if the assignment permits it there; DNS stays refused meanwhile. A network whose gateway
address went away ends the allow (#1920).

A network can also lack only one of its subnets: a listed one the edge has not had yet, or the
delegated IPv6 prefix of one of the device's addresses. If another address of the device is on that
network, and all its networks permit the allow, the allow stays (#1935). The address without a subnet
gets no DNS, and the next re-check closes its firewall entry, until its subnet is read. This needs a
link with one network, and one that uses prefix delegation for a delegated prefix: otherwise nothing
tells what the address may do, and an IP allow ends.

## Every edge has a controller

The assignment is the only way an edge chooses a profile (#769). Earlier, an edge without a
controller chose one by address rules on the client list, a default profile and each profile's
admitted sources, on UniFi or on Debian. That was a second selector to keep in step in the edge,
core's preview and the UI, for a host nobody runs an edge on. An edge whose controller is not
connected yet has no assignment and refuses DNS.

There is no switch for controller writes, and no reduced mode for a key that may only read: Picket
keeps redirects, groups and tags in UniFi, so such a key is refused as a wrong one is.

## A network's profile redirects its DNS; non-Picket DNS fails closed

A network with a DNS profile has its port 53 redirected to Picket (#853). Earlier, redirection was
a setting per network: off, checked against an administrator's own rule, or managed by Picket. Off
with a profile filtered only devices that asked Picket by themselves, and a redirect without a
profile only cut DNS off, so the profile already says which networks get a DNAT rule. Checking a
rule Picket doesn't own left two ways to set up the same redirect.

Since #930, non-Picket DNS fails closed by default across the controller as soon as an edge
connects and holds Core's write authority (superseding the earlier choice to leave unassigned
networks on UniFi DNS): setup does not require DNS, so `picket-edge` immediately creates and
maintains zone-wide UniFi Zone-Based Firewall `REJECT` policies blocking direct Gateway `:53`,
external `:53, :853`, and DPI `"DNS over HTTPS (DoH)"` / `"DNS over TLS"` for every non-Gateway,
non-External zone (`Internal`, `Vpn`, `Dmz`, `Hotspot`, and custom zones), with UniFi Flow logging
enabled. Unassigned networks therefore fail closed until given a profile, and routed VPN/Teleport
zones are blocked from direct DNS as a safeguard until dedicated VPN DNS redirection is
implemented. Administrators can still allow targeted DoH/DoT bypasses in UniFi by placing an
`ALLOW` policy ahead of Picket's rules (and use `picket-edge-helper dns-bypass on` for emergency
local `:53` recovery).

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
lease the edge would refuse every client. Core therefore sends the current assignment earlier, by
one fifth of the previous lease's lifetime, clamped to at least two minutes and at most twenty
minutes before that lease ends (twenty minutes for the 24-hour default lifetime, which covers the
edge's 15-minute-15-second reboot clock-floor allowance plus time for rendering and delivery; three
minutes for the shortest 15-minute lifetime, so the previous assignment is still kept for 12
minutes after a move). Once the edge applies the current assignment, only the clients of the
missing profile lose DNS. An edge that can't reach core then refuses every client until it can.
Switching earlier still would survive a longer outage of core, but take DNS from the moved clients
sooner. Core also sends the current assignment when there is no usable previous one, as after a
change of controller. Every other assignment change waits too while the previous one is in use,
including one that takes access away.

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
  cannot replace a complete snapshot. A read is complete when UniFi gave every list in full, every
  record in them passed its checks, and the inventory holds everything that decides who gets DNS:
  the networks, the UniFi devices, the groups and tags with all their members, and every connected
  client. Only offline clients in no group may be left out of it, past 8,192 clients, and the
  inventory says how many (`clients_left_out`). Earlier such a site had no complete read, so its
  assignment ran out and DNS ended a day later, though those clients have no part in an assignment.
  They are its names, their pages and the choice to give one a profile. So a client that isn't
  listed is unknown to Picket, never gone. Failure to read adoption state cannot
  turn infrastructure into an ungrouped client. Reconcile after reconnects.
  Webhook delivery cannot prove a membership or port change.
- Redirect IPv4 DNS and always reject IPv6 DNS, and verify each separately. IPv6 DNS isn't redirected:
  any IPv6 NAT rule makes UniFi switch the gateway's hardware acceleration off, and it stays off
  (#2395; `docs/unifi-dns-redirection.md`, "IPv6 DNS"). Leave owned redirects in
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
