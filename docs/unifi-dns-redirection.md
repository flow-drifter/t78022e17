# DNS redirection, firewall blocking, and destination access per UniFi network

Picket enforces a fail-closed DNS posture on UniFi gateways using two complementary layers:

1. **Zone-wide UniFi DNS/DoT/DoH block policies (armed immediately on controller connect).** As
   soon as an edge connects to its UniFi controller and holds Core's write authority—even before
   any network has a DNS profile assigned, since initial setup does not require DNS—`picket-edge`
   creates and maintains three UniFi Zone-Based Firewall policies (`REJECT`, `IPV4_AND_IPV6`,
   `loggingEnabled: true`) via the UniFi Network Integration API v1 for every firewall zone except
   `Gateway` and `External` (`Internal`, `Vpn`, `Dmz`, `Hotspot`, and custom zones):
   - **Gateway `:53` (`PicketEdge:DNS-GW:<zone>`, `<Zone> → Gateway`, TCP/UDP `53`):** blocks
     direct client access to UniFi's local `dnsmasq` on port `53`. Local `picket-edge` forwarding
     to `dnsmasq` stays on loopback (`lo`) and never enters zone firewall chains; gateway DoT
     (`:853`) and DoH (`:9853`) listeners remain reachable.
   - **External `:53, :853` (`PicketEdge:DNS-Ext:<zone>`, `<Zone> → External`, TCP/UDP `53, 853`):**
     deterministically blocks external plain DNS, DoT (`853/tcp`), and DoQ (`853/udp`) without
     depending on DPI.
   - **External DPI DoH/DoT (`PicketEdge:DNS-App:<zone>`, `<Zone> → External`, DPI `APPLICATION`):**
     blocks `"DNS over HTTPS (DoH)"` and `"DNS over TLS"` (application IDs resolved dynamically by
     name from `/integration/v1/dpi/applications`; all protocols and all connection states so DPI
     inspects TLS ClientHello/SNI). If UniFi DPI is disabled in site settings, the edge raises
     `unifi_nat:dns_firewall_dpi_disabled` while keeping the policies in place so DPI blocking
     activates as soon as DPI is turned on. Note that UniFi's DPI engine inspects SNI and does not
     match IP-literal DoH (for example `https://198.51.100.53/dns-query`); blocking IP-literal DoH
     requires `destination = enforce`.
2. **Per-network port-53 DNAT redirection (active when a network has a DNS profile).** Picket
   redirects the IPv4 port-53 traffic of every network that has a DNS profile to its own listener (DNAT
   in `nat PREROUTING` rewrites port `53` to `edge_dns.port` before the filter table sees it, so
   the `<Zone> → Gateway :53` reject doesn't apply to redirected networks; the zone's other policies
   do, see [Letting redirected DNS through the firewall](#letting-redirected-dns-through-the-firewall)). There is no
   separate switch: assign the network a profile to redirect it, and take the profile away to stop.
   The edge keeps one DNAT rule of its own per network in UniFi and proves on the gateway that
   queries reach it. IPv6 port 53 is rejected on these networks instead, see
   [IPv6 DNS](#ipv6-dns).

Networks without a profile, and VPNs of a kind Picket doesn't redirect ([VPN networks](#vpn-networks)),
have no port-53 DNAT redirect, so the zone-wide firewall policies intentionally fail closed on them:
their devices cannot fall back to UniFi's `dnsmasq` or external resolvers. Because all managed policies set
`loggingEnabled: true`, blocked attempts are recorded in UniFi Flows (client IP and port, not the
queried domain name).

The edge puts back any change that may narrow one of its policies or redirects. That includes fields
Picket doesn't know, unless they are `null`, `false` or empty: any in a policy outside its action, and
those in the filters of a redirect. It writes once, and again only when the rule changes or the edge restarts.
What it does about a field that UniFi keeps through the write depends on the field:

- **One that narrows the rule:** the schedule, the connection states, IPsec, and anything in the filters of a policy or
  redirect. The rule doesn't count as protection, and the edge raises `unifi_nat:dns_firewall_failed`, which
  names the policy and the field, or `unifi_nat:unverified` for a redirect.
- **Any other field of a policy that Picket doesn't know:** the policy counts as in place, and the edge raises
  `unifi_nat:dns_firewall_unknown_field`, which names the field, until it is gone or Picket knows it. UniFi adds
  fields with its updates and may set them in every policy, as Network 11 does with `reportFlowEnabled`. If such a
  field did narrow the policy, somebody could weaken Picket's block with it and Picket would only warn.

An edge also sets the destination access of each UniFi network, by the network's controller id:
`destination` is `off` (default), `monitor` or `enforce`. Monitor counts misses without opening
destinations; Enforce opens destinations only above a verified UniFi block. Picket itself blocks no
destination: UniFi's `Block All` does, and Enforce lets through what a lookup opened. Use the action
*Reject* for it: with *Block*, refused connections time out
([Changing UniFi firewall rules](unifi-firewall-changes.md)). Enforce can't work on a guest network
([Guest networks](#guest-networks)).

An edge sets at most 64 network policies and redirects at most 64 networks; each redirected network
is one NAT intent in that edge's own manifest.

### IPv6 DNS

On a network with a DNS profile the helper rejects IPv6 port 53 at once (`PICKET-DNS6`), to the
gateway and to any other address, so that a client can't skip Picket over IPv6. TCP gets a reset,
anything else ICMPv6 "port unreachable". Clients are expected to ask over IPv4 then. IPv6 addresses
and traffic work as usual: a client gets a site's IPv6 addresses from Picket over IPv4 DNS.

- **A device that can only ask for DNS over IPv6 gets none from Picket on port 53.**
- **Only the first few queries of a burst are refused at once.** The gateway's kernel limits how many
  refusals it sends to one client. On a gateway, about 6 queries sent together were refused at once, and the
  rest of a burst of 20 or 50 got no answer within 1.5 seconds. At one query every 200 ms each was refused at
  once. TCP attempts made at the same time waited about a second too. Picket leaves the kernel's setting as
  it is.
  - **Browsers:** no noticeable difference on Android 15 and Ubuntu 26.04, and hardly any on Windows 11.
    This was tried in virtual machines, when Picket still answered "administratively prohibited". Real
    phones and laptops, iPhones and Macs weren't tried.
  - **Programs that look up many names at once** with the C library's own lookup, as in containers: of 40
    names, 36 or 37 waited 5 seconds.
  - **To avoid the wait,** switch IPv6 off for that network in UniFi. UniFi's form for a network with IPv6
    has no choice to hand out no IPv6 DNS server: **Auto DNS Server** is on, or at least one address is
    required (read in the interface files of UniFi Network 10.6.111).
- **A UniFi policy can't open IPv6 port 53** on such a network: Picket's reject comes before every
  UniFi policy. A policy can open DoH, and DoT while `unifi_dot_managed` is true, as under
  [Administrator DoH/DoT bypass rules](#administrator-dohdot-bypass-rules). Picket doesn't filter that
  DNS.
- **An IPv6 NAT rule can get past the reject**: one that sends port 53 to another port acts before the
  firewall. UniFi's Content Filtering makes such rules too. The network's IPv6 DNS then reports `missing` with the reason, and the edge alerts
  (`edge_redirect_missing`). Picket leaves the rule alone.
- **IPv6 DoT** (TCP `853`) to other addresses is rejected too, unless `unifi_dot_managed` is true. The
  edge sets that only while it verifies that UniFi's `PicketEdge:DNS-Ext:*` policies are armed and
  ordered across every zone but `Gateway` and `External`. UniFi's policies then decide, as for IPv4.
  Otherwise the port stays rejected: while the edge has no authority to write to the controller, on an
  unsupported controller (`unifi_nat:dns_firewall_unsupported`) and after a failed reconciliation
  (`unifi_nat:dns_firewall_failed`). Only the last two raise an alert.

Picket doesn't redirect IPv6 DNS, because **any IPv6 NAT rule makes UniFi switch the gateway's hardware
acceleration off**, also one an administrator makes. All routed traffic then goes through the CPU.
UniFi switches it off each time such a rule is created or enabled, and doesn't switch it on again, not
even when the rule is deleted. To get it back, remove every IPv6 NAT rule, then open **UniFi Devices**,
the gateway, **Settings** in UniFi Network and tick **Hardware Acceleration**. The checkbox can't be used
while an IPv6 NAT rule exists.

### Letting redirected DNS through the firewall

A redirected query reaches the zone firewall with the edge's port (`edge_dns.port`, 5335 by
default), not 53. UniFi's default policies let the `Hotspot` and `Dmz` zones reach only a few of
the gateway's ports, 53 among them, so they would drop it. An administrator's `Block All` towards
the gateway does the same in any zone.

In each zone that holds a redirected network the edge therefore keeps one more policy,
`PicketEdge:DNS-Allow4:<zone>` (`<Zone> → Gateway`, `ALLOW`, IPv4, TCP/UDP, not logged):

- **Only the zone's redirected networks** are its source. Other networks there don't gain a way to the port, and the edge refuses queries from a
  network without a profile anyway.
- **A VPN is named by its addresses.** UniFi accepts no VPN in a policy's list of networks. In a zone with a redirected
  [VPN network](#vpn-networks) the source is therefore the IPv4 ranges of all redirected networks there: a WireGuard
  server's subnet, an IPsec site's remote networks, a LAN's subnet. The policy follows when a range changes in UniFi,
  with the next regular read. While UniFi leaves out a VPN's addresses, the policy keeps the ones it has, and the edge
  reports the network. A site whose only network is `0.0.0.0/0`, or that has none of IPv4, gets no policy and is reported.
  The ranges of a site that Picket [refuses because they overlap](#vpn-networks) are in the policy all the same, so another
  VPN with addresses in them reaches the port; the edge refuses its queries.
- **Only the ports redirects go to.** On a port change it holds the new port before the redirect
  moves, and the old one until the edge releases it (see "Port change" under
  [Lifecycle](#lifecycle)). While UniFi refuses that change, the redirect stays on the old port.
  A new redirect is made even if its policy was refused, and the network is reported: without the
  redirect it would have no DNS either, as Picket's block policies refuse it. In a zone that lets the
  port through, DNS works without the policy.
- **Order:** like Picket's block policies, it goes at the end of the administrator's own policies
  but above an enabled `Block All` for the zone or for one of its networks, also one that names a VPN server, a site-to-site
  tunnel, addresses that include the whole network, or all addresses but some that have none in common with it. A profile
  thus gives a network DNS from Picket in spite of a `Block All`. To keep a network from Picket's DNS, take its profile away.
  An administrator's narrower policy above it, such as a block of the port, stays there and wins. A
  block of the port has to come before the first such `Block All`: below it, it has no effect.
- **Changes:** it follows a network to another zone. The firewall helper notices the move once UniFi has
  changed the gateway's rules, and the edge then reads UniFi, at most once a minute. Where the helper can't tell
  the zone, the policy follows with the next regular read. The policy goes once the last redirect of the zone
  is gone, after its network lost its profile. An edited policy is put back; one whose
  `PicketEdge:` prefix or marker was removed is the administrator's for as long as it is missing.
- **Incomplete lists:** UniFi sometimes answers without some networks, their ids or the zones' lists of
  networks. The edge records in `unifi-state.json` which networks its policy names, so it still finds
  their zone. If the zone is missing, or names no network at all, the policy stays for the networks that
  are still redirected, and the edge reports them. A zone that names others but not this one shows
  that the network has left it, and the policy no longer names it. The policy of a network deleted in
  UniFi goes with its redirect at the latest.

The same goes for the zone's block policies: they stay while UniFi leaves the zone out of its list. For such
a zone the edge makes no new policy, and if `DNS-GW` or `DNS-Ext` is missing it doesn't count DNS as protected. When a zone
is deleted, UniFi deletes its policies and the edge forgets them a minute later.

A list can also lack policies that are there. The edge keeps a minute what it recorded of them, also that an
administrator took one over, and makes none again before. Until then the zone doesn't count as protected, and a
redirect keeps its port. A policy that an administrator deleted is back after that.

When the edge can't put the policy in place, finds no zone for a network, or finds a policy above
its own that blocks the port, it raises `unifi_nat:dns_firewall_redirect_blocked`. The alert names
the networks, the reason and the policy to add in UniFi. So it does when an
administrator took over its policy and none of theirs allows the port, even in a zone that UniFi
opens by default. The edge doesn't recognise every block: one that matches only some of a network's addresses or
single devices, names a port list or a saved address list, or runs on a schedule raises no alert. Neither does one that covers
a network only by several smaller ranges or by a range from one address to another. One of all addresses but some counts
for a network only if every one of those can be read, one of IPv4 at least, and UniFi says all of the network's addresses.

### Administrator DoH/DoT bypass rules

To permit direct DoH or DoT to a specific resolver for a client or network (for example, during
testing, or for Picket Core when Core runs on a LAN host behind the gateway and queries upstream
DoT/DoH resolvers for DNSSEC validation, cross-check, or `dns` lookup providers), create a normal
UniFi `ALLOW` Firewall Policy in UniFi Network ordered **above** Picket's `PicketEdge:DNS-Ext:*`
and `PicketEdge:DNS-App:*` policies and **above** any enabled zone-wide or per-network `Block All`
catch-all policy. Picket preserves administrator `ALLOW` policies placed ahead of its rules while
keeping its own managed policies in `beforeSystemDefined` and directly above any enabled
zone-wide or per-network `Block All` catch-all policy (so `Enforce` mode's `PURE_MODULES` layout
stays valid even with DPI policies present). Plain port-53 traffic on redirected networks is still
intercepted in `nat PREROUTING` before filter policies run.

Picket never creates these rules itself: the gateway cannot reliably tell which source address is
Core's behind NAT, containers, proxies or dual-stack hosts, and opening its own fail-closed boundary
is the administrator's decision.

**Core behind the gateway.** Core queries the DoT and DoH members of the upstream groups it uses
itself: its resolver's group (`resolver`, unless it is `system`), `dnssec.group`, `crosscheck.group`,
the server groups of `dns` lookup providers, and the `dns_group` of HTTP lookup providers without
a proxy of their own. For the groups that connect directly (without an outbound proxy), add a rule
before you [connect the controller](unifi-controller.md#first-connection), for example:

| Field | Value |
| --- | --- |
| Action | `ALLOW` |
| Source zone and address | Core's zone, `<core-ip>` (Core's IPv4 and IPv6 addresses, whichever it uses) |
| Destination zone and address | `External`, the IP addresses of those DoT and DoH members, for example `192.0.2.53` and `2001:db8::53` |
| Protocol and port | TCP `853` for DoT members, TCP `443` for DoH members (or each member's configured port) |
| IP version | IPv4, IPv6 or both, matching the addresses above |
| Position | Above any enabled `Block All` catch-all in Core's `<Zone> → External` ordering |

An `ALLOW` already in `beforeSystemDefined`, above any enabled catch-all, when the edge connects
stays above Picket's policies: Picket inserts them directly above the first enabled catch-all, or
at the end of `beforeSystemDefined` when there is none. A rule created afterwards is added below
them and has no effect until you move it up. After the first complete read, check that the rule
sits above `PicketEdge:DNS-Ext:<zone>` and `PicketEdge:DNS-App:<zone>` for Core's zone. Keep the source to Core's addresses and the destinations to those members: add a
rule or widen it when you add a member, and remove it when Core no longer needs it. On a network
with a profile, IPv6 DoT also depends on `unifi_dot_managed` (see [IPv6 DNS](#ipv6-dns)).

Alternatively, route those groups through an outbound proxy reachable from Core
(`docs/decisions/0210-outbound-proxies.md`, "Upstream groups"). Core then connects only to the
proxy, so scope any `ALLOW` rule to the proxy's address and port instead of the members.

## Before assigning a profile

An administrator's own rule on the network's port 53 is a conflict: Picket writes nothing until it
is gone. Remove it in UniFi first. Check both families on the reporting edge before relying on the
change. A device whose profile comes from its own group is redirected only on a network with a
profile: to answer only some devices, give the network a profile that blocks everything and those
devices their own.

Monitor and Off leave UniFi blocks in effect. Moving from Enforce to either mode can therefore
interrupt traffic.

Saving the setting confirms it for the edge and its controller generation.
[Replacing the controller or its credentials](unifi-controller.md#replacing-the-controller)
suspends it, and the network's profile with it. A direct edge settings change cannot confirm a
policy. Removing a policy and restoring the same settings does not restore its approval. During
suspension Picket withholds the policy and keeps the existing redirects. Inspect those redirects
before disconnecting an edge. After a complete read, review and confirm each profile and policy in
Networks, including those whose settings did not change.

## API

- `GET /api/ui/v1/unifi/network-policies?edge=` (edge optional) lists one row per network of
  each edge's controller (WAN networks left out), plus a row for each network whose
  policy names a network gone from the read, and for each network with Picket rules left over
  from a controller or network gone. A row carries `edge`, `network`, `name`, `policy`,
  `redirect` (whether the network has a profile in force), `status` (what the edge last reported under its controller generation in force, or null),
  `status_at`, `nat` (the edge's result per family, and a `cleanup_pending` result
  per rule still to clean up), `generation`, `editable`, `off_only`, `suspended` and
  `reason`. A suspended row gives the reason for suspension. Status is shown only
  for a report under the applicable policy and controller generation.
- `PUT /api/ui/v1/unifi/network-policies` takes `{edge, generation, base, policy}`, where `base` is the
  row's `policy` that the change started from. If another policy is stored by now, Core refuses the
  save with `409 intent_changed`.
  Core checks the edge's controller generation is still that one, the network is in the edge's
  latest read,
  enabled and not routed. It then saves the edge with that one policy changed, through the edge's
  usual config checks. The default policy (`off`) removes the saved one. A missing, disabled or routed network
  can still have its saved policy removed. An `off_only` row permits only removal.
  The response includes the resulting row.
- `DELETE /api/ui/v1/unifi/network-policies/cleanup/{marker}` dismisses a rule Picket can't
  prove gone (see Lifecycle), once a person removed it in UniFi.

## How a network is found

The edge resolves a network to the one interface that holds its gateway address in a fresh
interface read. A network with no such interface, with addresses on several interfaces, or
sharing an interface with another configured network gets nothing applied. Its status says why.
A WireGuard server's network is found the same way, on `wgsrv<n>`. An IPsec tunnel's interface is the one UniFi names.

The edge looks networks up as a config goes live, and again when its interfaces or its UniFi
assignment change. While it can't read its interfaces, each network stays on the interface last
found for it, and the status reports it as unverified. After a start, the helper keeps the rules
of the edge's earlier run until the first lookup, so a restart doesn't interrupt an enforced
network.

An edge that loses its assignment, because it can't fetch or store the next one or core withdraws
it, refuses DNS. The helper then lets nothing through any more, so UniFi's block, where it is in
place, refuses every destination of an enforced network, those a lookup had opened included. Where
it rejected IPv6 DNS it goes on doing so, until a configuration or another assignment ends that.

For a LAN using IPv6 prefix delegation, a controller read can omit the
current prefix. For queries that reach the edge, it uses a connected global
IPv6 /64 from the fresh interface table only when the LAN gateway uniquely
identifies the link. The source still needs a neighbour binding on that link.
Renumbering takes effect on the next interface read.

## Status

Each family reports DNS interception (`redirect`, `redirect_after_sign_in`, `reject`, `missing` or `unavailable`) and
destination access (`active`, `no_block`, `partial` or `unavailable`) with a reason. Redirect
proofs require a fresh NAT table and gateway address read on the helper's current pass: any
failed NAT table or address read immediately withholds redirect proof. The IPv6 reject also needs the
IPv6 NAT table, to show that no rule there sends port 53 past it. Filter scopes
(source-scoped destination blocks and IPv6 DNS reject proofs) refresh gateway addresses every
60 seconds on filter-only re-assert passes and may reuse cached addresses for at most 180 seconds
(inclusive) after a failed refresh while reporting the address failure as pending; once the cache
exceeds 180 seconds, filter scopes also become unverified. A failed filter table read always
leaves the family unverified. A missing helper makes every family unavailable.

### VPN networks

Two kinds are redirected like a LAN once their network has a DNS profile: **a WireGuard server on the gateway**
(UniFi's *VPN Server*) and **a route-based IPsec tunnel to another site**. That profile is for the whole VPN network.
As on a LAN, a device can name one of the network's additional profiles over DoH or DoT.

- **Without a profile Picket gives its devices no DNS.** Port 53 stays blocked, to the gateway and to the internet,
  as on any network without one. A DNS server in one of your LANs stays reachable if UniFi lets the VPN go there.
- **There are no settings per device.** VPN devices have no MAC address, and UniFi lists them in no group.
  The query log shows the address in the tunnel.
- **No temporary allows.** They need a verified MAC address.
- **No destination access.** Monitor and Enforce aren't available.
- **Limits go by address.** Each address in the tunnel counts as one device. A whole site behind one address
  shares the places of one: 64 questions that wait for an answer at a time (`limits.client_inflight`), and in a flood it
  gives way first.
- **Only the VPN's own devices get its profile.** A query has to come in on the VPN's interface from an address
  of the VPN. From any other network such an address is refused, and so is a LAN's address from the VPN.
- The redirect opens the edge's DNS port to the VPN, and nothing else.

Networks behind a WireGuard peer (its *allowed IPs*) are refused as `unknown_network`: UniFi doesn't list them with the
network.

**An IPsec tunnel's** interface (`vti<n>`) doesn't tell by an address whose it is. So:

- **Which interface it is** says UniFi. While that interface isn't on the gateway, nothing is redirected and the page says
  so. A policy-based tunnel has none.
- **Whose query it is** the interface and the site's remote networks, as UniFi's settings have them, tell together.
  Over TCP, DoT and DoH the best route back in the gateway's main routing table has to lead straight into the tunnel;
  other tables, as of policy routing, aren't looked at. If one of these networks has an address in common with a LAN,
  a WireGuard server, another VPN between sites (policy-based ones too) or any network connected to the gateway, the
  whole site is refused, because nothing could tell whose the address is. The same goes for every site while UniFi
  doesn't say which networks are behind such a VPN that is enabled. Networks that aren't in the settings, as those
  learnt by dynamic routing, are refused.
- **Where its DNS goes:** to the gateway's address in one of the ordinary LANs, the lowest one. It stays there while that
  address exists, also if a LAN with a lower one is added. If it goes, the site has no DNS until the edge has proved
  another one, usually for a minute or two. After the VPN was disabled in UniFi, it may go to another
  LAN's address, again the lowest one. Without an ordinary LAN nothing is redirected. UniFi's firewall treats such a
  query as one to the gateway itself (`Vpn → Gateway`), so it opens no way into that LAN.

*Disabling* the VPN in UniFi removes its interface. The redirect rule stays in UniFi and works again once the VPN is
enabled. UniFi **doesn't delete** a VPN network while a NAT rule names it, and Picket's redirect does. Take the profile
away first (*Unmanaged*), wait until the page shows no redirect, then delete the VPN.

**Not redirected**, so port 53 stays blocked on them, with a profile too: OpenVPN, L2TP, Teleport, policy-based IPsec, and
the gateway as a **WireGuard client**. UniFi treats the client as an internet connection. Devices on this side of it are
ordinary LAN devices and filtered as usual. To serve the devices on the *remote* side, Picket would need all of this:

1. **The zone:** the network is in `External`, and UniFi refuses to move it. Everything that comes in from the tunnel
   is dropped, DNS too.
2. **A firewall policy** that allows the DNS port from `External` to `Gateway`. The real internet connections share that
   chain, so the policy alone doesn't tie the remote addresses to the tunnel.
3. **The redirect** on `wgclt<n>`. This part works as for other networks.
4. **The remote addresses.** They aren't in the network, only in a static route the administrator makes.
5. **A switch, off by default:** most people use this for a VPN provider, to which nothing should be opened.

Make this gateway the WireGuard *server* instead, or use IPsec.

### Guest networks

With a guest network, UniFi puts a rule ahead of its NAT rules that sends IPv4 port 53 to its own
resolver for packets with the firewall mark `0x80000000`. `ebtables` sets that mark on guests who
haven't signed in at the hotspot portal.

**Known limitation: the hotspot portal's sign-in page doesn't open by itself.** The zone's
`PicketEdge:DNS-GW` policy also rejects the queries UniFi sends to its own resolver, because it stands
above UniFi's rule that would accept them. A guest who hasn't signed in gets no DNS answer. Phones and
laptops look for a portal by requesting a plain HTTP page by name, so they never reach the sign-in
page and can't sign in. This affects every guest network with a portal, whether it has a profile or
not, and Picket raises no alert for it. For guests, use a network with a profile and a Wi-Fi password
instead of the portal. Letting guests who haven't signed in through would give them UniFi's resolver,
which Picket doesn't filter (#2096).

**Enforce can't work on a guest network in the `Hotspot` zone.** UniFi puts a jump of its own below the
administrator's policies in the zone's internet chain. It leads to a chain that accepts guests who have
signed in and drops all others. Picket's rule would accept traffic before that check, so the helper
holds it back: the network's destination state is `unavailable`, and the reason names the guest portal.
**Guests have no internet access while a block covers the network, whichever mode is set.** Use Monitor
or Off, or move the network to another zone. The jump is UniFi's and can't be changed or removed.

- **Other networks** stay `redirect` as long as the helper can show that their packets can't carry
  the mark. While the rule is there, each pass also reads `ebtables` (`broute`, `nat`, `filter`)
  and iptables (`raw`, `mangle`). Every rule that could set the bit must be limited to other
  bridges, and the `ebtables` rule that sets it must be found. If a table can't be read, or some
  other rule may set the bit, the network is `missing` and the reason names the table or rule.
  The same goes for an interface that sits on another device, such as a VLAN on a bridge.
- **The guest network**, with a profile, reports `redirect_after_sign_in`: UniFi's rule takes
  the queries of guests who haven't signed in, and Picket answers everyone else. The helper checks
  that the marked queries go to the gateway's port 53. It can't check that UniFi marks only guests
  who haven't signed in, nor that they get an answer (see the limitation above). The state raises no
  alert, because it is how UniFi's portal works and stays for as long as the network has one. It
  doesn't delay a port change either: the marked queries never reach a Picket port. If the network's own
  redirect is missing, it is `missing` and raises the usual alert.
- Any other mark, or the same one with another mask, isn't understood: a rule that matches one and
  sends port 53 elsewhere leaves the networks it applies to `missing`.

The rules were taken from two reports. The complete `ebtables` and `mangle` tables of a gateway with
a guest network haven't been checked.

The edge reports each NAT intent separately (`verified`, `accepted`, `missing`,
`conflict`, `unsupported`, `no_target`, `failed`) and each rule
Picket created (`owned`, `creating`, `removed`, `unproven`, `released`, `unknown`). A rule the
controller accepted is not protection until the edge proves the traffic reaches its listener.

The read's `capabilities.nat` is what the controller answered for the NAT rule list of its
site, never assumed.

The edge takes its controller's NAT list whole or not at all. An entry without a valid id,
an id listed twice, or a `meta.count` other than the entries listed fails the pass
(`failed`, `incompatible` or `truncated`), and nothing is written: a rule left out could be
an administrator's conflicting redirect, or Picket's own rule that a create would duplicate.

## The managed rule

On Network 11.1.61 the rule is a DNAT with the network's id as ingress, any source and
destination address, TCP and UDP to port 53, translated to the network's gateway address
(for an IPsec tunnel [a LAN's](#vpn-networks)) and the port every edge answers plain DNS on (`edge_dns.port`, 5335 by
default). UniFi OS holds port 53 itself. The rule's description is `PicketEdge:DNS:<network>:IPv4`, with the
network's name cut to fit 32 characters; after a rename it keeps the old name until Picket next has
to rewrite the rule. Picket changes only rules it proves its own, with `PUT`
under the same id. Outside an unconfirmed update trial, the edge also mirrors its tracked and
released NAT rule ids to `<data_dir>/unifi-state.json` (mode `0640`) for offline inspection and
cleanup.

## Authority and ownership

- **Generation.** Every intent, result, target and rule carries the controller generation it was
  made or proven under. The edge acts only on intents of the generation its config is in. Core
  uses a target only from a report under the generation in force, and only when it is one of
  the network's gateway addresses, or for a tunnel of the LANs', in the edge's latest read.
- **Proof.** A rule is Picket's only while it is listed under its recorded id, in the generation
  it was recorded in, *and* still has the `PicketEdge:DNS:` prefix and the recorded network and
  family. A rule is never adopted by its name. If the id of a create never arrived, the edge looks
  for an enabled rule with the prefix that redirects the same network and family to the same
  target, and takes it only when exactly one matches.
- **Where ownership lives.** Before creating a rule the edge saves a random marker, which names
  the record and is never written to UniFi, in `state.json` and reports it to Core. Creation
  waits until Core records that marker in `unifi_nat_rules` and returns it in the manifest. This
  lets the edge recover the rule after a lost `state.json`, even if it stopped before reporting
  the rule id. Each mutation requires Core to confirm the current redirect requests and
  authority. Core keeps at most 512 rules of one edge that aren't gone, as many as a manifest
  lists. Past that a new rule waits, its network says why, and it is created once another is gone or dismissed.
- **Administrators' rules.** Picket never changes them. One on the same traffic is a conflict:
  Picket then writes nothing for that network and family. The result names rules that carry
  Picket's label without being proven Picket's.
- **Removal** happens only when core asks for a rule by marker, as no intent wants it any more,
  or when the edge finds a second rule for the same intent and has verified the one it keeps.
  The rule must still be the recorded redirect, target included. A missing intent removes
  nothing, so a manifest cut short or out of date can't. A rule without an intent that UniFi doesn't
  list stays recorded for ten minutes, as one list may lack it by mistake. One that an intent wants is
  made again when the lists have lacked it for a minute. Until then the network has no DNS if the rule
  really is gone.

## While Picket is down

DNS stays closed on purpose when the edge doesn't run: the redirects, the block policies and the
helper's rules stay in force, so a device on a network they cover doesn't fall back to an unfiltered
resolver by itself. An administrator can open DNS by hand until the edge is back. **Nothing is filtered
then**, so open it for as few devices as possible.

**One or a few devices, in UniFi.** This needs only the UniFi console.

1. Create an `ALLOW` Firewall Policy: source the device or network, destination zone `External` and the
   IPv4 addresses of a public resolver, TCP `443` for DoH or TCP `853` for DoT. IPv6 DoT can stay blocked
   (see [IPv6 DNS](#ipv6-dns)).
2. Move it above `PicketEdge:DNS-Ext:<zone>`, `PicketEdge:DNS-App:<zone>` and any `Block All` for the
   zone. UniFi adds a new policy below them, where it has no effect.
3. Set the device or its browser to that resolver over DoH or DoT, **by address**, for example
   `https://192.0.2.53/dns-query`. A resolver's name would first have to be looked up over port 53, which
   doesn't answer now. Android's Private DNS takes only names, so use DoH in its browser instead. The rule
   alone changes nothing for a device that uses ordinary DNS: its port 53 still goes to the edge.

**Every device, on the gateway.** This gives ordinary port-53 DNS back without a change on the devices.
Run it as root over SSH; it needs neither Core nor the UniFi console:

```sh
/data/picket/bin/current/picket-edge-helper dns-bypass on
```

With the egress guard installed it takes more: see "Local recovery" under [Lifecycle](#lifecycle).

**A network with `destination: enforce` needs one more step.** Its `Block All` stays, and Picket opens
addresses only for answers it gave itself. Names then resolve, but the connections are refused. Put a
second `ALLOW` above that `Block All`: source the device, destination zone `External`, any address. It has
to be this wide, as the sites' addresses aren't known in advance, so the device can then reach everything.
Pausing the `Block All` works too, but opens everything it covers for every device.

**Afterwards.** Picket keeps an administrator's `ALLOW` policies above its own and doesn't remove them, so
they go on bypassing the filter after the edge is back:

- delete every `ALLOW` you added, one above a `Block All` included, and take the resolver out of the
  device's settings;
- turn every paused `Block All` on again;
- run `/data/picket/bin/current/picket-edge-helper dns-bypass off`, if it was on;
- undo a changed DHCP DNS server, and put the egress guard back if you lifted it
  ([its README](../apps/picket-unifi-guard/README.md#pickets-local-dns-recovery)).

## Lifecycle

- **Port in use.** An edge that can't open its DNS port raises the critical alert
  `edge_listener_failed`, naming the port, and keeps trying. If a previous plain DNS listener was
  already serving on another port, the edge keeps that listener and its watchdog coverage active
  until the replacement binds or the port is reverted; on a fresh start with no prior listener,
  redirected networks get no DNS until the port opens or is changed.
  A UDP port counts as in use even when its other holder lets it be shared (`SO_REUSEADDR`), as
  mDNS services on 5353 do. It works the other way too: such a program can't open a port the edge
  got first.
- **Port change.** The edge binds the new UDP and TCP port while keeping the previous plain DNS
  listener answering. Once the new port answers over both UDP and TCP at the address each
  network is redirected to, the edge holds and persists the target before reporting it so a second port change
  before confirmation keeps every reported port available. The helper flushes port-53 UDP and TCP
  conntrack entries once UniFi moves each DNAT rule, and marks `conntrack_pending` until that has
  worked. It retries a failing flush for as long as it fails, once a minute after the first 180
  seconds, and then says so on the network's DNS status; only an interface that has held no
  client subnet for 180 seconds is given up. The edge releases the old port only
  after a fresh interface read, listener probes and helper checks prove every
  redirected network reaches the current port with no conntrack flush or rule cleanup pending. Held
  targets and retained listeners are saved in `state.json` so a restart mid-handover rebinds the
  previous port until handover completes or redirection ends. At most eight unconfirmed retained
  ports are kept concurrently (confirmed redirect ports and active bind-failure fallbacks are never
  evicted); any long-lived TCP connection still pinned to a closed old port resets and reconnects
  to the new port.
- **IPv6 link-local clients.** Their prefix is the same on every network, so when the local bypass goes
  on or off, the helper flushes their entries, on networks in Monitor or Enforce, by the gateway address that answers them, and only by
  addresses no other interface holds. Where several networks share the gateway's link-local address,
  a client that keeps using the same socket isn't found.
- **Outage.** Core keeps the last target of an edge that stops reporting, so the redirect stays
  and DNS on that network fails closed. A helper that is unavailable makes coverage
  `unavailable`, never a proof.
- **Planned stop.** The edge logs `unifi_redirect_stop` naming the redirected networks.
- **Local recovery.** On the gateway, `/data/picket/bin/current/picket-edge-helper dns-bypass on`, run as root, installs
  `PICKET-DNSBYPASS` at the top of `*nat PREROUTING`, per non-WAN client ingress interface in
  `*filter INPUT`, and at the top of each non-WAN zone→External chain (`UBIOS_<ZONE>_WAN_USER`)
  in IPv4 and IPv6, while suspending `PICKET-DNS6`. Port-53 traffic from local zones skips NAT
  redirects and UniFi's managed `:53` block policies without exposing WAN ingress or breaking
  inter-VLAN isolation, and needs neither core nor the controller. Run
  `/data/picket/bin/current/picket-edge-helper dns-bypass off` once the edge is back. The setting survives restarts, and
  neither redirect nor IPv6 reject coverage is reported in place while it is on.
  While the egress guard (`apps/picket-unifi-guard`) enforces Layer 1 or has Layer 2
  provisioned, the bypass does not restore DNS through the gateway: queries to the gateway reach UniFi's own resolver, but the guard blocks
  what it forwards (Layer 1 drops it in `*raw OUTPUT`; Layer 2's SNAT backstop exempts only
  Picket's user and DHCP). Clients that query an outside resolver directly do get answers. The
  guard keeps no exception for this: a gateway resolver forwarding to any upstream is the egress
  it exists to block. `dns-bypass on` warns when it finds the guard's hooks in the firewall
  (Layer 1 only in enforce mode; monitor mode only logs). Until the edge is back, give clients an
  outside resolver (the network's DHCP DNS server), or lift the guard as its README's "Picket's
  local DNS recovery" section describes, so that neither its check timer nor a reboot puts it
  back.
- **Taking a network's profile away.** The intents go; the rules stay listed for removal and show as
  `cleanup_pending` on their network's row (a row of their own when the network is gone from
  the read) until the edge reads the removal back. Core sets `dns_cleanup_pending` in the edge's
  config while a removed redirect still awaits cleanup, keeping any retained plain DNS listener
  open until removal completes. **Before you delete a network in UniFi, take its profile away in Picket
  and wait until its `cleanup_pending` is gone:** UniFi refuses to delete a network that a NAT rule
  names (`NETWORK_IS_USED_IN_NAT_RULES`), and the redirect names it. Deleting the edge in Core deletes
  its controller with it, and leaves its rules for a person to remove in UniFi and dismiss: remove the
  edge from its gateway first ([edge-uninstall.md](edge-uninstall.md)), or run
  `/data/picket/bin/current/picket-edge cleanup-unifi` there.
- **A redirect changed or removed in UniFi.** The network's clients have no DNS until the edge puts it
  back. The firewall helper notices within seconds, and the edge then reads UniFi at once, not only at
  the next refresh, and restores the rule as after any read. It does so when a network's redirect goes
  missing, at most about once a minute. While one stays missing, because of another program's rule for
  example, the usual refresh applies again.
- **A new `core.db`.** The new Core doesn't know the redirect rules that an edge made for the old one. On a
  network with a profile each is a conflict that names the rule. Remove it in UniFi, IPv4 and IPv6 alike.
  Until then the old IPv4 rule keeps redirecting. **Once it is gone, clients of the network have no DNS
  until the edge has made its own rule**, up to one refresh period later (5 minutes by default), as the block
  policies stay. To shorten that, remove the rules of all networks together and restart Core at once: the
  edge reads UniFi again as soon as it is connected to Core. Restarting the edge does the same, but it
  answers no DNS while it starts. A hint ([Optional refresh hints](unifi-controller.md#optional-refresh-hints))
  works too.
- **Untracked rules and explicit cleanup.** Live UniFi NAT rules and firewall policies carrying
  the `PicketEdge:` prefix without matching a tracked or released id in `<data_dir>/unifi-state.json`
  raise the alert-only conditions `unifi_nat:untracked` / `unifi_nat:dns_firewall_untracked`
  (never auto-deleted). So does a NAT rule tracked there that Core doesn't know, after a new `core.db`
  say, unless it was released. Editing a managed policy to remove its `PicketEdge:` prefix or description
  marker (`PicketEdge:DNSFW[<kind>:<zone_id>]`) hands ownership to the administrator (`released: true`)
  so Picket stops modifying or recreating it for as long as either is missing, also after the console's
  address changes in Core. `picket-edge-update uninstall`
  ([edge-uninstall.md](edge-uninstall.md)) runs the cleanup itself. To disconnect a stopped edge without uninstalling it, run
  `/data/picket/bin/current/picket-edge cleanup-unifi` (read-only preview by default) and
  then `/data/picket/bin/current/picket-edge cleanup-unifi --yes` to delete tracked firewall policies and NAT rules from
  `<data_dir>/unifi-state.json` that are still Picket's (firewall policies are removed before NAT
  rules): a policy with its prefix and marker, a NAT rule with its prefix, network, family and
  target. Those that fail these checks are skipped;
  `--include-profile-objects` and `--include-untracked` are opt-in. Cleanup verifies the
  controller and site against `unifi-state.json` before acting (another address counts as the same
  controller if the site's id and its gateway's MAC are the recorded ones) and preserves tracked
  entries if the firewall policy or NAT endpoint is unavailable. The preview and `--yes` exit
  with an error if such an endpoint hides tracked entries, or if a NAT rule or firewall policy
  stays that may still send DNS to the edge or block it (released, modified or untracked).
  What a rule or policy looks like at that moment decides: one that has Picket's marks and is the
  recorded one is deleted, even if the edge last read it without them.
  After `--yes` it reads the NAT rules again and tells Core (`POST /v1/unifi/nat-gone`, over the
  edge's own connection) which of the edge's rules are no longer listed. With `--controller-url`,
  `--pin-sha256` or `--insecure-tls` it names none, since it may have reached another console. Core
  forgets a rule only if it is the edge's own, was proven under the controller generation in force,
  and the site is the one the edge's last stored read is of. If Core can't be told, the cleanup still
  succeeds, and the rules stay listed until a person dismisses them.
- **Another address of the same console** keeps the generation, and with it every rule. Core
  withholds the edge's authority until a read at the new address has
  [proven the console](unifi-controller.md#changing-only-the-address); nothing is created, changed or
  removed until then.
- **A new controller generation.** Each rule recorded under the old generation is `unproven`,
  even if one with its id is listed: the new generation may reach another controller. The
  running edge neither changes nor removes it (`cleanup-unifi` still can, on the console and
  site it was recorded on), and while it still redirects a network's DNS it is a conflict there.
  Until the networks are confirmed, clients get refusals. Those of guest and DMZ networks can get
  timeouts: the policy that let their redirected DNS in is gone, while the redirect stays.
  It stays listed until a person removes it in UniFi and dismisses it.
- **A rule changed outside Picket.** One that lost its prefix, or is for another network or family,
  is `released`: Picket leaves it to the administrator. It stays listed until the edge reads it
  back as gone or a person dismisses it. Core keeps a tombstone of each rule it forgot, so an
  older report can't bring it back unless the controller shows it again.

## Limits

- On a live gateway, UniFi's default policies dropped redirected DNS of a `Hotspot` and a `Dmz`
  network, and a policy made by hand that allows TCP/UDP 5335 from `Hotspot` to `Gateway` brought it
  back. The policy Picket makes itself, with its network filter, was not tried on one yet.
- A rule proven gone is forgotten only once its edge or that edge's `cleanup-unifi` reports it;
  tombstones are kept without bound.
