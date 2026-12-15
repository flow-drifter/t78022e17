# DNS redirection and destination access per UniFi network

An edge sets three things for each UniFi network, by the network's controller id. Redirection and destination access start off. When redirection is enabled,
IPv6 DNS defaults to rejection.

| Setting | Values | Effect |
| --- | --- | --- |
| `redirect` | `off`, `check`, `manage` | `check` proves coverage on the gateway and reads the controller's NAT rules without writing. `manage` also keeps Picket's own port-53 DNAT rule per family in UniFi. |
| `ipv6` | `reject`, `redirect` | With `reject`, the helper rejects IPv6 DNS on the network. With `redirect`, IPv6 DNS needs its own rule and an IPv6 gateway address on the network. |
| `destination` | `off`, `monitor`, `enforce` | As for firewall interfaces. Enforce opens destinations only above a verified UniFi block. |

A non-empty list replaces `firewall.interfaces` and `unifi.redirect` on that edge. Core refuses
both at once. An edge sets at most 64 network policies; each redirected family is one NAT
intent in that edge's own manifest.

## Before enabling a network

Select the edge in **Networks**. Check the network, choose a DNS
profile, then configure interception and destination access separately.
Use Check for existing redirects. Manage needs an API key that may write. Check both
families on the reporting edge before relying on the change. Monitor and
Off leave UniFi blocks in effect. Moving from Enforce to either mode can
therefore interrupt traffic.

The save confirms this policy for the edge and its controller generation.
[Replacing the controller or its credentials](unifi-controller.md#replacing-the-controller)
suspends it. A direct edge settings change cannot confirm a policy. Removing a
policy and restoring the same settings does not restore its approval. During
suspension Picket withholds the policy and retains the record of existing
redirects. Inspect those redirects before disconnecting an edge. After a
complete read, review and confirm each policy in Networks, including policies
whose settings did not change.

## API

- `GET /api/ui/v1/unifi/network-policies?edge=` (edge optional) lists one row per network of
  each edge's controller (WAN networks left out), plus a row for each network whose
  policy names a network gone from the read, and for each network with Picket rules left over
  from a controller or network gone. A row carries `edge`, `network`, `name`, `policy`,
  `status` (what the edge last reported under its controller generation in force, or null),
  `status_at`, `nat` (the edge's result per family, and a `cleanup_pending` result
  per rule still to clean up), `generation`, `editable`, `can_manage`, `off_only`, `suspended` and
  `reason`. A suspended row gives the reason for suspension. Status is shown only
  for a report under the applicable policy and controller generation.
- `PUT /api/ui/v1/unifi/network-policies` takes `{edge, generation, policy}` from a row.
  Core checks the edge's controller generation is still that one, the network is in the edge's
  latest read,
  enabled, not routed, and for `manage` that the key may write and the read found
  a NAT endpoint. It then saves the edge with that one policy changed, through the edge's usual
  config checks. Setting both redirection and destination access to Off removes
  the policy regardless of the IPv6 choice. A missing, disabled or routed network
  can still have its saved policy removed. An `off_only` row permits only removal.
  The response includes the resulting row.
- `DELETE /api/ui/v1/unifi/network-policies/cleanup/{marker}` dismisses a rule Picket can't
  prove gone (see Lifecycle), once a person removed it in UniFi.

## How a network is found

The edge resolves a network to the one interface that holds its gateway address in a fresh
interface read. A network with no such interface, with addresses on several interfaces, or
sharing an interface with another configured network gets nothing applied. Its status says why.
A routed (VPN) network has no local ingress to redirect.

The edge looks networks up as a config goes live, and again when its interfaces or its UniFi
assignment change. While it can't read its interfaces or holds no assignment, each network stays
on the interface last found for it, and the status reports it as unverified. A config that goes
live meanwhile applies to those interfaces; a network not found yet waits. After a start, the
helper keeps the rules of the edge's earlier run until the first lookup, so a restart doesn't
interrupt an enforced network.

For a LAN using IPv6 prefix delegation, a controller read can omit the
current prefix. For queries that reach the edge, it uses a connected global
IPv6 /64 from the fresh interface table only when the LAN gateway uniquely
identifies the link. The source still needs a neighbour binding on that link.
Renumbering takes effect on the next interface read. This does not establish a
fixed gateway address for a managed IPv6 redirect. Use **Reject** for IPv6
DNS interception when the controller cannot verify a target. A requested
redirect without a verified address reports incomplete coverage.

## Status

Each family reports DNS interception (`redirect`, `reject`, `missing` or `unavailable`) and
destination access (`active`, `no_block`, `partial` or `unavailable`) with a reason. Only the
helper's current pass counts. A failed table or address read leaves the family unverified. A
missing helper makes every family unavailable.

The edge reports each NAT intent separately (`verified`, `present`, `missing`,
`conflict`, `read_only`, `unsupported`, `no_target`, `failed`) and each rule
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
destination address, TCP and UDP to port 53, translated to the network's gateway address and
the `dns` listener's port. The rule's description carries a random 16-digit marker that Picket
records with the rule's id. Picket changes only rules it proves its own, with `PUT` under the
same id.

## Authority and ownership

- **Generation.** Every intent, result, target and rule carries the controller generation it was
  made or proven under. The edge acts only on intents of the generation its config is in. Core
  uses a target only from a report under the generation in force, and only when it is one of
  the network's gateway addresses in the edge's latest read.
- **Proof.** A rule is Picket's only while it is listed under its recorded id *and* its
  description carries its marker. A rule is never adopted by its name. A marker alone finds only
  the id of a create the edge stopped during, and only when exactly one rule carries it.
- **Where ownership lives.** Before creating a rule the edge saves a random marker
  in `state.json` and reports it to Core. Creation waits until Core records that
  marker in `unifi_nat_rules` and returns it in the manifest. This lets the edge recover
  the rule after a lost `state.json`, even if it stopped before reporting the rule id.
  Each mutation requires Core to confirm the current redirect requests and authority.
- **Administrators' rules.** Picket never changes them. One on the same traffic is a conflict:
  Picket then writes nothing for that network and family. The result names rules that carry
  Picket's label without being proven Picket's.
- **Removal** happens only when core asks for a rule by marker: no intent wants it any more,
  or it is a second rule for the same intent. A missing intent removes nothing, so a manifest cut
  short or out of date can't.

## Lifecycle

- **Listener change**. IPv4 and IPv6 can use different listeners. The edge
  requires a DNS answer over both UDP and TCP at each target address and port. It keeps the old listeners until a fresh
  interface read, successful probes and helper checks prove that every
  redirected family on every network reaches its current listener. Proof
  for one family cannot release a port still used by the other. Held ports
  and listeners are saved in `state.json` and bound again on restart.
  The edge repeats verification after restart.
- **Outage.** Core keeps the last target of an edge that stops reporting, so the redirect stays
  and DNS on that network fails closed. A helper that is unavailable makes coverage
  `unavailable`, never a proof.
- **Planned stop.** The edge logs `unifi_redirect_stop` naming the managed networks.
- **Local recovery.** On the gateway, `picket-edge-helper dns-bypass on` lets port-53 traffic
  skip every nat rule, UniFi's included, without core or the controller. Run
  `picket-edge-helper dns-bypass off` once the edge is back. The setting survives restarts, and
  no redirect is reported in place while it is on.
- **Turning off a policy.** The intents go; the rules stay listed for removal and show as
  `cleanup_pending` on their network's row (a row of their own when the network is gone from
  the read) until the edge reads the removal back. Removing the edge's controller leaves its
  rules for a person to remove in UniFi and dismiss; an edge can't be deleted while it has a
  controller. A read-only key or writes turned off keep them, with the reason.
  Core tells the serving edge to retain old DNS listeners while a removed
  network or address family still has a recorded redirect. Cleanup on one
  network can therefore delay closing old listeners on the same edge.
- **A new controller generation.** The edge proves each listed rule again. One
  not found under the new generation is `unproven`: it may still be on the controller the old
  generation reached. One whose marker was removed is `released`, an administrator's rule from
  then on. Neither is removed by Picket; each stays listed until a person removes it in UniFi and
  dismisses it. Core keeps a tombstone of each rule it forgot, so an older report can't bring it
  back unless the controller shows it again.

## Limits

- The rule body was not captured from a live controller for this release. Verification relies on
  the read-back and on the edge's coverage check.
- A rule proven gone is forgotten only once its edge reports it; tombstones are kept
  without bound.
