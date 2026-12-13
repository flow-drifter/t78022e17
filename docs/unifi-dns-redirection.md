# DNS redirection and destination access per UniFi network

An integrated edge (one with a UniFi site) sets three things for each UniFi network, by the
network's controller id. Each is off until set.

| Setting | Values | Effect |
| --- | --- | --- |
| `redirect` | `off`, `check`, `manage` | `check` proves coverage on the gateway and reads the controller's NAT rules without writing. `manage` also keeps Picket's own port-53 DNAT rule per family in UniFi. |
| `ipv6` | `reject`, `redirect` | With `reject`, the helper rejects IPv6 DNS on the network. With `redirect`, IPv6 DNS needs its own rule and an IPv6 gateway address on the network. |
| `destination` | `off`, `monitor`, `enforce` | As for firewall interfaces. Enforce opens destinations only above a verified UniFi block. |

A non-empty list replaces `firewall.interfaces` and `unifi.redirect` on that edge. Core refuses
both at once.

## How a network is found

The edge resolves a network to the one interface that holds its gateway address in a fresh
interface read. A network with no such interface, with addresses on several interfaces, or
sharing an interface with another configured network gets nothing applied. Its status says why.
A routed (VPN) network has no local ingress to redirect.

## Status

Each family reports DNS interception (`redirect`, `reject`, `missing` or `unavailable`) and
destination access (`active`, `no_block`, `partial` or `unavailable`) with a reason. Only the
helper's current pass counts. A failed table or address read leaves the family unverified. A
missing helper makes every family unavailable.

The designated edge reports each NAT intent separately (`verified`, `present`, `missing`,
`conflict`, `read_only`, `writes_disabled`, `unsupported`, `no_target`, `failed` or
`cleanup_pending`). A rule the controller accepted is not protection until the edge proves the
traffic reaches its listener.

## The managed rule

On Network 11.1.61 the rule is a DNAT with the network's id as ingress, any source and
destination address, TCP and UDP to port 53, translated to the network's gateway address and
the `dns` listener's port. Picket keeps the controller's id of each rule it creates and changes
only those, with `PUT` under the same id. A rule is never adopted by its name. An
administrator's rule on the same traffic is a conflict: Picket then writes nothing for that
network and family.

The request body follows the controller's own rules. Picket checks each write by reading the
list back. A controller that stores the rule with another meaning is reported as accepted but
not verified.

## Lifecycle

- **Listener change.** The new listener is used as the target only once the edge reports it
  bound. The old one keeps serving its port until the edge proves the redirect reaches the new
  one.
- **Outage.** Core keeps the last target of an edge that stops reporting, so the redirect stays
  and DNS on that network fails closed.
- **Planned stop.** The edge logs `unifi_redirect_stop` naming the managed networks.
- **Local recovery.** On the gateway, `picket-edge-helper dns-bypass on` lets port-53 traffic
  skip every nat rule, UniFi's included, without core or the controller. Run
  `picket-edge-helper dns-bypass off` once the edge is back. The setting survives restarts, and
  no redirect is reported in place while it is on.
- **Decommission.** Turning a network's redirect off, removing the policy or deleting the edge
  removes Picket's rule and reads the removal back. Until then the key is `cleanup_pending`. A
  read-only key, writes turned off, or a manifest whose intents don't all parse never remove
  anything.

## Limits

- Ownership lives in the designated edge's `state.json`. Turn redirects off before moving the
  controller to another edge, or the new edge reports Picket's old rules as conflicts.
- The rule body was not captured from a live controller for this release. Verification relies on
  the read-back and on the edge's coverage check.
