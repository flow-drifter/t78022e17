# The UniFi gateway's own traffic

Issue #729. This covers the gateway's own DNS queries and the destinations the
gateway itself may reach. Client networks are covered in
[Changing UniFi firewall rules](unifi-firewall-changes.md).

## Which queries are the gateway's

A query from loopback or one of the gateway's addresses can come from the
gateway's own software or from a resolver on the gateway (dnsmasq) relaying a
client. The source address, the gateway's MAC and a loopback listener cannot
tell these apart. The edge looks up the sending socket in the kernel's socket
table and uses its owner, a UID and, where the kernel reports it, a cgroup.

A query is the gateway's own when its socket's owner is trusted and holds no
socket on a resolver port. Trust owners in `edge.json`:

```json
"gateway_origin": {
  "trusted": [{"uid": 0, "cgroup": "/system.slice/chrony.service"}],
  "resolver_ports": [53, 853]
}
```

- Nothing is trusted by default. Without this setting the gateway's tag
  profile never applies, and local queries are refused as
  `gateway_unverified`.
- An entry matches by UID, by cgroup v2 path (sub-cgroups included) or both.
  Prefer cgroups when the kernel reports socket cgroup IDs. A service
  appearing in the system cgroup tree alone does not establish socket ownership.
  When the kernel omits the ID, use a dedicated non-resolver UID for services
  that support it. If the DNS forwarder opened its listener as root, trusting
  UID 0 cannot distinguish other root processes. They remain refused. Keep
  the resolver ports configured, including when the forwarder drops privileges.
- An owner holding a TCP listener or a bound UDP socket on a resolver port may
  be forwarding a client's query. Its queries are refused as `shared_resolver`,
  even when it is trusted. Owners without a cgroup count as one owner per UID.
  Picket's own listeners count too, so trusting Picket's own user proves
  nothing.
- Before a query gets the gateway's profile, the listening sockets are read
  again after it arrived, so the first query of a resolver that has just
  started is already refused. Still keep resolvers out of the trusted owners.

A trusted query gets the sole tag profile of the gateway's row in the
assignment, as for any adopted UniFi device.

## Resolver loops

A config is refused before it activates (stage `resolver loop`) when one of
these leads back to Picket:

- an upstream, or the upstream of a forward zone, that is one of the edge's
  own listeners;
- a resolver on the same host, on port 53, whose dnsmasq `server=` lines
  forward to one of those listeners (read on UniFi OS);
- on an integrated edge on another host, port 53 on the UniFi gateway of one of its
  controller's networks, whose DNS is intercepted to or forwarded through Picket;
- the nameservers in `/etc/resolv.conf`, on the same terms, when the
  edge's controller URL names a host rather than an address.

The running config stays active. Point the upstream elsewhere, or give the
controller URL as an address.

## Destination modes

**UniFi Network 11.1.61 does not support gateway Monitor or Enforce.**
Leave the mode **Off**. The Network UI excludes Gateway as a source zone.
An enabled policy created through the API produced no effective block,
even after editing it in the UI. See the [policy checks](benchmarks/unifi-network-api.md#gateway-policy-checks).
This limitation concerns connections made by the gateway itself. Gateway
DNS assignment and client network enforcement remain independent.

Core reports the limitation after a complete inventory identifies this
release. The editor disables both modes and the edge requests Off from the
helper even if a previously saved setting asks for Monitor or Enforce.
Picket leaves the saved setting intact. Select Off to clear an active mode
before changing versions. On other or unknown versions the helper must
verify effective rules before reporting either mode active.

On a supported release, open the adopted gateway in **UniFi Devices**. Its
destination mode starts **Off**. Run **Monitor** first and check the
reported uplinks, blocks and misses for each family. The UI withholds
**Enforce** while the edge is offline or the placement check is incomplete.
The helper checks management connectivity again before installing Enforce.

Before switching the edge to another platform or disconnecting its controller,
use **Clear gateway settings** in the edge’s settings and save. This also
removes the extra management checks and protected destinations. The control
remains available when the controller inventory is unavailable. Verify access
before the change. UniFi’s own blocks remain in place.

| Mode | With a verified UniFi block | Block absent or unverified |
| --- | --- | --- |
| Off | UniFi still blocks the gateway's unmatched traffic. | UniFi decides. |
| Monitor | Counts the gateway's new connections no DNS answer granted. Opens nothing. | Reported unavailable. UniFi decides. |
| Enforce | Permits destinations from the gateway's own DNS answers, and the protected ones. | Reported unavailable and alerted. Never claimed active. |

### The block

Gateway enforcement requires a UniFi-managed Block or Reject from the
Gateway zone to External, covering all traffic that reaches it. On Network
11.1.61, a policy accepted and displayed as enabled through the API was
absent from the effective gateway rules. A working client network policy
does not prove that the gateway path is covered. Leave gateway enforcement
off if Monitor cannot verify placement. Test changes only with independent
management access and a recovery plan.

The helper checks the effective `OUTPUT` path for each address family.

- UniFi manages it and it matches every packet that reaches it.
- The path to the block explicitly selects the outgoing uplink. Each Picket
  jump also matches that uplink so an idle interface sharing the chain
  receives no grants. An unrelated VPN interface pattern is ignored. A
  dispatch covering only one protocol or address range cannot prove coverage.
- No chain that forwarded or inbound traffic reaches leads to it, to
  `PICKET-GW` or to the gateway sets. Forwarded clients therefore never match a
  gateway grant.
- Every uplink, meaning each interface with a default route in any routing
  table, has such a block.

A family with no default route is shown as Off once its old jumps are gone.
Preflight requires at least one routed family and a verified block for every
routed family. A failed route lookup or an unidentified egress interface
leaves verification unavailable. A gateway with only one routed family
can therefore pass Monitor and recover from rollback.

Picket's jump goes directly above the block and its log rule. Earlier UniFi
exceptions keep working. Because the block matches everything, nothing below
it is reachable, so a grant cannot skip a later deny. A failover to an uplink
without a block takes Picket's rules out until the block covers it. They
return without intervention when it does.

The successful placement tests use synthetic tables. On firmware that lays the path out
differently the family reports `unavailable` and nothing is placed. Check
`gateway.families` before relying on Enforce. Verify that the administrator
rules permit IPv6 neighbour discovery on the uplink. An IPv6 grant for the
destination alone cannot establish the next hop.

### What Enforce keeps reachable

Whatever DNS grants, Enforce accepts:

- established and related traffic,
- Core (from `edge.json`'s `core_url`),
- the config's upstreams and proxies,
- the controller, when its URL is an address,
- NTP (UDP 123 to any destination),
- each `unifi.gateway.protect` entry: `{"net": "203.0.113.0/24", "proto":
  "tcp", "port": 443, "why": "updates"}`. List the firmware update and remote
  management destinations here.

A grant lasts for its answer's TTL, at least 30 seconds. The edge waits up to
250 ms for the helper to take it, then answers anyway. A missed grant leaves
the connection to UniFi's block.

### Preflight and watchdog

Enforce is placed only while a management endpoint answers a TCP connection:
Core, and each `unifi.gateway.management` entry (`ip:port`). The helper itself
connects every five seconds while Enforce is in place, by address and
independently of the edge, DNS and any grant, trying every endpoint at once,
so one check takes at most one connection timeout. After three failed checks in
a row it removes Picket's rules (`rolled_back`). They stay out, across helper
restarts (`gateway.json` in the helper's state directory), until Monitor verifies
both families again. A `gateway.json` that can't be read counts as a rollback,
and one that can't be written is retried and reported in the reasons. Restore management, select Monitor, check the uplinks
and protected destinations, then enable Enforce. A change to an upstream
or a temporary switch to Off cannot re-arm Enforce.

The edge sends the setting's protected destinations and management endpoints
together with the built-in ones (Core, upstreams, proxies, the controller,
time). Core reserves one of the 16 management endpoints for itself.
Monitor and Enforce allow up to 15 additional endpoints. Core also checks
that the combined list fits 256 protected destinations, reserving space for
the controller. A request that exceeds either limit at the edge leaves
the helper Off and reports the requested mode as `unavailable`.

A rollback only removes what Picket added. It cannot remove a UniFi block, so
whether the gateway regains management then depends on UniFi's rules alone.
Keep local management access available when enabling Enforce.

## Reading the state

The edge's status (`GET /api/ui/v1/edges/{id}/status`, field `gateway`) and its
heartbeat carry:

- `state`: `off`, `monitoring`, `enforcing`, `unavailable` or `rolled_back`;
- per family: `verified`, `no_block`, `unavailable` or `off`, with the chain,
  the block, the reason and the misses counted;
- the uplinks, the reasons and the watchdog's endpoints, failures, last
  success and rollback time.

`off` and `rolled_back` mean the helper read both families back without
Picket's rules. While a removal isn't confirmed (a table can't be read or
written), both report `unavailable`. The watchdog timestamp records when a
rollback started. The helper retries each pass until cleanup is confirmed.

Under Enforce, the condition `gateway_destination` (key `unavailable` or
`rolled_back`) raises the alert `edge_gateway_destination` at once, and so does
an Off whose removal isn't confirmed. Monitor reports what it can't count in
the status only.

## Recovery

- `picket-edge-helper disable` takes the gateway's rules out with the network
  rules. If cleanup is unconfirmed, the command lists `pending` work and exits
  with an error. Keep the helper running and retry `disable`. The `enable`
  command restores the rules at the next pass, subject to the preflight.
- Set the mode to Off to remove the chain and the jumps. The sets
  `picket-gw4` and `picket-gw6` stay and expire.
- Stopping the edge leaves the helper's last request in force, still watched,
  but no new grants arrive. A restarted helper places nothing until the edge
  sends its request again, within five seconds. A restarted edge sends its
  setting once even when it is Off, so the helper drops what an earlier run
  asked.
- Stopping the helper leaves its rules in the kernel, unwatched. For a planned
  decommission set Off first, check that `state` is `off`, then stop the edge
  and the helper.
