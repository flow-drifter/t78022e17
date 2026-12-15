# The UniFi gateway's own traffic

Issue #729. This covers the gateway's own DNS queries and resolver loop checks.
Client networks are covered in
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
- the nameservers in `/etc/resolv.conf`, on the same terms, when the
  edge's controller URL names a host rather than an address.

The running config stays active. Point the upstream elsewhere, or give the
controller URL as an address.

## Blocking the gateway's own outbound traffic

UniFi Network 11.1.61 does not apply Gateway-to-External firewall blocks (see
[Gateway policy checks](benchmarks/unifi-network-api.md#gateway-policy-checks)).
To block direct internet connections from the gateway itself while keeping
client forwarding and Picket's upstream access working, deploy the standalone
[`picket-unifi-guard`](../apps/picket-unifi-guard/README.md) service instead.
