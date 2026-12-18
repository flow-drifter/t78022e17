# 0270. One DNS setup for every edge

Issue #853. Every edge runs on a UniFi gateway (#769), and its controller reports every network on
it. Before this, an operator made listeners: each with a protocol, a bind address, the interfaces
it accepted, a certificate and the edges it ran on. They are gone, with their page, their API and
`allowed_binds` in `edge.json`.

## What an edge answers on

The same on every edge, from the `edge_dns` settings:

| Setting | Default | |
| --- | --- | --- |
| `port` | 5335 | Plain DNS over UDP and TCP, always on. Picket's UniFi redirects send port 53 here. |
| `name` | `dns.` and the first LAN CA zone (`dns.home.arpa`) | The name for encrypted DNS. Empty turns DoT and DoH off. |
| `dot_port` | 853 | DNS over TLS |
| `doh_port` | 9853 | DNS over HTTPS, and the browser extension's temporary allows |

UniFi OS holds ports 53 and 443 itself. Each listener is on every address, over IPv4 and IPv6. An
edge that can't open a port raises `edge_listener_failed` and keeps trying; for plain DNS the alert
is critical.

Core still puts a short `listeners` list in an edge's configuration (id, protocol, port and name).
The update handoff, certificates, the redirects and the resolver-loop check use it. Nobody edits it.

## One name

All edges share the name. An edge answers it, and `*.name` for a profile's own DoT name, with its
gateway addresses on the client's network, or with the address the query came to where that
network's gateway is elsewhere (a site-to-site VPN). So one name works on every network, and a
device that moves between sites needs no change.

Each edge has a key and certificate of its own for the name. Certificates carry names only: an
address would differ for each network and edge. Edges are untrusted, so the name can't be a whole
LAN CA zone and its wildcard can't cover one of core's own names (`web.names`). Unless it is set,
the name follows the first zone, and the page that changes the zones says so first.

Certificate files on the edge are gone. They existed for devices that won't take the LAN CA. Brave
on Android accepts it once installed. Android's own Private DNS setting by host name does not, and
would need a certificate from a public authority.

## Who may ask

Which networks can reach the ports is left to UniFi's firewall, the one place where that is already
decided. The edge refuses a source on no network of its UniFi assignment before it looks anything
up, so listening on every address doesn't make it an open resolver.

A DoT client that names no profile and has none gets its connection closed, not REFUSED. Android's
automatic Private DNS tries DoT on the network's DNS server and takes any well-formed reply as
proof that the server works. A phone on a network without a profile would otherwise switch to
Picket and lose DNS. This comes from reading Android's source; it was not tried on a phone.

## Consequences

- An edge can't listen on one address only, or have a name, port or certificate of its own.
- Changing the plain DNS port keeps the previous UDP and TCP listener answering until the helper
  confirms every managed UniFi redirect has moved and flushed conntrack (or while a replacement
  bind fails; `docs/unifi-dns-redirection.md`).
- Connection, idle and reply-size limits are fixed at what were the defaults.
