# 0280. Core's name, and a LAN CA that signs names only

Issue #854.

## Core's name

While `web.names` is empty, core is `picket.` and the first LAN CA zone (`picket.home.arpa`): in its
certificate, in its `Host` allowlist and in DNS. It follows the first zone, as the edges' name does
([0270](0270-one-dns-setup-for-every-edge.md)). The edges' name can't cover it.

Edges answer core's names themselves, so nobody has to add a record. They give `web.addresses` when
set, which is what a container or a port forward needs. Otherwise they give core's own private
addresses: those on one of the edge's UniFi networks, as a container bridge's address on the same
machine leads nowhere, or all of them when none is (a site reached over a VPN). Core works this out
for each edge and publishes it again when its addresses change. With no address to give, as for a
core on a public address, edges leave the name to whatever else resolves it.

## Names only

The LAN CA used to allow every RFC 1918 and ULA address. A device that trusts the root would then
have taken its certificate for any other device's address. Now it signs names under its zones and
nothing else, for core and for edges. The root excludes `0.0.0.0/0` and `::/0` explicitly: RFC 5280
leaves a kind of name that no subtree mentions unrestricted.

Opening core by its address still works, with a certificate warning. The links core gives to its
HTTPS ports then carry its name. `web.tls: file` is as before.

## Consequences

- A device has to use an edge for DNS, or have a record of its own, to open core by name.
- An edge answers core's names before a profile's forward zones and lists, as it does its own. Where
  a split-DNS record should decide, put its address in `web.addresses`.
- A port bound to one address is linked by core's name too. If the name doesn't lead there, set
  `downloads.public_url`, or bind every address.
- A rotation that changes the first zone changes core's name, unless `web.names` is set. The LAN CA
  page says so first.
