# 0380: TLS versions of lookup providers' servers

Related: [0210](0210-outbound-proxies.md) (proxies and relays), #2986.

## Context

A `dns` lookup provider asks its DoT or DoH servers from two places: Core asks after the answer and
runs the self-test, the cross-check and the DNSSEC audit, and every edge asks before the answer. Core
accepted TLS 1.2 and 1.3, the edge 1.3 only, because it dialled these servers as it dials the upstreams
for clients' queries. A provider that offers only TLS 1.2 so passed its self-test while every lookup on
the gateway failed. HTTPS lookups accepted both versions on both sides.

## Decision

| Connection | TLS |
|---|---|
| A lookup provider's DNS servers, from the edge and from Core | 1.2 and 1.3 |
| A lookup provider's HTTPS API, from the edge and from Core | 1.2 and 1.3 |
| Upstreams for clients' queries, on the edge | 1.3 only |

- **The use decides, not the server.** The same upstream group can answer clients and serve a lookup
  provider. As a provider's servers its members may offer TLS 1.2, also through a proxy; as upstreams they may
  not. `Transport::routed` (`apps/picket-edge/src/dns/upstream/transport.rs`) gets this from its caller.
- **Why not 1.3 everywhere:** the servers are a third party's, and an HTTPS provider with TLS 1.2 was always
  accepted. Refusing it in Core too would switch off providers that work after the answer.
- **Why upstreams stay at 1.3:** they carry every query of every client, and nothing was broken there.
- The connection to a proxy or relay, and the lookup of a provider's host name through the edge's
  upstreams, are as before.

## Consequences

- A provider's servers are asked in order. A first server that offers only TLS 1.2 failed on the edge until
  now, and the second one answered. The first one answers now, so a verdict can come from another server than before.
- The self-test now finds what the edge finds as far as the TLS version goes. The two sides still differ in what they
  take as a DoH answer: only the edge needs status 200 and the media type `application/dns-message`, and
  it always needs HTTP/2, which Core needs only through a proxy.
