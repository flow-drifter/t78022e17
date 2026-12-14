Synthetic UniFi iptables/ip6tables and `ip -j addr` fixtures written from the spec
(not recorded from any live gateway or internal network).

Fixtures reconstructed from the live hardware excerpts recorded in issue #254 (from a
physical UniFi Cloud Gateway Fiber running Firmware 6.0.19) live under `ucgf-6.0.19/`.
See `ucgf-6.0.19/README.md` for which rules are verbatim scrubbed excerpts vs.
reconstructed scaffolding.

All IP addresses use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`) and RFC 3849 IPv6 documentation prefixes (`2001:db8::/32`).

Used by `picket-edge-helper`'s layout tests (`apps/picket-edge-helper/tests/fixtures.rs`, through
`tests/common/mod.rs`, and a unit test in `src/iptables/layout.rs`) and by `picket-edge`'s
`tests/helperkit`.

`filter-gateway-output-block-all.rules` is a synthetic `OUTPUT` path for the gateway's own
traffic to External (#729), not read from a gateway: the chain names follow UniFi's pattern but
are unverified. Used by `src/gateway/` in `picket-edge-helper` and by `picket-edge`'s
`tests/unifi_dns.rs`.
