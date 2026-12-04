Fixtures **reconstructed from the live hardware excerpts recorded in issue #254**
(observed on a physical UniFi Cloud Gateway Fiber (UCGF) running Firmware `6.0.19`,
UniFi Core `6.0.132`, UniFi Network `unifi-native 11.0.104-37279-1`, Kernel
`5.4.213-ui-ipq9574` aarch64, `iptables v1.8.7 (legacy)`, `ipset v7.22`).

These files are not full raw `iptables-save` / `ip6tables-save` / `ipset save` dumps.
Each file combines verbatim scrubbed rule excerpts from issue #254 (marked inline with
`# Verbatim scrubbed excerpt from issue #254`) with minimal reconstructed surrounding
chain scaffolding and RFC 5737 / RFC 3849 documentation addresses (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and placeholder UUIDs.

## Provenance

- **Verbatim scrubbed excerpts from issue #254:**
  - `UBIOS_LAN_IN_USER` per-zone `UBIOS_<ZONE>_subnets` + `! UBIOS_local_zoned_subnets`
    dispatch rules (`00000001095216690480`..`484`).
  - `UBIOS_DMZ_WAN_USER` Block All (`REJECT`) in all three logging modes
    (`logging=true, report_flow=true`; `logging=false, report_flow=true`; and
    `logging=false, report_flow=false`), together with the preceding port-group `ACCEPT`
    (`00000000008589944592`), predefined `INVALID` `DROP` (`00000001095216690481`),
    commentless `PREDEF_FW_RULE;ACCEPT` `NFLOG`, and default `ACCEPT`
    (`00000001097364144127` = `0xFF << 32 | 0x7FFFFFFF`).
  - `*nat` `PREROUTING` `UBIOS_PREROUTING_JUMP` dispatch order (`UBIOS_DNSFILTER_JUMP`,
    `UBIOS_BLOCKPAGE_JUMP`, `UBIOS_PREROUTING_USER_HOOK`, `UBIOS_WF_PRE_JUMP`),
    `UBIOS_PREROUTING_USER_HOOK` port-53 `DNAT`, and `UBIOS_WF_PRE_JUMP` port-20201
    `REDIRECT` rules.
  - `list:set` `UBIOS_local_zoned_subnets` wrapping `UBIOS4local_zoned_subnets` (`inet`)
    and `UBIOS6local_zoned_subnets` (`inet6`), and per-zone `list:set` wrappers in
    `ipset-save.txt`.
- **Reconstructed scaffolding & scenario variants:**
  - Top-level `INPUT` / `FORWARD` boilerplate chains (`UBIOS_FORWARD_JUMP` ->
    `UBIOS_FORWARD_USER_HOOK` -> `UBIOS_FORWARD_IN_USER`), `ip-addr.json`, mirrored
    `UBIOS_LAN_WAN_USER` / IPv6 chains, and negative/edge variants
    (`filter{,6}-default-allow.rules`, `filter{,6}-block-all-drop-silent.rules`,
    `filter{,6}-allow-below-block-all-silent.rules`, `nat{,6}-dnsfilter-active.rules`).
