# Picket UniFi Gateway Egress Guard (`picket-unifi-guard`)

Standalone two-layer egress control for UniFi OS gateways running Picket. It blocks direct
gateway-originated internet traffic from UniFi services while keeping LAN client forwarding and
Picket's own upstream access working.

This crate lives under `apps/picket-unifi-guard/` in the main Cargo workspace. Its only internal
dependency is `picket-unifi`, the controller client it shares with the edge, which depends on no
other `picket-*` crate. UniFi hardening stays decoupled from Picket's core, edge, and signed edge
release manifest. It compiles to a single `aarch64` binary with zero runtime
dependencies beyond glibc (`libc.so.6`) and runs as a boot-time oneshot service, a 10-minute
self-test/repair timer, and a lightweight event-driven IPv4 address watcher (`watch`) that keeps
UniFi's `Gateway IPs` group in sync on DHCP WAN IP or VLAN changes without polling.

## Architecture (Two Layers)

1. **Layer 1 (Primary) — IPv4 & IPv6 `*raw OUTPUT` chains (`PICKET-EGRESS*`):**
   - Armed early at boot (`Before=sysinit.target network-init.service udapi-server.service`) and
     reloaded atomically (chain contents and top-level hook together) via
     `iptables-restore --noflush` / `ip6tables-restore --noflush`.
   - `PICKET-EGRESS-BASE`: always permits `lo`, configured LAN interfaces (`br+`), IPv6 link-local
     (`fe80::/10`, `ff02::/16`), and kernel-only control traffic (`! --uid-owner 0-4294967294`):
     TCP `! --syn` (e.g. `TCP_TIME_WAIT` RSTs), ICMPv4 (`3, 11, 12`), and ICMPv6 (`1–4`, `133–136`).
     Userspace raw IP sockets (`root` UID `0`) are still matched by `0-4294967294` and blocked.
   - `PICKET-EGRESS-SELF`: allows Picket's UID (`picket`, fallback `880`) to reach destinations
     listed in `picket.allow_v4` / `picket.allow_v6` (defaulting to `["0.0.0.0/0"]` and `["::/0"]`).
   - `PICKET-EGRESS-UNIFI`: allows only WAN DHCP renewals (`root`), Custom WAN SLA ICMP targets
     (`root`), pinned NTP servers (`systemd-timesync` UID resolved dynamically from `/etc/passwd`),
     and optional `extra_allow` entries (either per-user/UID or `"kernel": true` for socketless
     kernel-originated tunnel packets such as WireGuard, ESP, or GRE).
   - Default `DROP` (or rate-limited `LOG` + `ACCEPT` when `"mode": "monitor"`). Ordinary routed
     LAN client traffic traverses `FORWARD` and is untouched by `*raw OUTPUT`; however, gateway-
     terminated VPN/tunnel outer packets (WireGuard, IPsec ESP, GRE, IPIP) do traverse `OUTPUT` and
     must be explicitly allowed via `unifi.extra_allow` with `"kernel": true`.

2. **Layer 2 (Backstop, IPv4-only) — Persistent UniFi SNAT + Custom WAN SLA + `*nat POSTROUTING` exemption:**
   - `provision-unifi` talks to the local UniFi controller with `X-API-KEY` (loopback-only for
     `http://` or `insecure_tls`, redirects and proxies disabled; `backstop.controller_url` is a
     scheme, host and optional port, without a path) to configure:
     - a Custom ICMP-only WAN SLA profile (replacing UniFi's default DNS/cloud probes),
     - manual IP-literal NTP servers (so time sync works without gateway DNS), and
     - managed UniFi Firewall Groups (`Picket Guard - Gateway IPs` for the gateway's own IPv4
       interface addresses, `Picket Guard - WAN SLA IPs` for WAN SLA ICMP probes, and
       `Picket Guard - NTP Servers` + `Picket Guard - NTP Port` for UDP/123), referenced by
       **3 NAT rules per enabled WAN** (Allow SLA and Allow NTP as `MASQUERADE` excludes without
       a dummy translated IP, plus Block GW as `SNAT` to RFC 5737 `192.0.2.1`; all names ≤ 32
       chars for the UniFi UI). Because every rule matches only the gateway-IP group (never `!LAN`
       or unscoped `Any`), forwarded client traffic on any existing or future VLAN, guest network,
       or VPN is never affected, and rule count stays constant regardless of VLAN, WAN SLA, or NTP
       target count.
   - `apply` installs `PICKET-EGRESS-NAT` at IPv4 `*nat POSTROUTING 1` so Picket's UID masquerades
     out WAN and root's DHCPv4 renewals (`68 -> 67`) bypass the SNAT backstop (while skipping `lo`
     and `lan_interfaces`).
   - `watch` (`picket-unifi-guard-watch.service`) listens to Linux IPv4 address events via
     `ip -4 monitor address` (netlink `RTMGRP_IPV4_IFADDR`), debounces bursts (5s default, 20s cap),
     and updates only `Picket Guard - Gateway IPs` in place when local gateway IPv4 addresses
     change—making zero UniFi API calls on unchanged DHCP renewals and never creating NAT rules if
     Layer 2 is unprovisioned.
   - `check --repair` also monitors local gateway IPv4 addresses against the active kernel SNAT
     ipset/rules as a periodic fallback: on steady state it makes zero UniFi API calls, and if
     drift occurs it updates the `Gateway IPs` Address Group in place (when `backstop.gateway_ips`
     is pinned to a non-empty list, auto-discovery is disabled in both `watch` and `check --repair`,
     and operators must update that list and re-run `provision-unifi`).
   - Layer 2 is **IPv4-only**; IPv6 enforcement relies on Layer 1 (`ip6tables *raw OUTPUT`).

3. **Local Console CSP (`console_csp`) — Blocking non-local browser requests from the UniFi UI:**
   - Even when gateway egress is blocked, opening the local UniFi console in a browser still makes
     client-side requests to Ubiquiti/third-party hosts such as `images.svc.ui.com`, `static.ui.com`,
     `fonts.googleapis.com`, `api.maptiler.com`, and `statsigapi.net`. Both UniFi OS and UniFi
     Network already bundle local fallback device icons and switch to them automatically on error.
   - `picket-unifi-guard` writes a standalone nginx snippet into UniFi OS's existing wildcard include
     at `/data/unifi-core/config/http/shared-runnable-picket-csp.conf` using
     `add_header_inherit merge;` (requires `nginx >= 1.29.3`, shipped with UniFi OS 6.x) plus a
     strict `'self'` `Content-Security-Policy` header—without modifying any Ubiquiti-owned file.
   - When `/usr/lib/unifi/webapps/ROOT/app-unifi/react/images/uidb` is present, the snippet also
     adds `try_files` fallbacks for UniFi Network's bundled device icons: it checks the exact
     requested size first (so any future UniFi update that ships `_192.png` / `_512.png` or new
     icon hashes is served directly) and falls back to the bundled `_96.png` / `_64.png` assets
     when missing, also covering the dashboard/roaming `/network/<site>/undefined/...` fallback bug.
   - Because `unifi-core.service`'s `hooks/pre-start` wipes `/data/unifi-core/config/http/*` on
     every start/reboot, `install` adds `/etc/systemd/system/unifi-core.service.d/picket-unifi-guard-csp.conf`
     with `ExecStartPre=+-... apply-console-csp --no-reload` so the snippet is recreated immediately
     after the wipe and picked up on `unifi-core`'s first `nginx -s reload`. The `+-` prefix ensures
     a config error never prevents `unifi-core.service` from booting.
   - `apply` (and `systemctl reload picket-unifi-guard.service`) reconciles the snippet live when
     nginx is running (testing with `nginx -t` and rolling back automatically on failure), and
     `check --repair` detects and restores missing or drifted snippets. Set
     `"console_csp": { "report_only": true }` to audit blocks in browser DevTools first, or
     `"console_csp": { "enabled": false }` to disable (e.g. if you need MapTiler maps or run an
     older UniFi OS release with `nginx < 1.29.3`).

4. **Health Status Drop-in (Optional Picket Ops Alerts):**
   - Each `check` run atomically writes `/run/picket-health/picket-unifi-guard.json` (`0644`),
     recording `status` (`ok`, `repaired`, or `failed`), timestamps, and any failures or repaired
     drift.
   - If `picket-edge` is installed, its generic external health watcher reads `/run/picket-health/*.json`
     and surfaces failures, stale checks, or hook repairs as native Picket System Health alerts
     (`edge_external_health_failed`, `edge_external_health_repaired`). When `picket-unifi-guard`
     is not installed or uninstalled, no file is present and Picket stays quiet.

## Known Limitations

- **`AF_PACKET` raw sockets:** Link-layer `AF_PACKET` sockets bypass Linux netfilter `OUTPUT`
  hooks completely. Blocking them requires removing `CAP_NET_RAW` or running a separate firewall
  outside the gateway.
- **Layer 2 SNAT semantics:** If Layer 1 `*raw OUTPUT` were ever absent, Layer 2 SNAT rewrites the
  source IP to `192.0.2.1`, which breaks TCP handshakes and drops all replies, but the first
  outbound packet still leaves the WAN interface (one-way UDP payloads could leave without a reply).
  Layer 1 `*raw OUTPUT` is the primary control that prevents any packet from leaving; Layer 2 is a
  persistent defense-in-depth backstop.
- **Periodic firewall drift detection window:** On current UniFi OS releases, `ubios-udapi-server`
  does not manage `*raw` and updates `*nat` via `iptables-restore --noflush`, leaving both
  `PICKET-EGRESS*` and `PICKET-EGRESS-NAT` intact across cold reboots, controller reprovisions, and
  WAN bounces. `picket-unifi-guard` therefore verifies firewall chains via lock-free `iptables-save`
  / `ip6tables-save` snapshots on the 10-minute `picket-unifi-guard-check.timer` rather than
  watching `/run/xtables.lock`. If a future UniFi OS firmware change were ever to flush `*raw` or
  displace `PICKET-EGRESS-NAT`, drift would persist until the next timer run (up to ~11.5 minutes
  including systemd's 30s randomized delay and 1-minute accuracy slack), which is especially relevant
  for IPv6 where Layer 2 SNAT provides no fallback.
- **Dynamic WAN IP rotation:** Layer 1 (`*raw OUTPUT`) blocks gateway egress by Linux UID and is
  unaffected by DHCP WAN IP changes. For Layer 2 SNAT, `picket-unifi-guard-watch.service` reacts to
  Linux IPv4 address events within seconds (5s debounce + ~4–10s UniFi ipset reload) to update
  `Picket Guard - Gateway IPs` in place, with the 10-minute `check --repair` timer as a periodic
  fallback (provided `backstop.api_key_file` remains readable on the gateway and
  `backstop.gateway_ips` is not pinned).

## Building

Host tests and lint:

```sh
cargo fmt --all --check
cargo clippy -p picket-unifi-guard --all-targets --locked -- -D warnings
cargo test -p picket-unifi-guard --locked
```

Cross-compile for a UniFi OS `aarch64` gateway (Debian 13 / glibc 2.41):

```sh
cargo zigbuild -p picket-unifi-guard --release --locked --target aarch64-unknown-linux-gnu.2.41
aarch64-linux-gnu-strip --strip-all target/aarch64-unknown-linux-gnu/release/picket-unifi-guard
```

The workspace release profile includes line-table debug info so separate `-dbgsym` archives can be
extracted; stripping reduces the `aarch64` binary from ~30 MiB to ~5.4 MiB (~2.5 MiB compressed).
The `packages` GitHub Actions workflow (`scripts/check-packages.sh`) builds and verifies the
stripped `picket-unifi-guard-<version>-aarch64.tar.gz` release archive and its matching
`-dbgsym.tar.gz` debug symbols.

## Installing on a UniFi OS Gateway

Copy the built `picket-unifi-guard` binary to the gateway and run:

```sh
./picket-unifi-guard install
```

This installs `/data/picket-unifi-guard/picket-unifi-guard`, creates
`/data/picket-unifi-guard/egress.json` (preserving any existing file), writes systemd units and the
`unifi-core.service.d/picket-unifi-guard-csp.conf` drop-in into `/etc/systemd/system/`, enables
`picket-unifi-guard.service`, `picket-unifi-guard-check.timer`, and
`picket-unifi-guard-watch.service`, and runs `systemctl try-restart picket-unifi-guard-watch.service`.
On a fresh install before provisioning, `try-restart` leaves `watch` stopped; when re-running
`install` to upgrade an already-active gateway, it refreshes `watch` onto the new binary immediately
(which performs a startup reconcile against the controller). The oneshot guard service, check timer,
and `unifi-core.service` are not restarted automatically during `install`.

1. Store a local UniFi admin API key (only needed for `provision-unifi`):

   ```sh
   install -m 600 /dev/null /data/picket-unifi-guard/unifi-api-key
   # write your local UniFi API key into /data/picket-unifi-guard/unifi-api-key
   ```

2. Review `/data/picket-unifi-guard/egress.json` (`"mode": "monitor"` for a count/log trial, or
   `"mode": "enforce"`). For a true count/log-only monitor trial, also set
   `"backstop": { "enabled": false }` (stopping `picket-unifi-guard-check.timer`,
   `picket-unifi-guard-check.service`, and `picket-unifi-guard-watch.service` first if Layer 2 SNAT
   was previously provisioned, running `unprovision-unifi`, then restarting
   `picket-unifi-guard-check.timer` and `picket-unifi-guard-watch.service`), because Layer 2 SNAT
   operates independently of Layer 1 `mode`.

   Example tightened `picket.allow_v4` and kernel WireGuard / IPsec `unifi.extra_allow`:

   ```json
   "picket": {
     "user": "picket",
     "fallback_uid": 880,
     "allow_v4": ["tcp:198.51.100.10/32:8443", "udp:1.1.1.1/32:53"],
     "allow_v6": ["tcp:[2001:db8::10/128]:443"]
   },
   "unifi": {
     "extra_allow": [
       { "kernel": true, "proto": "udp", "dst": "198.51.100.20/32", "dport": 51820, "comment": "wg-peer" },
       { "kernel": true, "proto": "esp", "dst": "198.51.100.21/32", "comment": "ipsec-esp" },
       { "user": "root", "proto": "udp", "dst": "198.51.100.21/32", "dport": 500, "comment": "ipsec-ike" }
     ]
   }
   ```

3. Provision in zero-outage order (SLA & NTP first, then Layer 1 + `PICKET-EGRESS-NAT`, then
   Layer 2 SNAT backstop):

   ```sh
   /data/picket-unifi-guard/picket-unifi-guard provision-unifi --prep-only
   systemctl start picket-unifi-guard.service
   /data/picket-unifi-guard/picket-unifi-guard provision-unifi --dry-run
   /data/picket-unifi-guard/picket-unifi-guard provision-unifi
   systemctl start picket-unifi-guard-check.timer picket-unifi-guard-watch.service
   ```

4. Verify active chains, routes, and run the non-Picket outbound leak self-test:

   ```sh
   /data/picket-unifi-guard/picket-unifi-guard status
   /data/picket-unifi-guard/picket-unifi-guard check
   ```

5. Reload atomically after editing `/data/picket-unifi-guard/egress.json`:

   ```sh
   systemctl reload picket-unifi-guard.service
   ```

   If disabling `backstop.enabled`, run `provision-unifi` first to delete the UniFi SNAT rules, then
   reload `picket-unifi-guard.service` (until the UniFi SNAT rules are gone, `apply` keeps
   `PICKET-EGRESS-NAT` active so Picket is never blackholed).

## Rollback / Removal

Use `uninstall` (not plain `remove`) to disable the periodic timer, remove the
`unifi-core.service.d/picket-unifi-guard-csp.conf` drop-in and nginx CSP snippet, and stop any
in-flight `check --repair` run; plain `remove` only clears active iptables chains and the current
nginx CSP snippet until the next 10-minute timer tick or `unifi-core` restart re-applies them. Stop
the check timer first so it cannot re-provision Layer 2 SNAT between `unprovision-unifi` and
`uninstall`:

```sh
systemctl stop picket-unifi-guard-check.timer picket-unifi-guard-check.service picket-unifi-guard-watch.service
/data/picket-unifi-guard/picket-unifi-guard unprovision-unifi --restore-ntp
/data/picket-unifi-guard/picket-unifi-guard uninstall
```
