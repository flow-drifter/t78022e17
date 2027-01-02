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

   - **UniFi's own changes can be slow.** After firewall, NAT and port forward changes UniFi's Network
     application may want something from `config.ubnt.com`, for example after its own restart. If the
     gateway can resolve that name, each blocked connection waits for its timeout, and meanwhile UniFi
     sends the gateway no new configuration. On a Cloud Gateway Fiber the last of three changes took 37 to
     149 s to arrive, and 5 to 6 s when the lookup failed.
     - **When it happens:** the guard enforces, and the WAN's DNS server is a resolver on the LAN that
       answers this name. With the WAN's DNS on automatic, the guard blocks the lookup itself. `check`
       prints a hint while the gateway gets a real address for the name.
     - **What to do:** block `config.ubnt.com` on that resolver, best with "no such name" (`NXDOMAIN`). With
       `0.0.0.0` it is as quick, but the application then connects to the gateway itself, probably to the
       console, and refuses its certificate. Connections already waiting need up to about three minutes to
       go.
     - **Don't make a Picket edge the WAN's DNS server for this.** An edge that chooses profiles by UniFi's
       networks refuses what the gateway's own resolver forwards, because it can't tell who asked. Networks
       that use that resolver then have no DNS. Those whose DNS is redirected to Picket aren't affected.
     - Either way the connections stay blocked, unless `unifi.extra_allow` lets them through: then leave the
       name alone. The name only decides how soon UniFi gives up.
   - **No routing rule (`ip rule`).** Earlier builds refused these connections at once with one routing
     rule per IP family and the action `unreachable`. UniFi's network service, `udapi-server`, stops at
     its start when it finds such a rule, and the gateway then has no network at all. For IPv6 the rule
     was already there at boot, before `udapi-server` started.
     - The guard adds none any more. `apply`, `check --repair`, `remove` and `uninstall` delete one that
       an earlier build left (`protocol` 88, and the same in every part). `check` fails while there is one.
     - **If a gateway runs such a build,** install this one and run `check --repair` at once, before the
       gateway or `udapi-server` restarts. `install` alone leaves the rule until the next regular check.

2. **Layer 2 (Backstop, IPv4-only) — Persistent UniFi SNAT + Custom WAN SLA + `*nat POSTROUTING` exemption:**
   - `provision-unifi` talks to the local UniFi controller with `X-API-KEY` (loopback-only for
     `http://` or `insecure_tls`, redirects and proxies disabled; `backstop.controller_url` is a
     scheme, host and optional port, without a path) to configure:
     - a Custom ICMP-only WAN SLA profile (replacing UniFi's default DNS/cloud probes),
     - manual IP-literal NTP servers (so time sync works without gateway DNS), and
     - managed UniFi Firewall Groups (`PicketGuard:Gateway IPs` for the gateway's own IPv4
       interface addresses, `PicketGuard:WAN SLA IPs` for WAN SLA ICMP probes, and
       `PicketGuard:NTP Servers` + `PicketGuard:NTP Port` for UDP/123), referenced by
       **3 NAT rules per enabled WAN** (Allow SLA and Allow NTP as `MASQUERADE` excludes without
       a dummy translated IP, plus Block GW as `SNAT` to RFC 5737 `192.0.2.1`; all names ≤ 32
       chars for the UniFi UI). Because every rule matches only the gateway-IP group (never `!LAN`
       or unscoped `Any`), forwarded client traffic on any existing or future VLAN, guest network,
       or VPN is never affected, and rule count stays constant regardless of VLAN, WAN SLA, or NTP
       target count.
     - All managed UniFi objects (by exact `_id`), prior singleton values (WAN SLA / NTP), and
       managed local host files (with path, content SHA-256, and `persistent`/`runtime` lifecycle)
       are tracked in `/data/picket-unifi-guard/unifi-state.json`. So is every SNAT target
       (`backstop.blackhole_ipv4`) provisioned, until kernel iptables no longer SNATs to it:
       `apply`, `check`, `remove` and `uninstall` keep `PICKET-EGRESS-NAT` while rules to an
       earlier target are still loaded after the target changes. They keep it too while the
       controller has an enabled NAT rule to a recorded target that the guard does not track, for
       example because the reply to its creation was lost: UniFi may load that rule at any time.
       `provision-unifi` and `unprovision-unifi` look for such rules, and never adopt or delete
       them. Delete them in UniFi, or with `cleanup-orphans --unifi --yes` if
       `cleanup-orphans --unifi` lists them (it finds guard-named rules only). While one is left,
       the ledger stays bound to that controller and site. Reconciles and uninstalls delete
       only tracked IDs and unmodified tracked files; externally modified retired files are never
       blindly deleted, and any untracked `PicketGuard:` controller objects or prefixed host files
       are surfaced as alert-only warnings in `check` / `status` (removable via
       `picket-unifi-guard cleanup-orphans --unifi --yes` for controller objects and
       `picket-unifi-guard cleanup-orphans --files --yes` for host files). The installed guard's own systemd
       units and drop-in are never removed that way while a unit is enabled. If `unifi-state.json` was
       cleared, `check` asks you to run `install` again, which records them again.
       `provision-unifi`, `unprovision-unifi` and `cleanup-orphans` keep a firewall group that a
       remaining NAT rule names, such as one you renamed. Rename that group in UniFi before the guard
       needs it again.
       A WAN SLA or firewall group that you rename in UniFi, without the guard's prefix, is yours: the
       guard leaves its name and content alone. **Run `provision-unifi` after renaming it, before you use it
       for anything else:** until then the guard's NAT rules still use a renamed group, and `watch` no
       longer updates it, so a new gateway address waits for the next `check --repair`.
   - `apply` installs `PICKET-EGRESS-NAT` at IPv4 `*nat POSTROUTING 1` so Picket's UID masquerades
     out WAN and root's DHCPv4 renewals (`68 -> 67`) bypass the SNAT backstop (while skipping `lo`
     and `lan_interfaces`).
   - `watch` (`picket-unifi-guard-watch.service`) listens to Linux IPv4 address events via
     `ip -4 monitor address`, debounces address bursts (5s default, 20s cap),
     and updates only `PicketGuard:Gateway IPs` in place (by tracked `_id`) when local gateway IPv4 addresses
     change—making zero UniFi API calls on unchanged DHCP renewals and never creating NAT rules if
     Layer 2 is unprovisioned.
   - `watch` and `check` count a source as covered by a kernel SNAT rule only when the source
     satisfies all its source matches: `-s` addresses or subnets, and positive `src` sets (only
     their single IPv4 members are read, not subnets). A rule without a source match covers every
     source. Separate rules add up. A rule that can match no interface (`! -o +`), or with any other
     match, such as a negated source, a destination or a protocol, covers nothing. Neither does one
     outside `POSTROUTING` and UniFi's `UBIOS_POSTROUTING_*` chains, or one that translates to a
     range of addresses.
   - `check --repair` also monitors local gateway IPv4 addresses against the active kernel SNAT
     ipset/rules as a periodic fallback: on steady state it makes zero UniFi write calls for
     SNAT refresh (only running a read-only Pass 2 orphan scan into `warnings` when the UniFi
     API key file is present and no provision lock is held), and if gateway-IP drift occurs it
     updates the `Gateway IPs` Address Group in place (when `backstop.gateway_ips`
     is pinned to a non-empty list, auto-discovery is disabled in both `watch` and `check --repair`,
     and operators must update that list and re-run `provision-unifi`). When Layer 2 auto-sync is
     enabled on a systemd host with `picket-unifi-guard-watch.service` enabled, `check` also
     verifies that `picket-unifi-guard-watch.service` is `active/running` and surfaces failed,
     stopped, or restarting states through the health status drop-in (if a crash loop hits the
     start limit, clear and restart it with
     `systemctl reset-failed picket-unifi-guard-watch.service && systemctl start picket-unifi-guard-watch.service`).
   - `check` (and `provision-unifi` after provisioning) verifies the SNAT coverage per uplink:
     every gateway IP must be covered by the rules that apply to each WAN's kernel interface (by
     exact `-o`, `+` wildcard, `! -o`, or no `-o`). The uplinks are the exact names in
     `wan_interfaces` plus the interfaces the rules name exactly (those `wan_interfaces` matches,
     when it is set); the local state ledger gives the number of provisioned WANs. Only
     `wan_interfaces` identifies the WANs: on a gateway with more than one WAN, list each WAN's
     kernel interface there (a stale rule's interface could otherwise stand in for a WAN without
     a rule). Until then `check` and `provision-unifi` fail, reporting the coverage as unknown;
     `--repair` refreshes only gateway IPs found missing.
   - UniFi keeps a WAN in its list of networks without a port, such as an unused "Internet 2".
     `provision-unifi` makes its rules too, but UniFi doesn't load them, so the WAN isn't expected in the
     kernel. It is taken to have no port only if UniFi's list of the gateway's ports (`stat/device`) has one
     for another WAN and none for this one. **Run `provision-unifi` after you give a WAN a port or take it
     away**: `check` only knows what the last run found. List the interfaces of the WANs in use in
     `wan_interfaces`, also if it is only one. Once UniFi loads the rules of a WAN that has its port back,
     `check` then fails until `wan_interfaces` lists that interface too.
   - All `picket-unifi-guard` systemd service units enforce cgroup memory (`MemoryHigh`/`MemoryMax`,
     `MemorySwapMax=0`) and `TasksMax` caps sized for UniFi OS gateways (with `CPUQuota` on `watch`
     and `check`, plus start-limit crash-loop bounds on `watch.service`).
   - Layer 2 is **IPv4-only**; IPv6 enforcement relies on Layer 1 (`ip6tables *raw OUTPUT`).

3. **Add-Only UniFi OS Integration Files (`picket-unifi-guard-files.service`, `apply-files` / `remove-files`):**
   - Managed by a dedicated sibling oneshot unit (`picket-unifi-guard-files.service`, ordered
     `After=picket-unifi-guard.service sysinit.target` and
     `Before=syslog-ng.service linkcheck.service mcagent.service unifi-core.service unifi.service`)
     so firewall enforcement in `picket-unifi-guard.service` stays isolated from UniFi OS service
     names and host files. Every integration file is strictly add-only—no Ubiquiti-owned file is
     ever modified.
   - **Local Console CSP (`console_csp`):** writes a standalone nginx snippet at
     `/data/unifi-core/config/http/shared-runnable-picket-csp.conf` using
     `add_header_inherit merge;` (requires `nginx >= 1.29.3`, shipped with UniFi OS 6.x) plus a
     strict `'self'` `Content-Security-Policy` header so opening the local console does not make
     browser requests to Ubiquiti/third-party hosts (`images.svc.ui.com`, `static.ui.com`,
     `fonts.googleapis.com`, `api.maptiler.com`, `statsigapi.net`). When
     `/usr/lib/unifi/webapps/ROOT/app-unifi/react/images/uidb` is present, it also adds `try_files`
     fallbacks for bundled UniFi Network device icons (checking the exact requested size first,
     then falling back to `_96.png` / `_64.png`, and covering the `/network/<site>/undefined/...`
     fallback bug). Set `"console_csp": { "report_only": true }` to audit blocks in DevTools first,
     or `"console_csp": { "enabled": false }` to disable. With this policy and the console's Internet
     access blocked, UniFi's own pages show no real pictures of clients and an empty **Change Icon**
     list, because UniFi loads both from `static.ui.com`.
   - **Local Console Status Badge (`console_badge`):** writes an add-only nginx snippet at
     `/data/unifi-core/config/http/shared-runnable-picket-ui.conf` (when nginx is compiled with
     `http_sub_module`) and a self-contained Shadow DOM script at
     `/data/picket-unifi-guard/console-badge.js`. Using server-level `sub_filter '</body></html>'`
     (no hardcoded portal paths, failing open on future UniFi HTML changes), it surfaces live
     Picket Guard (and Picket Edge, when installed) status on both `/login` and authenticated
     console pages:
     - Unauthenticated `/picket-guard/public.json` (`/run/picket-unifi-guard/public-status.json`)
       exposes only coarse state (`status`, `mode`, timestamps, and whether `picket-edge` is
       installed/active) — never failure details, versions, URLs, or anything about access points.
     - Authenticated `/picket-guard/status.json` (emitted when `/usr/share/unifi-core/http/auth.conf`
       and `check.status_file` exist) serves the full health report behind UniFi OS auth for the
       top-right status popover, including an `Open Picket` link auto-discovered from `picket-edge`'s
       Core-supplied config when `picket-edge` is installed (set `console_badge.picket_ui_url` to
       override it; leaving it unset or `""` uses auto-discovery). Its host is Core's own name or address
       if that can only be local: a private or link-local address, a name without a dot, or one under
       `home.arpa`, `internal`, `lan`, `local`, `home` or `localdomain`. Otherwise it is the host of
       `core_url` in `edge.json`. So if Core has a name in a public domain of yours and `core_url` is an
       address, set `console_badge.picket_ui_url`.
     - The popover's **Access points** section shows how many of the access points that are meant to have a
       Guard are OK, and why each of the others isn't: its deployment or self-test failed, its last report is
       too old or not usable, it still waits for a report, or its update is pending. `picket-edge` decides
       that and writes it to `<data_dir>/ap-guards/summary.json`, at least every 10 minutes while it knows
       the access points. Each `check` copies it into `access_points` of `status.json`, with at most 8 that
       aren't OK; the popover counts the rest ("+5 more"). It shows **Unknown** if Edge isn't running, or if
       the file is over 30 minutes old or can't be used. It gets that old when Core no longer tells Edge
       which access points there are, as without access to the UniFi controller. There is no section
       without the file (an older Edge) or without such access points. One that failed turns the header on
       signed-in pages to "needs attention"; **Unknown**, a missing report or a pending update doesn't. None
       of this changes the gateway Guard's own `status`, `failures` or `healthy`, or the exit code of `check`.
     - When `console_badge.hide_remote_access_notice` is `true` (default), a CSS rule hides the
       `unifi.ui.com` remote-access promotional box on `/login` while leaving ISP outage notices
       untouched.
     - To quickly disable or re-enable the web/nginx console injections (status badge and CSP) over
       SSH for troubleshooting—persisting the setting in `egress.json` and reloading nginx without
       touching firewall rules—run `picket-unifi-guard console-ui disable` (optional `--badge-only`
       or `--csp-only`) and `picket-unifi-guard console-ui enable`.
   - **UniFi Core Loopback UI DB (`uidb_loopback`):** when gateway egress is blocked, `unifi-core`
     retries `https://static.ui.com/fingerprint/ui/public.json` roughly every 10.5 seconds because
     its error handler resets the 1-hour throttle window. `uidb_loopback` serves a local mirror
     (`source_path`, default `/data/picket-unifi-guard/uidb.json`, seeded automatically from
     `/data/unifi-core/uidb.json` if absent) on `http://127.0.0.1:<listen_port>/public.json`
     (default `11440`) via `/data/unifi-core/config/http/site-picket-uidb.conf` (`etag on;`,
     `access_log off;`) and points `unifi-core` at it via
     `/data/unifi-core/config/overrides/production.yaml` (loaded natively through stock
     `NODE_CONFIG_DIR`). Because `unifi-core` writes its own `/data/unifi-core/uidb.json` rather
     than the served mirror, subsequent hourly checks return `304 Not Modified` with zero disk
     writes, while external update jobs can atomically refresh `source_path`. Unmanaged
     `production.yaml` files without the `# Managed by picket-unifi-guard;` header are never
     overwritten or deleted. If another process already uses `listen_port`, `apply-files` and
     `check --repair` report it and leave the site and the override out, because nginx would then reject
     every reload and could not start again. `check` also fails when nginx does not listen on the port.
   - **UniFi Core `pre-start` recovery:** because `unifi-core.service`'s `hooks/pre-start` wipes
     `/data/unifi-core/config/http/*` on every start/reboot, `install` adds
     `/etc/systemd/system/unifi-core.service.d/picket-unifi-guard-files.conf` with
     `ExecStartPre=+-... apply-files --http-only --no-reload` so the managed nginx snippets
     (`shared-runnable-picket-csp.conf`, `shared-runnable-picket-ui.conf`, and
     `site-picket-uidb.conf`) and console badge script are recreated immediately
     after the wipe and picked up on `unifi-core`'s first `nginx -s reload`. The `+-` prefix
     ensures a config error never prevents `unifi-core.service` from booting.
   - **Blocked-egress log-loop filters (`log_filters`):**
     - `log_filters.systemd`: when `systemd >= 253` and `/run/systemd/system` exist, installs
       runtime `LogFilterPatterns=` drop-ins at
       `/run/systemd/system/{mcagent,linkcheck}.service.d/picket-unifi-guard-logfilter.conf` and
       runs `systemctl daemon-reload`, suppressing the repetitive blocked-egress WAN GeoInfo lines
       from `mcagent.service` and loopback DNS refusal lines from `linkcheck.service` at journald
       ingestion (before both journal writes and syslog fan-out).
     - `log_filters.syslog_ng`: when `/etc/syslog-ng/conf.d` exists, installs
       `/etc/syslog-ng/conf.d/00-picket-unifi-guard-filter.conf` (`flags(final)`), validated via
       `syslog-ng --syntax-only` with automatic rollback on failure, dropping the repetitive `/dpi`
       cgroup ML lookup failure lines (`dpi-flow-stats` / `ubios-udapi-server`) before fan-out to
       `messages`, `daemon.log`, and `error`.
   - **Persistent Bluetooth Block (`bluetooth_block`):** enabled by default
     (`"bluetooth_block": { "enabled": true }`) to keep onboard Bluetooth radios disabled across
     reboots and UniFi OS updates without modifying Ubiquiti-owned files, touching Wi-Fi radios,
     or disrupting `bluetooth.target` / `udapi-server.service`:
     - Writes `/etc/modprobe.d/picket-unifi-guard-bluetooth.conf` (`alias net-pf-31 off` plus
       `blacklist` and `install <module> /bin/false` for `bluetooth`, `btusb`, `hci_uart`,
       `bnep`, `rfcomm`, `hidp`, and vendor HCI drivers) for UART-based gateways and kernels with
       loadable modules. Qualcomm's `bt_rproc` driver is intentionally **not** blacklisted so
       the kernel keeps its `remoteproc` handle to power off the bootloader-started M0 Bluetooth
       subsystem cleanly on every boot while leaving Wi-Fi `remoteproc` devices untouched.
     - Writes `/etc/udev/rules.d/90-picket-unifi-guard-bluetooth.rules` to deauthorize USB Bluetooth
       devices/interfaces (`ATTR{authorized}="0"` on USB-IF class `e0/01/01|04` and
       `DRIVER=="btusb"`; a device that is itself class `e0/01/01|04` is switched off as a whole,
       also from the events of its interfaces), soft-block Bluetooth `rfkill` switches
       (`ATTR{state}="0"`), and stop Qualcomm Bluetopia Bluetooth remoteproc devices
       (`SUBSYSTEM=="remoteproc"`, `DRIVERS=="bt_rproc_driver"`, `ATTR{state}="stop"`), covering
       UniFi OS kernels with built-in `bluetooth`/`btusb` (such as UCG-Fiber) as well as Qualcomm
       Bluetopia IPQ5018 devices (such as UniFi Express).
     - Writes add-only systemd drop-ins at
       `/etc/systemd/system/{bluetooth,bt,ble-http-transport,bluetooth-controller@,bt_hci}.service.d/picket-unifi-guard-bluetooth.conf`
       (`ConditionPathExists=!<dropin>`) so `systemctl start`/`enable` from OS updates or
       `udapi-server`'s `Wants=bluetooth.target` skips those services cleanly with exit `0`
       instead of failing package scripts or leaving units masked.
     - At runtime (`apply-files` and 10-minute `check --repair`), stops any active Bluetooth
       units first (including `bt.service` and `bluetooth-controller@hciN`), stops any running
       `bt_rproc_driver` remoteproc instances, soft-blocks Bluetooth `rfkill` switches,
       deauthorizes USB Bluetooth devices/interfaces, brings down any remaining UP non-USB
       `hci*` adapters, and unloads dynamically loaded Bluetooth modules from `/proc/modules`.
       Set `"bluetooth_block": { "enabled": false }` to disable and remove the managed block
       files.
   - **A guard that hangs** keeps neither the gateway from starting nor later checks from running.
     Every wait has a limit: 30 s for a program (`iptables` 15 s, `ip` 10 to 15 s, `modprobe` 5 s, a
     Bluetooth service to stop 100 s, `systemctl` in `install` and `uninstall` 120 s), 15 s for a
     call to the UniFi API, and 10 s, 130 s and 120 s for the guard's locks on the firewall,
     `unifi-state.json` and the UniFi controller. All waits of one run together get 90 s in `apply`,
     150 s in `apply-files`, 9 minutes in a check, which starts no change in UniFi in the last 4 of
     them, and 20 s in the step before `unifi-core` starts. At a limit the step fails with an error,
     nothing is opened, and the next check tries again; `apply` and a check also write why into the
     status file. For a process that hangs in the kernel, systemd ends `apply` after 2 minutes,
     `apply-files` after 3 and a check after 10 (`TimeoutStartSec=`), and gives up on it about 40 s
     later. It restarts `watch` when that shows no sign of life for 20 minutes (`WatchdogSec=`).
   - **If `iptables` itself hangs at every try,** the gateway starts its networks without the guard's
     chains, because a gateway that can't be reached can't be repaired either. Until a retry of
     `apply` (every 5 s after it failed) or a check loads them, the gateway's own traffic can leave.
     The check fails and Picket raises its alert.
   - `apply-files` (and `systemctl reload picket-unifi-guard-files.service`) reconciles all
     managed integration files live (testing nginx and syslog-ng configs with automatic rollback on
     failure), and `check --repair` detects and restores missing or drifted files (and re-blocks
     any Bluetooth drift if an OS update re-enables services, USB adapters, rfkill, HCI, or
     modules). Existing running
     `unifi-core`, `mcagent`, and `linkcheck` processes are not restarted automatically during
     `apply-files`; restart them (or reboot) once to pick up new `production.yaml` overrides or
     systemd `LogFilterPatterns=` drop-ins.

4. **Health Status Drop-in & AP Check-in Reporting:**
   - Each `check` run atomically writes `/run/picket-health/picket-unifi-guard.json` (`0644`),
     recording `status` (`ok`, `repaired`, or `failed`), `guard_version`, timestamps, and any
     failures or repaired drift.
   - When `health_report.enabled` is `true` (used in AP mode), each `check` run also pushes the
     report over mutual TLS to `picket-edge`'s LAN AP guard receiver (`POST /ap-guard/report`). The
     guard proves itself with the certificate and key in `identity_file` (`0600`), which the edge
     makes for each AP and installs, and knows the edge by `pin_sha256` (required off loopback).
   - `picket-edge` reads `/run/picket-health/*.json` and `<data_dir>/ap-guards/reports/*.json`,
     forwards positive status + `guard_version` entries to `picket-core` in `hello`/heartbeats,
     and raises native Picket System Health alerts (`edge_external_health_failed`,
     `edge_external_health_repaired`, `edge_ap_guard_deploy_failed`,
     `edge_ap_guard_left_behind`) on failures, staleness, no report
     within 15 minutes from an installed guard, drift repair, AP deployment errors, or a
     guard that may be left on an AP that is no longer a target. When no guards are installed, Picket stays quiet.

5. **AP / Host-Only Mode (`"role": "ap"`, `egress.ap.example.json`):**
   - Uses the same `aarch64` binary (built against glibc `2.31` so it also runs on Debian 11
     AP-mode UniFi OS devices such as UniFi Express `UX`).
   - Skips gateway firewall (`*raw`/`*nat`), Layer 2 SNAT backstop, `watch`, and local console UI
     injections; installs only `picket-unifi-guard-files.service` (wired into both
     `multi-user.target` and `mesh-mode.target`, ordered `Before=bt.service ...`),
     `picket-unifi-guard-check.service`, and `picket-unifi-guard-check.timer`.
   - `install --role ap` enables `picket-unifi-guard-files.service` and
     `picket-unifi-guard-check.timer` without starting either: on an AP up for more than
     `OnBootSec=` a started timer would run its overdue check before the Bluetooth block files
     exist, and report them as repaired drift. Activate it by hand in this order (`picket-edge`
     does the same when it deploys):

     ```sh
     systemctl restart picket-unifi-guard-files.service
     /data/picket-unifi-guard/picket-unifi-guard check --repair
     systemctl start picket-unifi-guard-check.timer
     ```

     The first check may fail (and report it); start the timer anyway, so later checks run.
   - To switch a gateway install to `"role": "ap"`, first run `unprovision-unifi` with the
     gateway config (add `--restore-ntp` if Picket changed the NTP setting), then `uninstall`
     (after a plain `remove` the check timer can load the firewall chains again):
     `install` and `apply-files` refuse the AP role while `unifi-state.json` still tracks UniFi
     controller resources or prior settings to restore, or while gateway firewall chains are found
     loaded (`install` looks for them only if gateway units are tracked). Then switch the config to
     `"role": "ap"`, starting from `egress.ap.example.json` since the AP role rejects gateway-only
     features, and run `install` without `--no-enable`: it stops and disables gateway-only units
     still installed before removing them. Until it has, `apply-files` refuses, and `check` fails
     and repairs nothing. The next `apply-files` or `check --repair` removes the tracked
     gateway-only files still there. Files and units modified since are kept: `apply-files` reports
     such files as errors, `install` such units, and `check` warns about both.
   - Enforces a tested-model allowlist (`UX` / `systemid=a667` via `/proc/ubnthal/system.info`;
     override only explicitly with `--allow-untested-model`). When bundled with `picket-core`,
     `picket-core` and `picket-edge` automatically deploy and update AP guard on adopted tested
     AP models and leave untested models untouched.
   - UniFi gives no real SSH fingerprint for a UniFi Express, so on the first contact the edge trusts
     the access point it finds at its known address. Do the installation on a network you trust.

## Known Limitations

- **Connections opened before the guard enforced:** they can no longer send while their program holds
  them, but once it closes them the kernel still sends what they had queued. Once the guard is set
  up and enforces for the first time, and after a switch from `monitor` to `enforce`, reboot the gateway
  so that none is left.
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
  `PicketGuard:Gateway IPs` in place, with the 10-minute `check --repair` timer as a periodic
  fallback (provided `backstop.api_key_file` remains readable on the gateway and
  `backstop.gateway_ips` is not pinned).
- **Clock sync after a reboot:** systemd-timesyncd sends its first request to the IP-literal NTP
  servers before the WAN's default route exists, then sleeps its poll interval (about a minute)
  and a new route doesn't wake it. The guard doesn't handle this: the edge's own units restart
  systemd-timesyncd when a default route comes up with the clock unsynchronised, with or without
  the guard (`packaging/edge/picket-edge-timesync.service`).

## Boots without networks

A fault in the guard could keep UniFi from setting its networks up, as #2357 did, and then nobody can
log in to repair it. So the guard counts boots and steps back by itself.

- **What counts:** a boot in which no interface of `lan_interfaces` got an IPv4 address. A cable or a
  connected device doesn't matter. `apply` counts each boot after it has loaded the chains, or tried to, and `check --repair`, first
  about two minutes later, sets the count to zero when it finds an address. So a boot that hangs or is
  cut short in between counts too, and three quick restarts in a row are enough.
- **After three in a row** the next boot starts with the **basic rules**: the `*raw` chains, which block
  the gateway's own traffic as before, and `PICKET-EGRESS-NAT`, which Picket needs while the SNAT rules are
  in UniFi. The guard removes its other files (Bluetooth block, log filters, CSP, `uidb_loopback`)
  except the console badge. `check --repair` and `watch` change nothing in UniFi. systemd and the kernel
  may have read the removed files already, so for those it helps from the boot after.
- **`check` fails meanwhile** and says why, as do `status`, Core and, once you are signed in, the console
  badge. A good boot or a change to `egress.json` doesn't end it, but the reload that puts such a change
  into effect does.
- **In monitor mode** only the SNAT rules in UniFi block anything. They aren't updated meanwhile, so a new
  WAN address isn't covered.
- **It can't help if the cause is what the guard set up in UniFi** (NAT rules, firewall groups, WAN SLA,
  NTP servers). They are stored in UniFi's own configuration and stay there, even without the guard.

To go back to the full guard, over SSH:

1. If the guard has set up its part in UniFi and that may be the cause, take it back. This needs UniFi's
   Network application, but no LAN network. Also set `backstop.enabled` to `false` in `egress.json`,
   or `check --repair` provisions it again:

   ```sh
   /data/picket-unifi-guard/picket-unifi-guard unprovision-unifi --restore-ntp
   ```

2. Reload the guard, or install another version. The count starts over at once. The files come back with
   the second unit here, or else with the next regular check, up to about twelve minutes later. The
   guard's part in UniFi always waits for that check, and stays out if `backstop.enabled` is `false`:

   ```sh
   systemctl reload picket-unifi-guard.service picket-unifi-guard-files.service
   ```

   If systemd refuses the reload because the guard's unit isn't active, run
   `/data/picket-unifi-guard/picket-unifi-guard apply --reset-boots`.

**A gateway without a LAN network** isn't counted: the count starts only once an address was found since
the last reload. If you remove the last LAN network on purpose, the guard falls back once,
after three boots. Reload it, and it stays with the full guard. So after a reload without any LAN network
it doesn't step back again until it has found one; after an install it still does.

The count is in `boots.json` next to `egress.json`. `apply` writes it to the disk last. That write has no
limit of its own: if the disk hangs, UniFi's services wait until systemd gives up on the guard's unit, after
about two minutes.

## Updates

When Picket updates, the edge has the guard on its gateway updated to the same release, unless
`updates_enabled` is `false` in `edge.json`. `egress.json` and the mode stay as they are. A guard that isn't
installed stays so, and a newer one stays too. So does one whose units use an `egress.json` that isn't next to
the binary: update that with `install`. To update by hand, copy the new binary to the gateway and run
it. An older version than the installed one is refused. This works without the edge:

```sh
./picket-unifi-guard update
```

Use this instead of `install`, which replaces the guard at once and has no way back. It takes up to about
ten minutes; the update goes on if you end the command.

- **The guard installed before judges the new one**, in `picket-unifi-guard-update.service`. It goes back
  within about ten minutes if something is wrong that wasn't before: a unit of the guard, `check`, the LAN's
  addresses, traffic that gets out, or Picket's own traffic that is blocked. To find that out it also
  connects to `check.probe_targets` as Picket's user.
- **The next restart of the gateway is part of the trial.** The guard never restarts it. In that boot the rules
  of the guard from before are loaded first, then the new guard starts. If it doesn't work, or if the gateway
  is restarted again within about ten minutes, the guard from before is back. If the traffic can't be tested in that
  boot, as without an Internet connection, the trial goes on until the first `check` that passes with a result of
  its self-test, or finds a leak, or until the restart after it. (A guard before 1.0.6 that judges the new one
  accepts it untested after five minutes.) Meanwhile the new guard works as usual, and a further update can come.
- **The gateway's own traffic stays blocked throughout.** The rules are only ever replaced, never removed. If
  the new guard's rules are themselves wrong, the ones from before are back within seconds.
- **To see how it went:** `picket-unifi-guard status`, `guard-update.json` next to `egress.json`, or
  `journalctl -u picket-unifi-guard-update`. Core shows an alert if the guard stays older than the edge.
- **A version that failed** isn't tried again by itself. Run its `update` by hand for that, or wait for the
  next release.
- **While the guard has its basic rules only** it isn't updated. Go back to the full guard first, as above.
- **If you go back to an older version** with its `install`, it stays, and Core shows an alert.
- **If the guard from before can't read a later `egress.json`** when it comes back, the last one it could read is
  back too, with the current `mode`. Yours is kept as `egress.json.newer`.
- **What was already wrong before** isn't held against the new guard. If `check` failed before, a new cause for
  that isn't noticed.
- **If `egress.json` or `unifi-state.json` is gone** when the guard from before comes back, its copy is back too. An
  update never makes a new `egress.json`.
- **If you switch the guard off** during an update ([how](#pickets-local-dns-recovery)), it stays off, and the guard
  from before is installed. Once it is on again, Picket offers the update again.
- `install` by hand ends a trial that waits for the restart, and a later update goes back to that guard. While `picket-unifi-guard-update.service` runs,
  wait for it first.

The files of an open trial are in `guard-update/` next to `egress.json`. Don't delete them: they are the way back.
[Decision 0360](../../docs/decisions/0360-the-gateways-own-guard-updates-itself.md) has the reasons.

## Building

Host tests and lint:

```sh
cargo fmt --all --check
cargo clippy -p picket-unifi-guard --all-targets --locked -- -D warnings
cargo test -p picket-unifi-guard --locked
```

Cross-compile for UniFi OS `aarch64` gateways (Debian 13) and AP-mode devices (Debian 11 / glibc 2.31):

```sh
cargo zigbuild -p picket-unifi-guard --release --locked --target aarch64-unknown-linux-gnu.2.31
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
`unifi-core.service.d/picket-unifi-guard-files.conf` drop-in into `/etc/systemd/system/`, enables
`picket-unifi-guard.service`, `picket-unifi-guard-files.service`, `picket-unifi-guard-check.timer`,
and `picket-unifi-guard-watch.service`, and runs `systemctl try-restart picket-unifi-guard-watch.service`.
To move an installed guard to another version, use [`update`](#updates) instead.
On a fresh install before provisioning, `try-restart` leaves `watch` stopped; when re-running
`install` on an already-active gateway, it refreshes `watch` onto the new binary immediately
(which performs a startup reconcile against the controller). The oneshot guard and files services,
check timer, and `unifi-core.service` are not restarted automatically during `install`.

1. Store a local UniFi admin API key. `provision-unifi`, `unprovision-unifi`, `watch` and
   `check --repair` use it, so keep it on the gateway:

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

   On a gateway with more than one WAN, even with only one plugged in, also list each WAN's kernel
   interface in the top-level `wan_interfaces`, such as `["eth4", "eth6"]`. With Layer 2 enabled,
   `provision-unifi` and `check` can otherwise fail, because they cannot tell which interfaces are
   the WANs. Leave out a WAN that has no port in UniFi: it has no interface.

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
   systemctl restart picket-unifi-guard.service picket-unifi-guard-files.service
   /data/picket-unifi-guard/picket-unifi-guard provision-unifi --dry-run
   /data/picket-unifi-guard/picket-unifi-guard provision-unifi
   systemctl start picket-unifi-guard-check.timer picket-unifi-guard-watch.service
   ```

   If UniFi refuses a rule, `provision-unifi` stops there. The allow rules come first, so that the block never
   stands without one of them: an `extra_allow` may be the tunnel you are connected through. Earlier rules stay
   in force, and `check` fails until a run finishes.

4. Verify active chains, routes, and run the non-Picket outbound leak self-test:

   ```sh
   /data/picket-unifi-guard/picket-unifi-guard status
   /data/picket-unifi-guard/picket-unifi-guard check
   ```

   The self-test tries to reach an outside address and must be blocked. Without a route there it has no result:

   - **The gateway has no Internet connection**, which means no default route in any routing table, for IPv4 or
     IPv6, except through a port without a link: `check` passes with a note, however long that lasts. Nothing can
     leak then, and the rules are checked all the same. A VPN client's default route counts as a connection.
   - **The gateway has a connection:** `check` passes with a warning at first. After 30 minutes without a result it
     fails, as nobody has seen for that long that the guard works.
   - **The last result was a leak:** it fails in both cases, until a result shows that the leak is over. It also
     fails if `check.status_file` is empty, as the guard then can't remember the last result.

5. Reload atomically after editing `/data/picket-unifi-guard/egress.json`:

   ```sh
   systemctl reload picket-unifi-guard.service picket-unifi-guard-files.service
   ```

   If disabling `backstop.enabled`, run `provision-unifi` first to delete the UniFi SNAT rules, then
   reload `picket-unifi-guard.service` (until the UniFi SNAT rules are gone, `apply` keeps
   `PICKET-EGRESS-NAT` active so Picket is never blackholed). `provision-unifi` fails if a rule it
   does not track is left; delete that rule, then run it again.

## Picket's local DNS recovery

`/data/picket/bin/current/picket-edge-helper dns-bypass on`, the local recovery when the edge is down
(`docs/unifi-dns-redirection.md`), does not restore DNS through the gateway while this guard
enforces Layer 1 or has Layer 2 provisioned. Queries to the gateway reach UniFi's own resolver, and
the guard blocks what it forwards: Layer 1 drops it in `*raw OUTPUT` (in enforce mode; monitor mode
only logs), and Layer 2's SNAT exemption covers only Picket's user and DHCP, whatever Layer 1's
mode. The guard keeps no exception for it, since a
gateway resolver forwarding to any upstream is the egress it exists to block; `dns-bypass on`
warns when it finds the guard's hooks. Until the edge is back, give clients an outside resolver
(the network's DHCP DNS server), or lift the guard. Stop its timer, check and watch service
first, or `check --repair` puts it back within 10 minutes. `unprovision-unifi` needs the UniFi
controller and the API key, and `remove` refuses while the Layer 2 SNAT rules are still in the
firewall or recorded in `unifi-state.json`: with the controller down, only a guard
without Layer 2 provisioned can be lifted. Disable
its units once `remove` succeeds, or a reboot puts the guard back at boot; disabling them while
UniFi still holds the SNAT rules would drop Picket's exemption at the next boot.

```sh
# Only there during an update: it would put the rules back. Otherwise this says "not loaded".
systemctl stop picket-unifi-guard-update.service
systemctl stop picket-unifi-guard-check.timer picket-unifi-guard-check.service picket-unifi-guard-watch.service
/data/picket-unifi-guard/picket-unifi-guard unprovision-unifi
/data/picket-unifi-guard/picket-unifi-guard remove &&
  systemctl disable --now picket-unifi-guard.service picket-unifi-guard-check.timer picket-unifi-guard-watch.service
```

Once the edge is back (and `dns-bypass off`), enable the units again and provision the guard as in
steps 3 and 4 of Installing on a UniFi OS Gateway; step 3 also starts the timer and watch service.

```sh
systemctl enable picket-unifi-guard.service picket-unifi-guard-check.timer picket-unifi-guard-watch.service
```

If you stopped an update, the next restart of the gateway finishes it, or ends it if the guard is still switched
off then.

## Rollback / Removal

Use `uninstall` (not plain `remove`) to disable the periodic timer and files service, remove the
`unifi-core.service.d/picket-unifi-guard-files.conf` drop-in and all managed UniFi OS integration
files, and stop any in-flight `check --repair` run; plain `remove` only clears active iptables
chains and currently installed integration files until the next 10-minute timer tick or `unifi-core`
restart re-applies them (use `remove-files` to clear only the integration files without touching the
firewall; `/data/picket-unifi-guard/uidb.json` is preserved under the guard data directory). Stop
the check timer first so it cannot re-provision Layer 2 SNAT between `unprovision-unifi` and
`uninstall`:

```sh
systemctl stop picket-unifi-guard-update.service  # only there during an update
systemctl stop picket-unifi-guard-check.timer picket-unifi-guard-check.service picket-unifi-guard-watch.service
/data/picket-unifi-guard/picket-unifi-guard unprovision-unifi --restore-ntp
/data/picket-unifi-guard/picket-unifi-guard uninstall
```

`unprovision-unifi` gives a WAN back its earlier SLA, and with `--restore-ntp` UniFi its earlier NTP setting, only
while the guard's own is still set. Whatever an administrator chose since stays.

If a unit cannot be stopped or disabled, `uninstall` reports it, keeps that unit's file and ledger
entry, and still removes the other units and the integration files. The iptables chains stay as long
as the guard service does. The guard service also stays while the check timer or service may still
run: such a check can provision Layer 2 again, and at the next boot only the guard service exempts
Picket from its SNAT rules. To finish, stop the units named in the error, then run `uninstall` again:
it retries the units it kept and removes whatever was put back. On a gateway, if the timer or the
check service was kept, repeat all three commands above instead: a check may have run in the meantime
and changed the UniFi SNAT, WAN SLA and NTP settings again. `systemctl stop` may report units that are
already gone; that is harmless.

`uninstall` does not turn Bluetooth back on: the block also stops services, `rfkill` switches,
remoteprocs and modules, and its udev rules turn USB devices off without a record of which. With
`bluetooth_block` enabled (the default), reboot the device after `uninstall` to get Bluetooth back.

`uninstall` changes nothing in UniFi. If the WAN SLA, the NTP servers or anything else that the guard
set up there is still recorded, it says so and names the command that takes it back.

`uninstall` keeps `/data/picket-unifi-guard`, including the configuration and `unifi-api-key`. For a
full removal, finish with these steps once `uninstall` has succeeded:

1. Delete the directory: `rm -rf /data/picket-unifi-guard`.
2. Revoke the API key in UniFi, unless something else uses it.
