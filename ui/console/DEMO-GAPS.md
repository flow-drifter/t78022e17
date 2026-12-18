# What is still missing from the new Picket demo?

18 December 2026 · [Detailed page comparison](DEMO-REVIEW.md) · [Run the console](README.md)

Links in the tables open the old demo on localhost. This pass checked the old route registry, nested editors, dialogs, tests and demo data against the new console. It covers what a person can see and do. Live service integration is a separate question.

## 1. Agreed removals and simplifications

| Old location | Decision |
| --- | --- |
| [Queries](http://localhost:5173/queries) and [Alerts](http://localhost:5173/alerts) | Skip separate gateway, IP and bundle filters and explicit text matching modes. Keep individual alert actions and omit bulk resolve and delete. |
| [Gateway](http://localhost:5173/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901) | Keep automatic edge updates. Leave installation instructions in the repository and manual updates to the edge CLI. |
| [Profile trial](http://localhost:5173/profiles/default/trials/block-social-trial) | Show counts and Enforce or Stop in Profile Overview. Use Queries to page through the matching requests, devices and rules. |
| [Alerts](http://localhost:5173/alerts) | Alert search already includes the alert kind. Omit a separate kind filter. |
| [Account](http://localhost:5173/settings/password) and [Queries](http://localhost:5173/queries) | Keep unsaved-change prompts. Omit recovery across expired sessions or disconnects and comparisons of configuration versions. |
| [History](http://localhost:5173/history) and [profile history](http://localhost:5173/profiles/default/history) | Omit the configuration change log and its retention setting. Keep alert events and query traces. |
| [DNSSEC audit](http://localhost:5173/dnssec) and [Safety checks](http://localhost:5173/safety-checks) | Omit both standalone results pages. Use Alerts for problems and Queries for the latest DNSSEC check. Replace per-feed exceptions with category defaults in Settings. Check eligible unused feeds and exempt allow-only use. |
| [Client access](http://localhost:5173/client-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d918) and [temporary allows](http://localhost:5173/profiles/default/settings/allows) | Show active grants on clients. Drop the ended list, separate address switch, configurable maximum duration and per-device quotas. One switch covers names and addresses for up to 72 hours. |
| [Check a name](http://localhost:5173/check?name=telemetry.badcdn.example&profile=kids) | Keep a saved-profile result and reason, plus a bundle-only match check. Leave out the full simulator with device context, draft comparisons, custom query types, simulated responses and live lookups. |
| [Profile lookup settings](http://localhost:5173/profiles/default/settings/lookups) and [DNS rules](http://localhost:5173/lookup-providers/q9/settings) | Set scope and individual timeouts on the provider. Profiles choose providers and order. Hide rule IDs and omit the manual DNS score. Use system defaults for the combined lookup wait, recheck scheduling and verdict publication. |
| [Browser lists](http://localhost:5173/profiles/default/settings/browser) and [bundles](http://localhost:5173/bundles/block-common) | Keep Core’s default DNS recheck interval. Track build efficiency separately in [#934](https://github.com/flow-drifter/t78022e17/issues/934). Drop the browser opt-in. Show eligible subscriptions in Browser integration and Suricata URLs in IDS integration. Omit bundle descriptions, source revision pairs and the per-gateway delivery list. |
| [UniFi controller](http://localhost:5173/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901/unifi) | Configure the URL, key and certificate through a UniFi secret. Use system refresh and expiry defaults and omit the wall of successful capability checks. |
| [Overview](http://localhost:5173/), [System status](http://localhost:5173/system) and [Queries](http://localhost:5173/queries) | Keep a short dashboard and status summary. Use hover or keyboard inspection for exact figures. Omit separate chart tables. Some underlying measurements are still missing elsewhere, listed below. |
| [Preset catalogue](http://localhost:5173/feed-providers?presets=all) | Keep preset dropdowns in the editors. Omit the separate catalogue. |
| [Editors](http://localhost:5173/new/feed) and [password](http://localhost:5173/settings/password) | Hide internal IDs and support lookup by ID. Keep the editable profile DNS name and necessary external identifiers. Remove the demo password minimum. |

**Implemented in the demo.** Four [profile firewall settings](http://localhost:5173/profiles/default/settings/firewall) now appear under [Networks](http://localhost:5173/networks) → Settings → Advanced when the firewall is active. Set one grace period after DNS expiry under Manage → Settings → Destination firewall. The acknowledgement timeout stays on the gateway. Production still needs a network policy model and enforcement changes.

[Queries](http://localhost:5173/queries) now keeps the search, filters, exact range, zoom and selection in the address bar. [Traffic alerts](http://localhost:5173/alerts/108) with stored evidence have a separate tab with a copy count, paging, JSON download and a current list check. Export evidence includes each available original DNS response as Base64 in the JSON file.

### Generated Suricata archives

Connect the per-bundle switch and archive URL to [#940](https://github.com/flow-drifter/t78022e17/issues/940) when it lands. Verify the API setting, build readiness, reported omissions and download URL for Block and Allow bundles with no Suricata source. Keep the original signatures URL independent. The offline demo simulates these URLs without generating files.

### Original Suricata signatures

The demo offers Replace, Aggregate and Ignore for downloaded Suricata signatures, separately from extracted DNS and IP rules. Manual lists retain their originals. Core currently supports modes for DNS, IP and browser entries. Add a signature mode and apply the selected expiry when generating bundle downloads. Test mixed Block bundles and IDS-only bundles, including cases where all signature sources are ignored.

### Lookup provider backoff

Keep local request safeguards at system defaults. The provider editor only needs verdict lifetimes, timeouts and failure behaviour. Production already backs off on HTTP 429 and pauses after repeated transport failures. Extend that behaviour to repeated access refusals, including HTTP 403 and DNS REFUSED when no configured verdict rule matches. Pause requests, probe for recovery and resume after success. Do not classify intentional domain blocks as throttling. Test that repeated refusals pause the provider and that an explicit block verdict never triggers that pause.

### UniFi rule ownership

The demo shows the proposed description in the resolved Guest Wi-Fi repair alert. The following changes still need to be implemented in Edge, Guard and Core.

- Reserve `PicketEdge:` for Edge and `PicketGuard:` for Guard. Each component reconciles only its own resources on its authorised controller and site. Leave unprefixed rules and the other component’s rules untouched.
- Give DNS redirects predictable descriptions such as `PicketEdge:DNS:Guest Wi-Fi:IPv4`. Remove the random marker from UniFi descriptions. Use the actual UniFi network ID and address family to identify the intended redirect even after a rename or when two networks share a name.
- After an interrupted create, read back the current rules before retrying. Match the reserved prefix, network ID, family, TCP and UDP port 53, enabled state and translation target. Recover the ID of a matching rule. Verify one working redirect before removing duplicates.
- Remove obsolete prefixed resources only after confirming the controller generation, write authority and complete desired state. A missing gateway, an unavailable target or an incomplete inventory cannot establish that a rule is obsolete. Verify removals by reading back the controller state.
- Keep successful routine cleanup silent. Report failed cleanup as an operational alert. Check whether UniFi DNS firewall policies covered the missing redirect. Auto-resolve the operational notice only when continued protection is verified. Keep confirmed or possible exposure open as a security warning until manual review, even after a successful repair. Distinguish verified exposure times from detection times and unknown traffic from observed requests. Keep these alerts reachable when the network has disappeared.
- Test an interrupted create, duplicate rules, a renamed network, overlapping names, incomplete state, controller replacement and externally edited rules with and without their reserved prefix.

## 2. Missing or partial, with no decision to drop them

The last column is a recommendation. Each row describes the gap remaining after accounting for features that moved.

| Old location | What is missing | Recommendation |
| --- | --- | --- |
| [Networks](http://localhost:5173/networks/e-home/17ead656-8770-4e69-9b67-0a8b415df2e7) | The demo shows pending assignments on existing networks. Missing assignments and failed cleanup after a network disappears need separate handling. | Keep recovery possible even when the inventory row is gone. |
| [Query details](http://localhost:5173/queries) and [traffic alert](http://localhost:5173/alerts/108) | The demo already shows the recorded profile, response and answer. | Consider showing how the profile was assigned and the returned records where captured. Keep current checks separate. |
| [Saved changes](http://localhost:5173/profiles/default/settings) and [gateway operations](http://localhost:5173/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901/history) | Inline validation and an example of a later activation failure are in the demo. Verify conflicts and alert resolution with Core. | Confirm when Core accepts the save. Keep validation errors inline. Report later application failures through Alerts. |
| [Clients](http://localhost:5173/client-devices) and [profiles](http://localhost:5173/profiles/default) | Most blocked names, actual profile use versus assignment, stale inventory, queued writes and delayed or refused grants. Most requested names already appear. | Add exceptions and a short usage breakdown to Activity. |
| [Gateway traffic](http://localhost:5173/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901/traffic), [access](http://localhost:5173/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901/access) and [enrolment](http://localhost:5173/new/edge) | Software and machine details, gateway DNS endpoints, first contact and Core fingerprint during setup. | Keep the two traffic scopes in Activity. Put cache, firewall capacity and log backlog under details. |
| [Feed rules](http://localhost:5173/feeds/hagezi-pro/settings/rules), [update gates](http://localhost:5173/feeds/hagezi-pro/settings/gates) and [a run](http://localhost:5173/feeds/hagezi-pro/updates?update=12) | Older run history and the full list of ignored lines. Thresholds, rule handling and sample failure details are in the demo. | Keep the latest failure and held run visible. Fetch more history only on demand. |
| [Feed entries](http://localhost:5173/feeds/hagezi-pro/entries), [manual file](http://localhost:5173/feeds/kids-social/file) and [unused feeds](http://localhost:5173/feeds?show=unused) | First seen, source line, entry action and Allow shortcut. | Keep the Comment switch in Records. Show additional metadata when inspecting one record. |
| [Feed provider file rules](http://localhost:5173/feed-providers/hagezi/settings/files) and [advanced scheduling](http://localhost:5173/feed-providers/hagezi/advanced) | The demo simulates file detection for mixed repositories. Core still needs to detect formats and report unresolved files. Pattern changes also need an impact check. | Preview affected feeds. Keep schedule replay optional until needed. |
| [Lookup limits](http://localhost:5173/lookup-providers/q9/settings/limits), [verdicts](http://localhost:5173/lookup-providers/q9/settings/verdicts) and [rechecks](http://localhost:5173/lookup-providers/q9/settings/rechecks) | Error and cache health. | Keep verdict lifetimes and failure handling on providers. Use system defaults for local request limits and automatic backoff. |
| [Upstreams](http://localhost:5173/upstreams) and [groups](http://localhost:5173/upstream-groups/cloudflare) | Operator and block-page interpretation. The demo now shows endpoint samples, failover ordering and inherited connection details. | Use measured health in production and preserve the preset’s fixed order. |
| [Presets](http://localhost:5173/feed-providers?presets=all), [overrides](http://localhost:5173/profiles/default/settings) and [dependency pickers](http://localhost:5173/new/forward-zone) | The demo reuses create forms in dependency selectors. Verify selection and cancellation with Core. | Use shared preset and picker controls across editors. |
| [Safety findings](http://localhost:5173/bundles/block-common/findings) and [DNSSEC incident](http://localhost:5173/alerts/109) | Last successful check, skipped or truncated checks, full matches and affected clients and gateways for a specific failure. | Add context to existing alerts or relevant objects. Leave the removed pages out. |
| [Overview](http://localhost:5173/) and [background queues](http://localhost:5173/system/queues?record=light) | Pending work without alerts, cache hit rate, transport, latency, upstream errors and retries, top names, and job age, delays, retries and drops. SQS configuration covers a different queue. | Put investigation metrics in Queries or Upstreams. Link an unhealthy job summary to details. |
| [Access](http://localhost:5173/settings/web), [trust stores](http://localhost:5173/trust-stores) and [LAN CA](http://localhost:5173/lan-ca) | Bind addresses, ports, HTTPS setup, hostnames, public download URL, encrypted DNS listeners and recovery instructions when access changes. | Put listeners under Administration and show affected names and a reconnect path before saving. |
| [Retention](http://localhost:5173/settings/retention), [alerts](http://localhost:5173/settings/alerts), [audits](http://localhost:5173/settings/dnssec) and [downloads](http://localhost:5173/settings/feeds) | Short-term storage defaults to three days and long-term storage to 60 days in the demo. Core currently keeps alerts until deletion. | Review expiring resolved alerts from resolution time while preserving open alerts and data still in use. Alert delays, audit repeat interval, independent DNS cross-check and Core resolver remain separate decisions. |
| [Shell](http://localhost:5173/), [account](http://localhost:5173/settings/password) and [Diagnostics](http://localhost:5173/system/diagnostics) | System theme, connection interruption and missing-log notices. | Global search now opens individual settings with a chooser for eligible objects. Identify incomplete logs when affected. |

**Trust stores.** Overview shows each custom certificate’s name and expiry. Settings validates PEM and parses each certificate before saving. Keep expiry notifications in Alerts.

**Scope.** New administration, diagnostics, proxy and SQS editors, LAN CA, browser downloads, backup guidance, feed browsing, profile duplication and provider tests already exist. Both demos simulate operations. The old demo explicitly refuses a real [instance backup](http://localhost:5173/settings/export). The new sample JSON cannot restore an instance either. Live controller writes, Picket Guard reporting and real DNS enforcement belong to the integration work package.
