# What is still missing from the new Picket demo?

This is a historical demo comparison. For live replacements, agreed retirements,
verification evidence and remaining checks, see [Live console parity](LIVE-PARITY.md).

19 December 2026 · [Detailed page comparison](DEMO-REVIEW.md) · [Run the console](README.md)

Links in the tables refer to the previous demo at revision `ed73878d`. This pass checked the old route registry, nested editors, dialogs, tests and demo data against the new console. It covers what a person can see and do. Live service integration is a separate question.

## 1. Agreed removals and simplifications

| Old location | Decision |
| --- | --- |
| [Queries](http://localhost:5173/queries) and [Alerts](http://localhost:5173/alerts) | Skip separate gateway, IP and bundle filters and explicit text matching modes. Keep individual alert actions and omit bulk resolve and delete. |
| [Gateway](http://localhost:5173/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901) | Keep automatic edge updates. Leave installation instructions in the repository and manual updates to the edge CLI. |
| [Profile trial](http://localhost:5173/profiles/default/trials/block-social-trial) | Show counts and Enforce or Stop in Profile Overview. Use Queries to page through the matching requests, devices and rules. |
| [Alerts](http://localhost:5173/alerts) | Alert search already includes the alert kind. Omit a separate kind filter. Use Core defaults for evidence per alert (1,000 records), shared evidence storage (128 MiB) and history-based stale-feed detection. |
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

Connect the per-bundle switch and archive URL to [#940](https://github.com/flow-drifter/t78022e17/issues/940) on main. Verify the API setting, build readiness, reported omissions and download URL for Block and Allow bundles with no Suricata source. Keep the original signatures URL independent. The offline demo simulates these URLs without generating files.

### Original Suricata signatures

The demo offers Replace, Aggregate and Ignore for downloaded Suricata signatures, separately from extracted DNS and IP rules. Manual lists retain their originals. Core currently supports modes for DNS, IP and browser entries. Add a signature mode and apply the selected expiry when generating bundle downloads. Test mixed Block bundles and IDS-only bundles, including cases where all signature sources are ignored.

### Lookup provider backoff

Keep local request safeguards at system defaults. The provider editor only needs verdict lifetimes, timeouts and failure behaviour. Production already backs off on HTTP 429 and pauses after repeated transport failures. Extend that behaviour to repeated access refusals, including HTTP 403 and DNS REFUSED when no configured verdict rule matches. Pause requests, probe for recovery and resume after success. Do not classify intentional domain blocks as throttling. Test that repeated refusals pause the provider and that an explicit block verdict never triggers that pause.

### UniFi rule ownership

The demo shows the proposed description in the resolved Guest Wi-Fi repair alert. The following changes still need to be implemented in Edge, Guard and Core.

- Treat UniFi as the source of truth for networks. A fresh, complete inventory from the same authorised controller and site confirming deletion retires the network’s saved DNS and firewall settings, network assignments and pending writes. Preserve shared profiles, independent client assignments and recorded history. Keep enough information to retry cleanup and alert on failure. A new network with the same name or VLAN must not inherit deleted settings.
- Reserve `PicketEdge:` for Edge and `PicketGuard:` for Guard. Each component reconciles only its own resources on its authorised controller and site. Leave unprefixed rules and the other component’s rules untouched.
- Give DNS redirects predictable descriptions such as `PicketEdge:DNS:Guest Wi-Fi:IPv4`. Remove the random marker from UniFi descriptions. Use the actual UniFi network ID and address family to identify the intended redirect even after a rename or when two networks share a name.
- After an interrupted create, read back the current rules before retrying. Match the reserved prefix, network ID, family, TCP and UDP port 53, enabled state and translation target. Recover the ID of a matching rule. Verify one working redirect before removing duplicates.
- Remove obsolete prefixed resources only after confirming the controller generation, write authority and complete desired state. A missing gateway, an unavailable target or an incomplete inventory cannot establish that a rule is obsolete. Verify removals by reading back the controller state.
- Keep successful routine cleanup silent. Report failed cleanup as an operational alert. Check whether UniFi DNS firewall policies covered the missing redirect. Auto-resolve the operational notice only when continued protection is verified. Keep confirmed or possible exposure open as a security warning until manual review, even after a successful repair. Distinguish verified exposure times from detection times and unknown traffic from observed requests. Keep these alerts reachable when the network has disappeared.
- Test an interrupted create, duplicate rules, a renamed network, overlapping names, incomplete state, controller replacement and externally edited rules with and without their reserved prefix.

## 2. Remaining differences against main

Review against main at `bef3b0f5`. The following gaps affect what an administrator can do or infer from the offline console.

| Area | What remains |
| --- | --- |
| Trials | Connect the demo’s feed action, observation start and profile controls to Core’s atomic start, stop, keep and promote operations. Check profile and bundle revisions. Use `trial_profile` for the generated bundle badge and ownership, and preserve the 64-trial limit. |
| Trial logging | Edge currently filters requests before Core can check them. Evaluate active trials independently of normal logging. Keep one copy of each matching request with its trial IDs, even with logging off. Preserve ordinary logging for everything else. Stop extra collection when the trial ends and expire matches under short-term retention. The demo simulates this with replayed requests. |
| Bundle freshness | Connect Rebuild pending to Core’s `behind_feeds` and use the build match from Explain for Check a name. The demo compares accepted feed runs with the last build. |
| Firewall delays | Connect the demo’s single operational alert to Core’s `edge_fw_ack_late` updates and recovery after five minutes of healthy reports. Use incident-specific recovery steps when available. |
| Evidence | The demo distinguishes retained copies from total occurrences. Have Core export a point-in-time snapshot of all retained copies, including full captured packets and a UTC export timestamp. Later arrivals belong to the next export. Only report an error when the snapshot cannot be downloaded. |
| Browser integration | The demo warns once above available extension downloads on HTTP. Verify the same placement with Core’s live packages. |
| Account | Core’s 12-character minimum has been removed: non-empty new passwords up to 1,024 UTF-8 bytes without Unicode control characters are accepted across Core, OpenAPI, the live console, and the demo, with first login, expiry, throttling, per-account theme, and failed sign-out wired to Core. |

### Placement and integration by area

These rows include completed examples and the production checks that remain.

| Old location | What is missing | Recommendation |
| --- | --- | --- |
| [Query details](http://localhost:5173/queries) and [traffic alert](http://localhost:5173/alerts/108) | The demo shows how the recorded profile was assigned and the short answer. | Export captured DNS records and wire bytes in the evidence JSON. Keep current checks separate. |
| [Saved changes](http://localhost:5173/profiles/default/settings) and [gateway operations](http://localhost:5173/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901/history) | Inline validation and an example of a later activation failure are in the demo. Verify conflicts and alert resolution with Core. | Confirm when Core accepts the save. Keep validation errors inline. Report later application failures through Alerts. |
| [Clients](http://localhost:5173/client-devices) and [profiles](http://localhost:5173/profiles/default) | The demo shows requested and blocked domains, profiles used in recorded queries and a notice for stale inventory. Build VM shows a pending assignment. Guest laptop and Test VM show delayed and refused grants separately from active ones. | Show exceptions only on affected devices. |
| [Gateway traffic](http://localhost:5173/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901/traffic), [access](http://localhost:5173/unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d901/access) and [enrolment](http://localhost:5173/new/edge) | The demo shows Edge and Guard versions, the Core address and fingerprint until first contact, and a separate Performance tab. Browser integration shows the default DoH address. Profiles retain named DoH and DoT addresses. | Keep both traffic scopes and Edge listener defaults. Send operational problems to Alerts. Omit detailed machine information. |
| [Feed rules](http://localhost:5173/feeds/hagezi-pro/settings/rules), [update gates](http://localhost:5173/feeds/hagezi-pro/settings/gates) and [a run](http://localhost:5173/feeds/hagezi-pro/updates?update=12) | The demo shows the last ten available updates. Verify actual update history and rejected lines against Core. | Keep the latest failure and held run visible. Fetch more history only on demand. |
| [Feed entries](http://localhost:5173/feeds/hagezi-pro/entries), [manual file](http://localhost:5173/feeds/kids-social/file) and [unused feeds](http://localhost:5173/feeds?show=unused) | Rule info buttons show source, type and first seen where available. The popover explains scope and retained records. Eligible block rules use the same permanent allow confirmation as Queries. | Keep comments and pencil editing. Omit the source line number. |
| [Feed provider file rules](http://localhost:5173/feed-providers/hagezi/settings/files) and [advanced scheduling](http://localhost:5173/feed-providers/hagezi/advanced) | Core still needs format detection and a way to preserve existing feeds when file patterns change. | Skip the pattern preview. The demo applies patterns to future files and leaves removal to Files. |
| [Lookup limits](http://localhost:5173/lookup-providers/q9/settings/limits), [verdicts](http://localhost:5173/lookup-providers/q9/settings/verdicts) and [rechecks](http://localhost:5173/lookup-providers/q9/settings/rechecks) | Lookup activity shows errors, cache hit rate and a temporary pause on Core. | Keep verdict lifetimes and failure handling on providers. Use system defaults for local request limits and automatic backoff. |
| [Upstreams](http://localhost:5173/upstreams) and [groups](http://localhost:5173/upstream-groups/cloudflare) | Presets supply the DNS provider. Custom upstreams offer preset names, names in use and a new-name action. Remove unused custom names from suggestions automatically. Core detects block pages automatically. Omit the Block-page IPs field. The demo shows simulated routes by sender, endpoint samples, failover ordering and inherited connection details. | Use Cloudflare Security in all three preset selectors. Have Core and Edge skip confirmed missing routes and report path-specific health. For proxied groups check the next hop. Preserve the preset’s fixed order. |
| [Presets](http://localhost:5173/feed-providers?presets=all), [overrides](http://localhost:5173/profiles/default/settings) and [dependency pickers](http://localhost:5173/new/forward-zone) | The demo reuses create forms in dependency selectors. Verify selection and cancellation with Core. | Use shared preset and picker controls across editors. |
| [Safety findings](http://localhost:5173/bundles/block-common/findings) and [DNSSEC incident](http://localhost:5173/alerts/109) | The demo includes an incomplete check in Alerts. Connect skipped checks and affected resources to Core. | Keep investigation details in Alerts. Omit a separate safety report and configuration versions. |
| [Overview](http://localhost:5173/) and [background queues](http://localhost:5173/system/queues?record=light) | System status shows current waiting jobs, free disk space and 24-hour charts for queues, CPU, memory and disk use. Each gateway has its own cache hit rate and DNS latency charts. | Alert when intervention is needed. Omit individual retries and job timings. |
| [Access](http://localhost:5173/settings/web), [trust stores](http://localhost:5173/trust-stores) and [LAN CA](http://localhost:5173/lan-ca) | Administration includes Core ports and a reconnect notice for an administration port change. HTTPS, hostnames and encrypted DNS are included. Download links use the Core hostname and downloads port. Omit the separate public URL override. | Keep Edge ports and bind addresses at their defaults. |
| [Retention](http://localhost:5173/settings/retention), [alerts](http://localhost:5173/settings/alerts), [audits](http://localhost:5173/settings/dnssec) and [downloads](http://localhost:5173/settings/feeds) | Short-term storage defaults to three days and long-term storage to 60 days in the demo. Core currently keeps alerts until deletion. | Review expiring resolved alerts from resolution time while preserving open alerts and data still in use. Use Core defaults for alert delays. The global DNSSEC audit repeat interval defaults to 24h. Independent checks default to off. Core defaults to system DNS. Offer encrypted groups and check independence against all forwarding paths. When a forwarding edit creates provider overlap, accept the edit, pause independent checks and open one operational warning. Resume checks and clear the alert automatically when the overlap ends. Core still needs to implement this. |
| [Shell](http://localhost:5173/), [account](http://localhost:5173/settings/password) and [Diagnostics](http://localhost:5173/system/diagnostics) | The demo distinguishes gaps from empty searches. The theme menu offers Light, Dark and Auto. Auto follows browser changes. Core still needs to save preference overrides per account. | Global search now opens individual settings with a chooser for eligible objects. Explain when older logs have expired. |

**Trust stores.** Overview shows each custom certificate’s name and expiry. Settings validates PEM and parses each certificate before saving. Keep expiry notifications in Alerts.

**Scope.** New administration, diagnostics, proxy and SQS editors, LAN CA, browser downloads, backup guidance, feed browsing, profile duplication and provider tests already exist. Both demos simulate operations. The old demo explicitly refuses a real [instance backup](http://localhost:5173/settings/export). The new sample JSON cannot restore an instance either. Live controller writes, Picket Guard reporting and real DNS enforcement belong to the integration work package.


### Integration checks for the offline examples

- Keep Networks → Settings scoped to one network on one gateway. Affected devices previews that assignment only. Bulk edits and multi-gateway previews are out of scope. Use the gateway’s preview token in place of `read_id` and refresh a stale preview before saving.

- Use the published Suricata archive’s actual omission and narrowing counts. Hide the notice for full coverage. The example belongs to the first Common blocks archive only.
- Show a failed redirect cleanup on the affected gateway even after the network disappears. Keep the last confirmed client assignment until the gateway acknowledges a change. Obtain pending and refused grant states from the gateway.
- Use provider pause and retry times per sender. Keep cached responses and failed requests separate. Only count recorded cache decisions in the hit rate.
- For independent checks, validate provider identity, IP, registrable TLS domain and proxy reachability in Core on every affected configuration change. Honour the selected DNS group without a system fallback.
- Use Core’s parsed rule effect and retention metadata. The demo offers a shortcut only on known, active domain-suffix block rules. Confirm the exact exception and profile scope before saving.
