# Live console parity audit

**Open under #1006 and #932. Release restrictions remain in force.** Compared
`471eb4370319457de74721f588f1333dad999d33` (before #1009) and the earlier
`6811b958` audit with `2beab71fa77c4295199d7bfbbbd0dde81af14449` on 20 December 2026.
The 11 groups #1326–#1336 are closed. Closure of their 155 items does not
prove live deployment.

## Former screens

The 53 literal `page()` calls in the baseline route modules comprise 47
replacements, the shared device destination restored in #1261, and five
consolidations or retirements (trial detail, Check, DNSSEC, safety and history).
These are feature mappings. The live console uses paths and the offline file uses
hashes. The live console replaces the addresses of 1.0.5 with today's; older
bookmarks are not guaranteed to work.

| Previous routes | Live destination and scope | Evidence in ui/src/live or scope decision |
| --- | --- | --- |
| `/`, `/system`, `/system/queues` | Overview and System status (`/status`) show traffic, attention including work without alerts, jobs and queues. The detailed retries dashboard is retired. | #1330, telemetry.test.tsx |
| `/system/diagnostics` | Diagnostics with Core and Edge scopes, follow, search and export. | #1330, diagnostics-parity.test.tsx |
| `/alerts`, `/alerts/$alertId` | Alerts with individual actions, replay, retained copies, current list checks and snapshot export. | #1332, alert-evidence.test.tsx |
| `/queries`, `/queries/$recordId` | Queries with filters, Follow, lookup traces, timeline export and temporary and permanent rules. | #1331, queries-investigation.test.tsx |
| `/client-devices`, `/client-devices/$id`, `/devices/$id`, `/unifi-devices`, `/unifi-devices/$id` | Client Devices and UniFi Devices. The shared device link resolves known devices across inventories and respects gateway scope. Rows, the UniFi device inspector and saved device context show cached thumbnails (#1388). | #1329, clients-inventory-activity-nav.test.tsx, device-thumbnails.test.tsx, query-inspector-parity.test.tsx |
| `/new/edge`, `/new/edge/$edgeId` | UniFi registration, pending keys and setup details. Deployment tools handle initial installation. | #1328, edges-settings-controller.test.tsx |
| `/networks`, `/networks/$edgeId/$object` | Networks with assignments and firewall controls. Multi-gateway editing and the preview of an assignment are retired. | #1329, networks-edits.test.tsx |
| `/profiles`, `/new/profile`, `/profiles/$profileId` | Profiles with DNS controls, routing, membership, named endpoints, duplication and trials. | #1334, profile-routing-and-warnings.test.tsx |
| `/profiles/$profileId/trials/$bundleId` | Consolidated into profile trial cards and matching Queries. | #1334, profile-trials-and-overview.test.tsx |
| `/check` | Consolidated into saved-profile and bundle name checks. The general simulator, draft comparisons and live lookups are retired. | #1058, profile-safety-and-check.test.tsx |
| `/browser-extension` | Browser integration (`/browser-integration`) has downloads and subscriptions. IDS integration (`/ids-integration`) has the rules files of original Suricata signatures. | #1336, publication-and-filters-parity.test.tsx |
| `/feed-providers`, `/new/feed-provider`, `/feed-providers/$providerId` | Feed providers with presets, triggers, connection edits, check history, discovery, probing and file selection. | #1335, provider-discoveries-and-drafts.test.tsx |
| `/feeds`, `/new/feed`, `/feeds/$feedId` | Feeds with manual files, import and export, update gates, held runs and rejection details. | #1336, feeds-import-and-editor.test.tsx |
| `/bundles`, `/new/bundle`, `/bundles/$bundleId` | Bundles with checks, builds, findings, guardrail detail and version paging. Per-gateway delivery lists and revision comparisons are retired. | #1336, bundles-parity.test.tsx |
| `/dnssec`, `/safety-checks`, `/history` | Three standalone destinations retired. Use Alerts, Queries, bundle findings and Settings. Configuration change history has no replacement page. | DEMO-GAPS §1, alert-findings.test.tsx |
| `/lookup-providers`, `/new/lookup-provider`, `/lookup-providers/$providerId` | Lookup providers, draft resolution, tests, cache flush, effective profile scopes, and charts of the checked queries and of how the calls ended. | #1333, network-lookups.test.tsx, lookup-activity.test.tsx |
| `/upstreams`, `/upstreams/$upstreamId`, `/new/upstream`, `/upstream-groups/$groupId`, `/new/upstream-group` | Upstreams and Groups with presets, draft resolution, health and route checks. | #1333, dns-groups.test.tsx |
| `/forward-zones/$zoneId`, `/new/forward-zone` | Forward zones with creation, editing, deletion and profile assignment. | #1057, zones.test.tsx |
| `/settings`, `/lan-ca` | Settings, Administration, LAN CA and Backup and recovery. Theme is in the header. | #1326, #1327, administration.test.tsx |
| `/plugins` | Manage → System → Plugins. A provider’s form for a plugin comes from the plugin’s own description of its settings. A lookup plugin also shows its process, and profiles ask its providers only after answering. | #2991, #2993, plugins.test.tsx, provider-plugin.test.tsx, lookup-plugin.test.tsx |
| `/proxies`, `/sqs-queues`, `/secrets`, `/trust-stores`, `/trust-stores/$storeId`, `/new/trust-store` | Proxies, SQS queues, Secrets and Trust stores with shared resource creation. | #1326, #1327, #1335, nested-create.test.tsx |

The four baseline `moved()` redirects were `/profiles/$profileId/trial/$bundleId`
to plural trials, `/query-log` to Queries, and both `/upstream-groups` and
`/forward-zones` to Upstreams. Today the last two features have their own
pages again, at these addresses. A list adds a record at `/<list>/new`, and no
new record gets the ID `new`. `console/routing.test.ts` verifies this, the
addresses of 1.0.5, the unknown-tab fallback and prototype keys.

[DEMO-GAPS](DEMO-GAPS.md) and [DEMO-REVIEW](DEMO-REVIEW.md) record the
earlier comparison and agreed cuts. Use their archived instructions for
historical links. The [test inventory](TEST-INVENTORY.md) tracks replacement
assertions separately from these feature mappings.

## Findings and outstanding checks

- **Incorrect guidance, medium priority.** #738 item 101 persisted in narrower form
  after #1205. Core can copy some answers even when `evidence_retained` is false
  (decision 0042 and `lookups/answered.rs`). After the audit, #1389
  merged at `0a257ac9` with separate guidance for partial logging, answers
  with no record and a confirmed empty evidence list.
- **Missing visual feature, low priority.** The old inventory and saved context
  used authenticated thumbnail hashes. Client Devices passes a name to
  `DeviceArt`. UniFi Devices also passes the model and gateway flag. Core still
  serves images. No agreed removal was found. After the audit, the fix for #1388
  restored them with generic fallback, covered by `console/art.test.tsx`,
  `device-thumbnails.test.tsx` and `query-inspector-parity.test.tsx`.
- **Build and coverage gaps, medium priority.** At the audited revision a
  synthetic report with all 60 console files and no `src/live` files passed.
  The updated check requires all 154 eligible `src` files too. That includes
  `main.tsx`, 23 API, 25 feature, 24 library and 81 live files. The latter
  include four test helpers under Vitest’s current rules. This measures file
  presence in scheduled and manual reports. Imports of `src/test/events.ts`
  and `dev/core-proxy.ts` also passed the production guard. No actual leak was
  observed. This audit extends both guards and selects UI CI for changes to
  the extension URL helper and Core CSP read by the layout suite.
- **Scope.** The baseline had profile duplication, now covered by the embedded
  Core test. Bundles, feed and lookup providers, upstreams, upstream
  groups, forward zones and proxies can be duplicated too
  (`duplicate.test.tsx`). Feed names save through Settings (`feed-settings.tsx`). This does
  not establish inline title editing or its Escape and IME behavior.
- **Open separately.** Keep #1364 (dataset replacement), #1366 (temporary
  allow scope), #1367 (infrastructure classification), #1381 (concurrent trial
  cleanup), #1383 (profile link overflow) and #1385 (first build after ID reuse)
  visible in their respective journeys. #1337–#1340 are independent improvements.

### Transferred checks

| #738 items | Evidence and disposition |
| --- | --- |
| 19, 110, 112, 117 | `unifi-writes.test.tsx` checks the gateway's own traffic, more than 200 newer writes, reversals, remounts and status refresh after save. Readback and activation are separate. |
| 101, 132, 133 | See #1389 above. `queries-alerts-scope.test.tsx` checks retained, clipped and expired replay windows, gateway, device and name or domain on the relevant links. |
| 102, 119 | Only the Administration field was retired (item 119). Core validates `downloads.public_url` via the settings API and advertises it in identity (decision 0280). At `2beab71f` the advice in `download-url.ts` omitted the proxy Host requirement. An unrecognized Host gets HTTP 403. See #1401 and PR #1402 for the guidance and browser and IDS tests (item 102). |
| 107, 114, 118, 131 | `settings-and-resources.test.tsx` checks live metrics port conflicts when enabled and disabled. Disabled port zero is covered by `demo/system.test.ts` and `console/core-edge-alignment.test.tsx`. `administration.test.tsx` checks listener validation and derives the 13 restart fields from OpenAPI. `lib/ip-and-duration.test.ts` covers address forms. |
| 103, 115, 121, 123–127, 129 | `demo/unifi.test.ts` covers controller replacement, assignments, listener ports, network preview and offline redirects. Core's API has no disconnect. `unifi-writes.test.tsx` covers undo. Multi-gateway preview was explicitly dropped in favor of one network on one gateway. |

#935 manual file versions, timestamps, rejection details and refreshed totals
are covered across the live feed suites and embedded save/reload journey.
For #959, dirty-parent Enter and cancelled discard still need the shared
interaction checks.

### What the checks establish

- Local checks at `2beab71f` included a clean UI install with `npm ci --ignore-scripts`
  and `npm run gen:api`. The tracked declarations did not change. UI and
  extension lockfile audits with `npm audit` reported zero advisories.
  `tools/dependency-health/accepted.toml` has no remaining UI waivers.
  TanStack Router, CodeMirror, Recharts and Tailwind are absent from the UI
  lockfile. Retained overrides have separate owners (#675, #676, #215, #527).
  Core's schema equality test in `web/openapi.rs` is separate from generating
  types from the checked-in document.
- The former page modules are absent, and so are the helpers only they used.
- [UI checks on #1380](https://github.com/flow-drifter/t78022e17/actions/runs/50590790018)
  used the same UI and Core trees as the audit revision. Lint, type checking,
  builds, both unit shards, 24 layout checks and 14 offline verification
  scripts passed. The layout suite reads Core's CSP, checks external JS, CSS,
  fonts and Inter license presence, scans for demo markers and rejects demo
  API or WebSocket traffic. The standalone build embeds the font license.
  The retired demo middleware's socket and body parsing have no current demo
  transport. Simulator tests check build settlement and supersession. Core
  browser tests observe the real bundle event and fail when it is missing.
- [Twelve embedded Core tests](https://github.com/flow-drifter/t78022e17/actions/runs/50590790018/job/156104174286)
  used isolated databases and Chromium. They exercised sign-in, expiry,
  password reset, throttling, settings, manual feed save and bundle refresh,
  profiles and zones, backup and offline recovery, gateway lifecycle, queries,
  alerts and exports, Client Devices, browser subscriptions and Suricata archive
  publication. Synthetic gateway reports and controller state stop short of
  verifying actual deployment.
- **Ordinary warm rebuild failed (#1006).** Core intentionally avoids
  watching an absent output directory or scanning the whole UI dependency
  tree. An isolated Cargo harness with Core's
  unchanged `build.rs` produced an empty asset table before and after adding
  `ui/dist/index.html`. Touching the build script produced one entry matching
  the file. The embedded CI job explicitly touches the script and checks the
  served index. That workaround does not prove automatic rediscovery. Build
  the UI first on a clean checkout.
- [Package lifecycle at `3ef88696`](https://github.com/flow-drifter/t78022e17/actions/runs/50589190756)
  used the same extension, packaging and check scripts as `2beab71f`.
  Core and UI differed. The run exercised Debian installation, reboot and
  the Core container on both architectures. `scripts/check-packages.sh` checks the installed Brave ZIP
  and unsigned Firefox XPI against build outputs, the authenticated listing,
  download bytes, sizes, hashes and boundaries. Package metadata installs the
  archives. The test no longer places them manually. The earlier #1032 staged
  test alone did not cover installation. Decision 0012 still applies.

### Still required before closure

**Phase 2, shared interaction checks.** Recheck keyboard entry and return,
skip navigation, native row links, history, filters, direct links, creation,
coverage and Finder with cancelled discard. Include draft preservation across
failed and successful saves, nested dialogs, tab changes, dismissal and history.
Check IME and WebKit Enter 229 in both consoles. At this revision the live
Finder matches profiles by name and ID, networks by name and ID, and zones
by zone, ID or group ID. Verify custom DNS names, renamed groups, subnets,
integration aliases, defanged input outside Alerts, applicable settings and
exact focus. Complete populated 320 and 390 pixel checks in both themes,
including keyboard, touch, contrast, charts and inline names. See #1006 for
the full matrix.

**Phase 4, integrated deployment.** Keep release restrictions until verified.
The following checks carry forward from the group reports and #1006.

- #1326–#1327. Rebind and reset listeners, restart the service and container,
  reconnect and recover an interrupted restore. Test external secret failure
  and recovery, controller generation renewal and gateway secret envelope
  delivery. Rotate the LAN CA root, import OS and mobile trust and reconnect
  gateways over TLS.
- #1328–#1330. Exercise enrolment, controller replacement and readback,
  Guard and AP Guard probe transitions, CLI upgrades and requested downgrades,
  port 53 NAT creation, conflicts and cleanup, disconnect lease expiry and
  reconnect. Check controller capabilities, network activation, client
  attachment and roaming, offline diagnostics and gateway storage failures.
- #1331–#1333. Capture forwarded DNS and `DeliveryRecord` events, client MAC
  resolution, firewall helper nftables enforcement and `fw.servfail`. Check
  alerts and copies, DNS routing, independent checks pausing and recovering,
  online and offline heartbeats, `retry_after_s` and per-gateway cache flush
  acknowledgement.
- #1334. Issue, extend, shorten and revoke grants with the extension. Check
  expiry after gateway changes and PATCH truncation headers above 500 active
  allows. Exercise restricted trial logging, late matches after stop, group
  and tag drift and managed object cleanup after profile deletion.
- #1335–#1336. Exercise real provider checks, SQS polling and delivery, browser
  installation in Brave and Firefox and a sensor loading a bundle's `.rules` file.
  Record failure, retry and reload outcomes for nested editors and quick actions.

## API inventory at `2beab71f`

Compared OpenAPI method, path and operation ID. All 167 paths and 214 operations
at `471eb437` remain. The `6811b958` audit had 179 paths and 226 operations.
The current 182 paths and 229 operations add bundle cancellations, batched SQS
status and batched lookup status since that audit. A plus marks each of the
15 additions since the baseline.

The middle column identifies 195 operations with live request paths. This
includes the WebSocket, imports, downloads and dynamic CRUD. It measures
request wiring, not every save outcome. The last column covers 34 operations
with no direct live caller identified, including the thumbnail gap.

- `src/api/entities.ts` and `src/api/queries/entities.ts` expand list, create,
  update and delete across 11 kinds. Bundles, proxies, queues, stores and
  zones use individual GETs for conflict checks. Profiles, feeds, both provider
  kinds, upstreams and groups instead read resolved intent before writing
  (decision 0220). A generic GET or an unused hook alone is insufficient.
- The schema is a build input. Inventory, known devices, protection and
  controller lists replace single reads. Per-gateway status includes rollout
  and activation. Raw configuration previews and fleet rollout remain API
  tools. Manual release installation and explicit downgrade use the CLI or
  API (#1225, decisions 0030 and 0250).
- Saved-profile checks use the saved policy and bundle explanations.
  The general preview, draft profile simulator, configuration history,
  bulk alert operations, individual DNSSEC result page, detailed queue retries
  and busiest-client dashboard were retired. Query totals, scoped logs,
  protection and metrics serve the remaining activity views. Overview and
  navigation use attention data including pending work without alerts.
- Provider discovery and review use per-provider reads, alerts and batch
  file application. URL and single-file shortcuts have no separate live
  calls. Feed and provider draft resolvers, cross-feed daily summaries and
  raw policy-drop lists remain API tools. The UI shows per-feed summaries,
  run details and dropped-rule examples. Public suffix drill-downs now use
  both paged endpoints in `alert-public-suffixes.tsx`.
- #1278 keeps scheduling backtests, provider activity buckets, standalone
  learned schedules and per-feed check lists API-only. Provider check
  history, triggers, UTC previews, next checks and feed runs remain visible.

| Package and group | Live request path identified | Indirect, API-only, retired or tracked above |
| --- | --- | --- |
| #993 `account` | + `getAccount`, `changePassword`, + `putAccountPreferences` | — |
| #993 `events` | `uiEvents` | — |
| #993 `openapi.json` | — | `getOpenApi` |
| #993 `session` | `signOut`, `getSession`, `signIn` | — |
| #995 `references` | `getReferences` | — |
| #996 `config` | `getConfigIssues` | — |
| #996 `identity` | `getIdentity` | — |
| #996 `instance` | `downloadBackup`, `getRecovery` | — |
| #996 `lanca` | + `rotateLanca` | — |
| #996 `proxies` | `listProxies`, `createProxies`, `deleteProxies`, `getProxies`, `putProxies`, + `testProxy` | — |
| #996 `secrets` | `listSecrets`, `deleteSecret`, `putSecret` | — |
| #996 `settings` | `getSettings`, `putSettings` | — |
| #996 `sqs-queues` | `listSqsQueues`, `createSqsQueues`, `deleteSqsQueues`, `getSqsQueues`, `putSqsQueues`, `getSqsQueueStatus` | — |
| #996 `sqs-queue-status` | + `listSqsQueueStatus` | — |
| #996 `trust-stores` | `listTrustStores`, `createTrustStores`, `deleteTrustStores`, `getTrustStores`, `putTrustStores` | — |
| #997 `edges` | `listEdges`, `addEdge`, `listPendingEdges`, `deletePendingEdge`, `approvePendingEdge`, `deleteEdge`, `putEdge`, `revokeAllow`, `flushEdge`, `getEdgeResolved`, `getEdgeStatus`, `grantAllow` | `getEdge`, `previewEdgeConfig`, `updateEdge` |
| #997 `edge-drafts` | `resolveEdgeDraft` | — |
| #997 `unifi` | `listUnifiBindings`, `saveUnifiBindings`, `listUnifiClients`, `listUnifiControllers`, `putUnifiController`, `listUnifiDevices`, `listKnownDevices`, `listUnifiNetworkPolicies`, `putUnifiNetworkPolicy`, `dismissUnifiNatCleanup`, `listUnifiNetworks`, `getUnifiProfileUsage`, `getUnifiStatus`, `listUnifiWrites`, `createUnifiWrite` | `getUnifiController`, `getUnifiIcon` |
| #998 `devices` | `listDevices`, `getDeviceProtection` | `getDevice` |
| #998 `profiles` | `listProfiles`, `createProfiles`, `deleteProfiles`, `putProfiles`, `getProfileReach`, `getProfileResolved`, `startProfileTrial`, `stopProfileTrial`, `keepProfileTrial`, `promoteProfileTrial`, `getProfileLookupScopes` | `getProfiles` |
| #998 `profile-drafts` | — | `resolveProfileDraft` |
| #998 `allow-grants` | `listAllowGrants` | — |
| #998 `temp-allows` | `listTempAllows` | — |
| #999 `dnssec` | `getDnssecQueue`, `listDnssecResults` | `getDnssecResult` |
| #999 `upstreams` | `listUpstreams`, `createUpstreams`, `deleteUpstreams`, `putUpstreams`, + `getUpstreamHealth`, `getUpstreamResolved` | `getUpstreams` |
| #999 `upstream-drafts` | `resolveUpstreamDraft` | — |
| #999 `upstream-groups` | `listUpstreamGroups`, `createUpstreamGroups`, `deleteUpstreamGroups`, `putUpstreamGroups`, + `getUpstreamGroupHealth`, `getUpstreamGroupResolved` | `getUpstreamGroups` |
| #999 `upstream-group-drafts` | `resolveUpstreamGroupDraft` | — |
| #999 `upstream-group-presets` | `listUpstreamGroupPresets` | — |
| #999 `upstream-presets` | `listUpstreamPresets` | — |
| #999 `forward-zones` | `listForwardZones`, `createForwardZones`, `deleteForwardZones`, `getForwardZones`, `putForwardZones` | — |
| #1000 `lookup-modules` | `listLookupModules`, `resolveLookupProviderDraft` | — |
| #1000 `lookup-providers` | `listLookupProviders`, `createLookupProviders`, `deleteLookupProviders`, `putLookupProviders`, `flushLookupProvider`, `getLookupProviderResolved`, `getLookupProviderStatus`, `testLookupProvider` | `getLookupProviders` |
| #1000 `lookup-provider-status` | + `listLookupProviderStatus` | — |
| #1001 `feeds` | `listFeeds`, `createFeeds`, `importNewFeed`, `deleteFeeds`, `putFeeds`, `listFeedEntries`, `exportFeed`, `getFeedFile`, `putFeedFile`, `appendFeedLines`, `importIntoFeed`, `getFeedResolved`, `listFeedRuns`, `acceptFeedRun`, `discardFeedRun`, `getFeedStatus`, + `getFeedSummaries`, `getFeedExportSize`, `getFeedRun` | `getFeeds`, `listFeedChecks`, `listFeedPolicyDrops`, `getFeedSchedule` |
| #1001 `feed-providers` | `listFeedProviders`, `createFeedProviders`, `deleteFeedProviders`, `putFeedProviders`, `checkFeedProviderNow`, `listFeedProviderChecks`, + `applyFeedProviderFiles`, + `probeFeedProviderFiles`, `listFeedProviderListing`, `getFeedProviderResolved`, `getFeedProviderStatus`, `getFeedProviderDiscoveries`, `reviewFeedProviderDiscoveries`, `listFeedProviderSkipped` | `getFeedProviders`, `getFeedProviderActivity`, `backtestFeedProvider`, `addFeedProviderFile` |
| #1001 `feed-providers-add-url` | — | `addFeedByUrl` |
| #1001 `feed-providers-review` | — | `listFeedReview` |
| #1001 `feed-provider-status` | `listFeedProviderStatus` | — |
| #1001 `feed-presets` | `listFeedPresets`, `installFeedPreset` | — |
| #1001 `feed-formats` | `listFeedFormats` | — |
| #1001 `feed-drafts` | — | `resolveFeedDraft` |
| #1001 `feed-status` | `listFeedStatus` | — |
| #1001 `feed-summaries` | — | + `listFeedSummaries` |
| #1001 `download-modules` | `listDownloadModules` | `resolveFeedProviderDraft` |
| #1002 `bundles` | `listBundles`, `createBundles`, `deleteBundles`, `getBundles`, `putBundles`, `buildBundleNow`, `explainBundle`, `listBundleSafetyFindings`, `getBundleStatus`, + `listBundleVersions`, `listBundlePublicSuffixes`, `listBundlePublicSuffixRules`, + `listBundleCancellations` | — |
| #1002 `bundle-status` | `listBundleStatus` | — |
| #1002 `preview` | — | `previewQuery` |
| #1002 `safety-findings` | `listSafetyFindingsByReference` | — |
| #1002 `trial-results` | `getTrialResults` | — |
| #1003 `browser-extension` | `listBrowserExtensionBuilds` | — |
| #1003 `browser-lists` | `listBrowserLists` | — |
| #1004 `alerts` | `listAlerts`, `getAlertCounts`, `deleteAlert`, `getAlert`, `getAlertEvidence`, + `exportAlertEvidence`, `getAlertEvidenceCopy`, `reopenAlert`, `resolveAlert` | `resolveAlerts`, `deleteAlerts` |
| #1004 `alert-kinds` | `listAlertKinds` | — |
| #1004 `diagnostics` | `getCoreDiagnostics`, `exportCoreDiagnostics`, `getEdgeDiagnostics`, `exportEdgeDiagnostics`, `listDiagnosticSources` | — |
| #1004 `logs` | `searchLogs`, `getLogTotals`, `getLogRecord`, + `exportLogs` | — |
| #1004 `query-summary` | — | `getQuerySummary` |
| #1005 `attention` | `getAttention` | — |
| #1005 `config-changes` | — | `listConfigChanges` |
| #1005 `coverage` | `getCoverage` | — |
| #1005 `jobs` | `getJobs` | — |
| #1005 `metrics` | `getMetrics` | — |
| #1005 `queues` | `listQueues` | `getQueue` |
| #1005 `rollout` | — | `getRollout` |
| #1005 `top` | — | `getTop` |
