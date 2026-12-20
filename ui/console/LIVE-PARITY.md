# Live console parity audit

**Open under #1006 and #932. Release restrictions remain in force.** Compared
`471eb4370319457de74721f588f1333dad999d33` (before #1009) and the earlier
`6811b958` audit with `2beab71fa77c4295199d7bfbbbd0dde81af14449` on 20 December 2026.
The 11 groups #1326–#1336 are closed. Their 155 items and the closed #932
checklists are history, not proof of live deployment.

## Former screens

The 53 literal `page()` calls in the baseline route modules comprise 47
replacements, the shared device destination restored in #1261, and five
consolidations or retirements (trial detail, Check, DNSSEC, safety and history).
These are feature mappings. The live console uses paths and the offline file uses
hashes. Older bookmarks are not guaranteed to work.

| Previous routes | Live destination and scope | Evidence in ui/src/live or scope decision |
| --- | --- | --- |
| `/`, `/system`, `/system/queues` | Overview and System status (/health) show traffic, attention including work without alerts, jobs and queues. The detailed retries dashboard is retired. | #1330, telemetry.test.tsx |
| `/system/diagnostics` | Diagnostics with Core and Edge scopes, follow, search and export. | #1330, diagnostics-parity.test.tsx |
| `/alerts`, `/alerts/$alertId` | Alerts with individual actions, replay, retained copies, current list checks and snapshot export. | #1332, alert-evidence.test.tsx |
| `/queries`, `/queries/$recordId` | Queries with filters, Follow, lookup traces, timeline export and temporary and permanent rules. | #1331, queries-investigation.test.tsx |
| `/client-devices`, `/client-devices/$id`, `/devices/$id`, `/unifi-devices`, `/unifi-devices/$id` | Client Devices and UniFi Devices. The shared device link resolves known devices across inventories and respects gateway scope. Cached thumbnails are missing (#1388). | #1329, clients-inventory-activity-nav.test.tsx |
| `/new/edge`, `/new/edge/$edgeId` | UniFi registration, pending keys and setup details. Deployment tools handle initial installation. | #1328, edges-settings-controller.test.tsx |
| `/networks`, `/networks/$edgeId/$object` | Networks with per-gateway previews, assignments and firewall controls. Multi-gateway editing is retired. | #1329, networks-edits-previews.test.tsx |
| `/profiles`, `/new/profile`, `/profiles/$profileId` | Profiles with DNS controls, routing, membership, named endpoints, duplication and trials. | #1334, profile-routing-and-warnings.test.tsx |
| `/profiles/$profileId/trials/$bundleId` | Consolidated into profile trial cards and matching Queries. | #1334, profile-trials-and-overview.test.tsx |
| `/check` | Consolidated into saved-profile and bundle name checks. The general simulator, draft comparisons and live lookups are retired. | #1058, profile-safety-and-check.test.tsx |
| `/browser-extension` | Browser integration (/browser) has downloads and subscriptions. IDS integration (/ids) reports archive coverage. | #1336, publication-and-filters-parity.test.tsx |
| `/feed-providers`, `/new/feed-provider`, `/feed-providers/$providerId` | Feed providers with presets, triggers, connection edits, check history, discovery, probing and file selection. | #1335, provider-discoveries-and-drafts.test.tsx |
| `/feeds`, `/new/feed`, `/feeds/$feedId` | Feeds with manual files, import and export, update gates, held runs and rejection details. | #1336, feeds-import-and-editor.test.tsx |
| `/bundles`, `/new/bundle`, `/bundles/$bundleId` | Bundles with checks, builds, findings, guardrail detail and version paging. Per-gateway delivery lists and revision comparisons are retired. | #1336, bundles-parity.test.tsx |
| `/dnssec`, `/safety-checks`, `/history` | Three standalone destinations retired. Use Alerts, Queries, bundle findings and Settings. Configuration change history has no replacement page. | DEMO-GAPS §1, alert-findings.test.tsx |
| `/lookup-providers`, `/new/lookup-provider`, `/lookup-providers/$providerId` | Lookup providers, draft resolution, tests, cache flush and effective profile scopes. | #1333, network-lookups.test.tsx |
| `/upstreams`, `/upstreams/$upstreamId`, `/new/upstream`, `/upstream-groups/$groupId`, `/new/upstream-group` | Upstreams and Groups with presets, draft resolution, health and route checks. | #1333, dns-groups.test.tsx |
| `/forward-zones/$zoneId`, `/new/forward-zone` | Forward zones (/zones) with creation, editing, deletion and profile assignment. | #1057, zones.test.tsx |
| `/settings`, `/lan-ca` | Settings, Administration, LAN CA and Backup and recovery. Theme is in the header. | #1326, #1327, administration.test.tsx |
| `/proxies`, `/sqs-queues`, `/secrets`, `/trust-stores`, `/trust-stores/$storeId`, `/new/trust-store` | Proxies, SQS queues, Secrets and Trust stores with shared resource creation. | #1326, #1327, #1335, nested-create.test.tsx |

The four baseline `moved()` redirects were `/profiles/$profileId/trial/$bundleId`
to plural trials, `/query-log` to Queries, and both `/upstream-groups` and
`/forward-zones` to Upstreams. Today the last two features have their own
`/groups` and `/zones` destinations. `console/routing.test.ts` verifies the
unknown-tab fallback, prototype keys and the distinction between a real ID
`new` and `/new/<page>` for unifi, profiles, zones, secrets, stores, proxies
and queues. Other create dialogs do not imply a creation URL.

[DEMO-GAPS](DEMO-GAPS.md) and [DEMO-REVIEW](DEMO-REVIEW.md) record the
earlier comparison and agreed cuts. Use their archived instructions for
historical links. The [test inventory](TEST-INVENTORY.md) tracks replacement
assertions separately from these feature mappings.

## Findings and outstanding checks

- **Incorrect guidance, medium priority.** #738 item 101 survives in narrower form
  after #1205. Core can copy some answers even when `evidence_retained` is false
  (decision 0042 and `lookups/answered.rs`). #1389 distinguishes partial logging,
  answers with no record and a confirmed empty evidence list.
- **Missing visual feature, low priority.** The old inventory and saved context
  used authenticated thumbnail hashes. Live `clients.tsx` and `edges.tsx` pass
  labels and models to `DeviceArt`. Core still serves images. No agreed removal
  was found. Track display and fallback coverage in #1388.
- **Build and coverage gaps, medium priority.** At the audited revision a
  synthetic report with all 60 console files and none of the 81 eligible
  `src/live` files passed. Imports of `src/test/events.ts` and
  `dev/core-proxy.ts` also passed the production guard. No actual leak was
  observed. This audit extends both guards and selects UI CI for changes to
  the extension URL helper and Core CSP read by the layout suite.
- **Scope.** The baseline had profile duplication, now covered by the embedded
  Core test. Duplication of bundles, providers, upstreams and groups is a demo
  feature. Feed names save through Settings (`feed-settings.tsx`). This does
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
| 102, 119 | Public downloads override retired. The console derives download addresses from the Core hostname and ports. |
| 107, 114, 118, 131 | Disabled metrics port zero is covered by `demo/system.test.ts` and `console/core-edge-alignment.test.tsx`. `administration.test.tsx` checks listener validation and derives the 13 restart fields from OpenAPI. `lib/ip-and-duration.test.ts` covers address forms. |
| 103, 115, 121, 123–127, 129 | `demo/unifi.test.ts` covers removal of disconnect, controller replacement, assignments, listener ports, network preview, undo and offline redirects. Multi-gateway preview was explicitly dropped in favor of one network on one gateway. |

#935 manual file versions, timestamps, rejection details and refreshed totals
are covered across the live feed suites and embedded save/reload journey.
For #959, dirty-parent Enter and cancelled discard still need the shared
interaction checks.

### What the checks establish

- Clean dependency install and TypeScript API regeneration left the tracked
  declarations unchanged. Both npm lockfile audits reported zero advisories.
  TanStack Router, CodeMirror, Recharts and Tailwind are absent from the UI
  lockfile. Retained overrides have separate owners (#675, #676, #215, #527).
  Core's schema equality test in `web/openapi.rs` is separate from generating
  types from the checked-in document.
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
- **Ordinary warm rebuild failed.** An isolated Cargo harness with Core's
  unchanged `build.rs` produced an empty asset table before and after adding
  `ui/dist/index.html`. Touching the build script produced one entry matching
  the file. The embedded CI job explicitly touches the script and checks the
  served index. That workaround does not prove automatic rediscovery. Build
  the UI first on a clean checkout.
- [Package lifecycle on #1356](https://github.com/flow-drifter/t78022e17/actions/runs/50564184714)
  exercised Debian installation and reboot and the Core container on both
  architectures. `scripts/check-packages.sh` checks the installed Brave ZIP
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
Exercise real gateway enrolment, drift, controller readback, replacement,
capabilities, roaming, network activation and firewall cleanup. Check DNS
routing, independent check pause and recovery, cache flush acknowledgements,
grant expiry after gateway changes, trial traffic with restricted logging and
cleanup. Verify actual external providers, SQS, secret outages, listener
restart and recovery, certificate renewal, offline diagnostics and interrupted
restore. Install both browser packages in their target browsers, exercise
temporary access against a gateway and ingest the published IDS archive on a
sensor. Record failures, retry and reload outcomes for remaining nested
editors and quick actions. A simulated save or a successful package job
cannot establish these outcomes.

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
| #997 `unifi` | `listUnifiBindings`, `saveUnifiBindings`, `listUnifiClients`, `listUnifiControllers`, `putUnifiController`, `listUnifiDevices`, `listKnownDevices`, `listUnifiNetworkPolicies`, `putUnifiNetworkPolicy`, `dismissUnifiNatCleanup`, `listUnifiNetworks`, `previewUnifiBindings`, `getUnifiProfileUsage`, `getUnifiStatus`, `listUnifiWrites`, `createUnifiWrite` | `getUnifiController`, `getUnifiIcon` |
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
| #1002 `bundles` | `listBundles`, `createBundles`, `deleteBundles`, `getBundles`, `putBundles`, `buildBundleNow`, `explainBundle`, `listBundleSafetyFindings`, `getBundleStatus`, + `listBundleSuricataCoverage`, `listBundleVersions`, `listBundlePublicSuffixes`, `listBundlePublicSuffixRules`, + `listBundleCancellations` | — |
| #1002 `bundle-status` | `listBundleStatus` | — |
| #1002 `preview` | — | `previewQuery` |
| #1002 `safety-findings` | `listSafetyFindingsByReference` | — |
| #1002 `trial-results` | `getTrialResults` | — |
| #1003 `browser-extension` | `listBrowserExtensionBuilds` | — |
| #1003 `browser-lists` | `listBrowserLists` | — |
| #1004 `alerts` | `listAlerts`, `getAlertCounts`, `deleteAlert`, `getAlert`, `getAlertEvidence`, + `exportAlertEvidence`, `getAlertEvidenceCopy`, `reopenAlert`, `resolveAlert` | `resolveAlerts`, `deleteAlerts` |
| #1004 `alert-kinds` | `listAlertKinds` | — |
| #1004 `diagnostics` | `getCoreDiagnostics`, `exportCoreDiagnostics`, `getEdgeDiagnostics`, `exportEdgeDiagnostics`, `listDiagnosticSources` | — |
| #1004 `logs` | `searchLogs`, `getLogTotals`, `getLogRecord` | — |
| #1004 `query-summary` | — | `getQuerySummary` |
| #1005 `attention` | `getAttention` | — |
| #1005 `config-changes` | — | `listConfigChanges` |
| #1005 `coverage` | `getCoverage` | — |
| #1005 `jobs` | `getJobs` | — |
| #1005 `metrics` | `getMetrics` | — |
| #1005 `queues` | `listQueues` | `getQueue` |
| #1005 `rollout` | — | `getRollout` |
| #1005 `top` | — | `getTop` |
