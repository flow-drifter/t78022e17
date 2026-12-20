# Live console parity audit

**Open · #1006 / #932 · 19 December 2026.** Compared the last pre-replacement tree
(`471eb437`) with `6811b958`. Of the 26 main destinations opened against a fresh
Core, 25 rendered a live page and Forward zones rendered a placeholder. A page
opening says nothing about whether all its actions persist. The release restriction
stays in place until the outstanding checks below are complete.

## Progress since the audit

The tables below record the findings at `6811b958`. Follow the linked issues
for current status. By `b07f5ea0`, Forward zones had a live editor (#1057)
and the layout tests rejected placeholders on all 26 routes. The embedded
Core test saves a zone assignment, reloads the profile and verifies that
**Check a name** identifies the expected upstream group (#1058). This checks
the saved policy preview. Testing DNS traffic through an Edge remains part of #1006.

Other changes include live feed imports and run details (#1065, #1070),
UniFi write confirmation and activation status (#1062), and separate
extension and DNS addresses (#1012, #1031).

## Former screens

This covers all 53 `page()` entries in the old `ui/src/routes`. The four redirects
for singular trial, query log, upstream groups and forward zones follow the same
dispositions as their destinations. These are feature mappings, not URL aliases.
Live routes use paths, while the separate offline file uses hashes.

| Previous routes | Live destination at the audit revision | Follow-up work |
| --- | --- | --- |
| `/`, `/system`, `/system/queues` | Overview and System status (`/health`). DNS activity, record changes, devices, alerts, resources and queue trends replace the detailed job dashboard. SQS configuration is separate. | Check long windows, absent samples and cutoffs with #1021. |
| `/system/diagnostics` | Diagnostics by Core or Edge. Search, follow and export remain. | Edge retention boundaries in #1050. |
| `/alerts`, `/alerts/$alertId` | Alerts, history, resolution and evidence. A snapshot includes retained copies independently of occurrence count. | Restore evidence checks #1069. Reconcile bulk resolve and replay scope #1060. |
| `/queries`, `/queries/$recordId` | Queries, timeline download, captured answers and permanent rule actions. | Temporary exceptions #1059, Follow and filters #1060, lookup updates #1050, rule scope #1019. |
| `/client-devices`, `/client-devices/$id`, `/devices/$id`, `/unifi-devices`, `/unifi-devices/$id` | Clients and UniFi. Device activity, controller writes, assignment and access are separate from gateway performance. | Search #1061, writes #1062, identities and failed reads #1063. |
| `/new/edge`, `/new/edge/$edgeId` | UniFi registration and pending keys. Initial installation stays in deployment tools. Live Edge settings include automatic updates and an on-demand Install update action. | Verify enrolment, key expiry, replacement and cleanup with #997. Reconcile the manual update action with the CLI-only design. |
| `/networks`, `/networks/$edgeId/$object` | Networks, default and named assignments, firewall and IPv6 policy. Preview covers one gateway. | Activation and stale state #1062. Verify fresh-inventory deletion and firewall recovery with an Edge. |
| `/profiles`, `/new/profile`, `/profiles/$profileId` | Profiles, membership, bundles and basic access controls. | Policy and duplication #1058, permits #1059, membership links #1063, ID collision #1064, named endpoints #1068. |
| `/profiles/$profileId/trials/$bundleId` | Profile trial cards and matching queries replace the dedicated page. | Exercise start, keep, promote, stop, restricted logging and cleanup against Edge traffic. |
| `/check` | Bundle checks exist. Saved-profile checks are missing. Draft simulation, arbitrary responses and live lookups were retired. | #1058 and #1019. |
| `/browser-extension` | Browser integration (`/browser`), profiles, downloads and lists. IDS integration (`/ids`) adds archive coverage. | Extension input #1012 and update destination #1031. Packaging verified below. |
| `/feed-providers`, `/new/feed-provider`, `/feed-providers/$providerId` | Providers, presets, check history, discovery, format selection and file application. Changes to patterns are prospective. | Connection edits #1066 and simulator file ownership #1017. |
| `/feeds`, `/new/feed`, `/feeds/$feedId` | Feeds, records, file editing, import, export, runs and held updates. | File selection and first edit #1065, update gates and rejection detail #1070. Demo counts, imports and schema #1016, #1018, #1033. |
| `/bundles`, `/new/bundle`, `/bundles/$bundleId` | Bundles, source types, rebuilds, match checks and findings. Per-gateway delivery and revision comparison retired. | Check effective rule precedence #1019 and rebuild totals #1016. |
| `/dnssec`, `/safety-checks`, `/history` | Standalone reports and configuration history retired. Use Alerts, Queries, bundle findings and Settings. | Verify alert links and incomplete checks against real findings. |
| `/lookup-providers`, `/new/lookup-provider`, `/lookup-providers/$providerId` | Lookups, draft resolution, provider tests and cache flush. | Restore per-profile ordering #1058. Verify refusal, recovery and lookup trace #1050. |
| `/upstreams`, `/upstreams/$upstreamId`, `/new/upstream`, `/upstream-groups/$groupId`, `/new/upstream-group` | Upstreams and Groups, presets, routes and health. | DNS group eligibility and draft handling #1067, identity #1020. |
| `/forward-zones/$zoneId`, `/new/forward-zone` | Settings and Upstreams read existing zones for references. No live editor. | #1057. |
| `/settings`, `/lan-ca` | Settings, Administration, LAN CA and Backup. Account theme lives in the header. | Exact field navigation #1061, DNS #1067, CA and recovery #1011. |
| `/proxies`, `/sqs-queues`, `/secrets`, `/trust-stores`, `/trust-stores/$storeId`, `/new/trust-store` | Proxies, Queues, Secrets and Stores. Editors and nested creation share saved resources. | Check cancellation, dependency rejection and parent draft preservation against Core for every picker. |

The product decisions in [DEMO-GAPS](DEMO-GAPS.md) and [DEMO-REVIEW](DEMO-REVIEW.md)
describe the intended scope. Their localhost links require the [historical tree and separate install](DEMO-REVIEW.md#how-to-read-this-review) (#1023).
The [test inventory](TEST-INVENTORY.md) maps 133 baseline files. A mapped or
partially retired test is not evidence of a completed live interaction.

## Verification

- A clean install passed type checking, lint, the live build, offline build, offline
  link checks, 912 unit/integration tests and 13 browser layout tests. Layout checks
  use a stub for Core traffic. The live bundle emitted a size warning.
- The embedded Chromium test used a fresh Core database. It covered first login,
  password setup, theme and session persistence, error feedback, WebSocket
  refresh, diagnostics, navigation, missing assets, unknown routes and logout.
  The old feed assertion expected a placeholder. Its replacement opens the API-created
  feed, saves a second rule from the browser and finds it again after reload.
- Core's generated OpenAPI matched the tracked document and regenerating TypeScript
  left no changes. The old routes, TanStack Router dependency,
  CodeMirror, Recharts and Tailwind were removed. The live entry uses
  `src/live`, and Vite rejects simulator imports. Browser checks cover CSP, external
  assets, font licensing and the absence of demo markers. Both npm audits passed.
  Still tracked dependency overrides are #675, #676, #215 and #527.
- #1032 passed a clean build and a build with stale extension outputs. Their live
  assets were byte-identical. With freshly packaged extensions, the running Core
  listing matched the UI links, filenames, versions and SHA-256 values. The
  ZIP and XPI bytes matched the packaged files and the sizes reported by Core.
  The HTTP warning is covered by the stubbed browser integration test.
- All six modules from #1034 were present in Cobertura. The coverage workflow now checks
  every eligible console source before uploading the report. Other review work includes navigation #1013, overrides #1014,
  accessibility #1015, deterministic checks #1022, IME #1024, contrast #1025 and
  #1039, and remaining minor analysis findings #1036.

## Transferred findings and exit checks

- #738 simulator tests cover controller replacement, rejection of disconnection,
  listener ports, offline redirect status, network preview, clearing policy, undo
  and long write histories. Multi-gateway edits were intentionally retired. Live
  write expiry and activation still need #1062. Disabled metrics port validation
  is tested. Recheck the remaining address validation, restart notice derivation
  and alert guidance against Core. The public download override was retired.
- #935 has manual file writes and run history. Verify timestamps, totals and
  rejected updates after each edit, including #1065, #1070 and #1033. For #959, the live
  Finder explicitly prevents default Enter submission. Verify with a dirty parent.
- Before closing #1006, exercise remaining nested edits, quick actions, rejection,
  retry and reload in a real deployment. Include actual controller changes, Edge
  activation, DNS traffic, external providers and recovery. Record the terminal
  state of each action or an explicit retirement. Keep #932 open until then.

## API inventory at `6811b958`

The baseline had 167 paths and 214 operations. The audited schema has 179 paths
and 226 operations. All baseline method and path pairs remain. A plus marks a new
operation. The table groups OpenAPI operation IDs by the owning work package.

The middle column identifies request sites in the live build, shared entity
operations and separate transports such as WebSocket events, imports and downloads.
A client method alone does not prove an editor is reachable. The last column lists
operations without a confirmed direct live caller. Keep these under #1006 until
their replacement, API-only role or missing interaction has been verified.

### Disposition of indirect or absent calls

- The generated schema supplies API metadata. The UI does not need to fetch
  `getOpenApi` at runtime. Bulk alert deletion, configuration history and the
  general simulator were retired. The missing saved-profile check remains #1058.
- The dashboard uses log totals, metrics, open alerts and queue lists. Per-gateway
  rollout exceptions, held configuration, activation progress, unloaded parts and
  rollback state are served directly by `getEdgeStatus` (`EdgeStatusView.rollout`
  and `activation`, matching `apps/picket-core/src/edges/rollout.rs::derive`), so
  `getRollout` (fleet summary) is API-only in line with omitting a separate
  per-gateway delivery list (#1226). Manual gateway software installation and
  explicit Core downgrades (`updateEdge`, `POST /api/ui/v1/edges/{id}/update` with
  `downgrade: true`) are API/CLI-owned per Decisions 0030 and 0250 and
  `DEMO-GAPS.md`, while Core keeps the operation intact and the console keeps
  `auto_update`, `release_state`, request status and update outcomes (#1225).
  Per-device detail comes primarily from inventory and Edge status. Verify
  protection and stale data with #1062 and #1063.
- Provider file listing, probing and batch application replace individual file
  additions. Verify review-only discoveries, skipped files and update details
  against #1066 and #1070. Per-feed summaries and aggregate metrics serve
  different screens. Public suffix drill-downs still need an explicit
  disposition.
- Scheduling backtests (`backtestFeedProvider`), provider activity bucket
  charts (`getFeedProviderActivity`), standalone learned-schedule views
  (`getFeedSchedule`) and per-feed check lists (`listFeedChecks`) are
  **API-only (UI retired)** alongside the legacy provider Activity and Advanced
  tabs (`ui/console/TEST-INVENTORY.md` retires `backtest-fields.test.tsx` and
  `backtest-runs.test.tsx`; OpenAPI query bounds stay covered by
  `ui/src/api/limits.test.ts`). The redesigned console keeps provider-level
  check history (`listFeedProviderChecks`) distinct on Provider Overview,
  shows saved feed runs (`listFeedRuns`) and daily summaries (`getFeedSummaries`)
  on Feeds, and surfaces trigger options, UTC run previews, saved check
  outcomes and next check times without restoring the legacy Advanced planning
  tab (#1278).
- Profile routing, zone writes, temporary grants and profile name checks are
  known gaps (#1057–#1059). For each remaining draft resolver, compare defaults
  and rejected edits against Core before treating the resolver as API-only.

| Package and group | Request code identified | Check disposition |
| --- | --- | --- |
| #993 `account` | + `getAccount`, `changePassword`, + `putAccountPreferences` | — |
| #993 `events` | `uiEvents` | — |
| #993 `openapi.json` | — | `getOpenApi` |
| #993 `session` | `signOut`, `getSession`, `signIn` | — |
| #995 `references` | `getReferences` | — |
| #996 `config` | — | `getConfigIssues` |
| #996 `identity` | `getIdentity` | — |
| #996 `instance` | `downloadBackup`, `getRecovery` | — |
| #996 `lanca` | + `rotateLanca` | — |
| #996 `proxies` | `listProxies`, `createProxies`, `deleteProxies`, `getProxies`, `putProxies`, + `testProxy` | — |
| #996 `secrets` | `listSecrets`, `deleteSecret`, `putSecret` | — |
| #996 `settings` | `getSettings`, `putSettings` | — |
| #996 `sqs-queues` | `listSqsQueues`, `createSqsQueues`, `deleteSqsQueues`, `getSqsQueues`, `putSqsQueues`, `getSqsQueueStatus` | — |
| #996 `trust-stores` | `listTrustStores`, `createTrustStores`, `deleteTrustStores`, `getTrustStores`, `putTrustStores` | — |
| #997 `edges` | `listEdges`, `addEdge`, `listPendingEdges`, `deletePendingEdge`, `approvePendingEdge`, `deleteEdge`, `putEdge`, `revokeAllow`, `flushEdge`, `getEdgeResolved`, `getEdgeStatus` | `getEdge`, `grantAllow`, `previewEdgeConfig`, `updateEdge` (API/CLI per Decisions 0030 & 0250) |
| #997 `edge-drafts` | `resolveEdgeDraft` | — |
| #997 `unifi` | `listUnifiBindings`, `saveUnifiBindings`, `listUnifiClients`, `listUnifiControllers`, `putUnifiController`, `listUnifiDevices`, `listKnownDevices`, `listUnifiNetworkPolicies`, `putUnifiNetworkPolicy`, `dismissUnifiNatCleanup`, `listUnifiNetworks`, `previewUnifiBindings`, `getUnifiProfileUsage`, `getUnifiStatus`, `listUnifiWrites`, `createUnifiWrite` | `getUnifiController`, `getUnifiIcon` |
| #998 `devices` | `listDevices` | `getDevice`, `getDeviceProtection` |
| #998 `profiles` | `listProfiles`, `createProfiles`, `deleteProfiles`, `getProfiles`, `putProfiles`, `getProfileReach`, `getProfileResolved`, `startProfileTrial`, `stopProfileTrial`, `keepProfileTrial`, `promoteProfileTrial` | `getProfileLookupScopes` |
| #998 `profile-drafts` | — | `resolveProfileDraft` |
| #998 `allow-grants` | `listAllowGrants` | — |
| #998 `temp-allows` | `listTempAllows` | — |
| #999 `dnssec` | `getDnssecQueue`, `listDnssecResults`, `getDnssecResult` | — |
| #999 `upstreams` | `listUpstreams`, `createUpstreams`, `deleteUpstreams`, `getUpstreams`, `putUpstreams`, + `getUpstreamHealth`, `getUpstreamResolved` | — |
| #999 `upstream-drafts` | `resolveUpstreamDraft` | — |
| #999 `upstream-groups` | `listUpstreamGroups`, `createUpstreamGroups`, `deleteUpstreamGroups`, `getUpstreamGroups`, `putUpstreamGroups`, + `getUpstreamGroupHealth`, `getUpstreamGroupResolved` | — |
| #999 `upstream-group-drafts` | `resolveUpstreamGroupDraft` | — |
| #999 `upstream-group-presets` | `listUpstreamGroupPresets` | — |
| #999 `upstream-presets` | `listUpstreamPresets` | — |
| #999 `forward-zones` | `listForwardZones` | `createForwardZones`, `deleteForwardZones`, `getForwardZones`, `putForwardZones` |
| #1000 `lookup-modules` | `listLookupModules`, `resolveLookupProviderDraft` | — |
| #1000 `lookup-providers` | `listLookupProviders`, `createLookupProviders`, `deleteLookupProviders`, `getLookupProviders`, `putLookupProviders`, `flushLookupProvider`, `getLookupProviderResolved`, `getLookupProviderStatus`, `testLookupProvider` | — |
| #1001 `feeds` | `listFeeds`, `createFeeds`, `importNewFeed`, `deleteFeeds`, `getFeeds`, `putFeeds`, `listFeedEntries`, `exportFeed`, `getFeedFile`, `putFeedFile`, `appendFeedLines`, `importIntoFeed`, `getFeedResolved`, `listFeedRuns`, `acceptFeedRun`, `discardFeedRun`, `getFeedStatus`, + `getFeedSummaries` | `listFeedChecks`, `getFeedExportSize`, `listFeedPolicyDrops`, `getFeedRun`, `getFeedSchedule` |
| #1001 `feed-providers` | `listFeedProviders`, `createFeedProviders`, `deleteFeedProviders`, `getFeedProviders`, `putFeedProviders`, `checkFeedProviderNow`, `listFeedProviderChecks`, + `applyFeedProviderFiles`, + `probeFeedProviderFiles`, `listFeedProviderListing`, `getFeedProviderResolved`, `getFeedProviderStatus`, `getFeedProviderDiscoveries`, `reviewFeedProviderDiscoveries`, `listFeedProviderSkipped` | `getFeedProviderActivity` (API-only), `backtestFeedProvider` (API-only), `addFeedProviderFile` |
| #1001 `feed-providers-add-url` | — | `addFeedByUrl` |
| #1001 `feed-providers-review` | `listFeedReview` | — |
| #1001 `feed-provider-status` | `listFeedProviderStatus` | — |
| #1001 `feed-presets` | `listFeedPresets`, `installFeedPreset` | — |
| #1001 `feed-formats` | — | `listFeedFormats` |
| #1001 `feed-drafts` | — | `resolveFeedDraft` |
| #1001 `feed-status` | `listFeedStatus` | — |
| #1001 `feed-summaries` | — | + `listFeedSummaries` |
| #1001 `download-modules` | `listDownloadModules` | `resolveFeedProviderDraft` |
| #1002 `bundles` | `listBundles`, `createBundles`, `deleteBundles`, `getBundles`, `putBundles`, `buildBundleNow`, `explainBundle`, `listBundleSafetyFindings`, `getBundleStatus`, + `listBundleSuricataCoverage`, `listBundleVersions` | `listBundlePublicSuffixes`, `listBundlePublicSuffixRules` |
| #1002 `bundle-status` | `listBundleStatus` | — |
| #1002 `preview` | — | `previewQuery` |
| #1002 `safety-findings` | `listSafetyFindingsByReference` | — |
| #1002 `trial-results` | `getTrialResults` | — |
| #1003 `browser-extension` | `listBrowserExtensionBuilds` | — |
| #1003 `browser-lists` | `listBrowserLists` | — |
| #1004 `alerts` | `listAlerts`, `getAlertCounts`, `resolveAlerts`, `deleteAlert`, `getAlert`, `getAlertEvidence`, + `exportAlertEvidence`, `getAlertEvidenceCopy`, `reopenAlert`, `resolveAlert` | `deleteAlerts` |
| #1004 `alert-kinds` | `listAlertKinds` | — |
| #1004 `diagnostics` | `getCoreDiagnostics`, `exportCoreDiagnostics`, `getEdgeDiagnostics`, `exportEdgeDiagnostics`, `listDiagnosticSources` | — |
| #1004 `logs` | `searchLogs`, `getLogTotals`, `getLogRecord` | — |
| #1004 `query-summary` | — | `getQuerySummary` |
| #1005 `attention` | — | `getAttention` |
| #1005 `config-changes` | — | `listConfigChanges` |
| #1005 `coverage` | `getCoverage` | — |
| #1005 `jobs` | `getJobs` | — |
| #1005 `metrics` | `getMetrics` | — |
| #1005 `queues` | `listQueues` | `getQueue` |
| #1005 `rollout` | — | `getRollout` (API-only; per-gateway rollout covered by `getEdgeStatus`) |
| #1005 `top` | — | `getTop` |
