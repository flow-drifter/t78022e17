# Retired UI Test Inventory (#994)

Baseline comparison: `git diff --name-status 471eb437 a03af8c8 -- ui/src ui/scripts/layout.test.mjs`.
Commit `ed73878d` matches `471eb437` identically across all 133 baseline files (0 diffs in `ui/src/**/*.test.*` and `ui/scripts/layout.test.mjs`) and adds the 14 standalone demo browser checks (`ui/console/verify*.mjs`).

## Current disposition at `2beab71f` (#1006)

Sections 1–4 preserve the historical #994 mapping, including its original issue
numbers and deferrals. Use the table here for current status. A path comparison
with `471eb437` found 168 test files in the original scope. Of these, 35 were
unchanged by #1009. The 133 changed paths and their D/M statuses match section 3
exactly. The inventory guard checks the 1,441 indexed definitions and replacement
paths. It cannot establish behavioral equivalence.

The 83 rows marked partial and 68 marked deferred overlap in 58 files. The
following groups account for all 93 distinct files. Counts refer to section 3
rows by former directory. Suite names below are relative to `ui/src/live`
unless otherwise marked. A replacement suite covers the named behavior only.
The [live audit](LIVE-PARITY.md) separates isolated Core tests, browser checks
with stubs and remaining integration work.

| Former areas | Files | Replacement evidence and limits |
| --- | ---: | --- |
| api, components, lib | 10 | `src/api/events-invalidation.test.tsx`, `src/api/limits.test.ts`, `nested-create.test.tsx`, `console/theme.test.ts` and `console/routing.test.ts` cover refresh, bounds, resource creation, contrast and routes. Legacy schema controls, manually chosen creation IDs and the previous shell are retired. Failed refetch and dismissal across all editors remain shared checks. |
| alerts, safety-checks | 6 | `alert-findings.test.tsx` compares the 92-kind fixture with OpenAPI. `alerts-evidence-parity.test.tsx`, `alert-traffic-actions.test.tsx` and the embedded alert journey cover copies, links and writes. Use Alerts and bundle findings instead of the old safety report. Partial logging coverage followed in #1389 at `0a257ac9`. |
| attention, overview, queues, status | 6 | `telemetry.test.tsx` covers work without alerts, watched conditions, queue history and job invalidation. `src/api/jobs-order.test.tsx` covers ordering and missed reports. The popover, detailed retry dashboard and chart wall were retired. |
| bundles, check | 4 | `bundles-parity.test.tsx`, `check-and-build-status.test.tsx` and `profile-safety-and-check.test.tsx` cover conflict handling, build progress and checks. The embedded test observes a real bundle event. The general simulator was retired. |
| devices, edges, unifi | 7 | `clients-inventory-activity-nav.test.tsx`, `unifi-writes.test.tsx`, `edges-settings-controller.test.tsx` and `queries-alerts-scope.test.tsx` cover identity, access, cleanup, activation and historical links. `console/art.test.tsx` and `device-thumbnails.test.tsx` cover cached thumbnails and their fallback (#1388). Real controller drift and readback remain unverified. |
| diagnostics, dnssec, queries | 8 | `diagnostics-parity.test.tsx`, `queries-investigation.test.tsx`, `query-inspector-parity.test.tsx` and `permanent-rule-precedence.test.tsx` cover paging, timing, lookup traces, DNSSEC and rule scope. Standalone DNSSEC results were retired. |
| feed-providers, presets | 8 | `provider-checks-and-status.test.tsx` distinguishes unavailable status from health. This audit restores the recovered-row assertion after Retry. Also see `provider-discoveries-and-drafts.test.tsx`, `provider-files-and-exclusions.test.tsx` and `provider-source-and-presets.test.tsx`. Presets moved into editors. Advanced schedule planning remains API-only (#1278). |
| feeds | 18 | `feeds-import-and-editor.test.tsx` covers file choice, stale reads on reopen, version conflict, reconnect, inline lines and comments. `feeds-policy-and-history.test.tsx` covers rejection and run selection. `src/api/events-coalesced.test.tsx` covers bursts. The embedded test saves and reloads a manual rule. External provider timing remains unverified. |
| lan-ca, settings | 8 | `administration.test.tsx` derives restart paths from OpenAPI. `auth.test.tsx`, `settings-and-resources.test.tsx`, `backup-recovery.test.tsx` and `lanca-rotation.test.tsx` cover sessions, downloads, lost responses, conflicts and retry. The public downloads field was retired. Core retains the API setting. See #1401 and PR #1402 for proxy guidance and regression tests. Host restart and trust renewal remain integrated checks. |
| lookup-providers, upstreams | 3 | The old self-test reload case concerned a provider reloading during Test now. `network-lookups.test.tsx` checks 409, Retry and success. This audit restores refusal-code checks in `src/test/contract-frames-and-answers.test.ts`. `dns-groups.test.tsx` checks protocol changes and preset detach. See #1364 for dataset replacement. |
| profiles, temporary-allows | 5 | `profile-trials-and-overview.test.tsx`, `profile-links-and-access.test.tsx` and `temporary-allow.test.tsx` cover membership, trial actions, expiry and pending or refused grants. Use Queries for trial detail. Physical grant acknowledgement and trial capture remain integrated checks. |
| proxies, secrets, sqs-queues, trust-stores | 5 | `nested-create.test.tsx`, `secrets-and-trust-stores.test.tsx`, `queues.test.tsx` and `trust-stores.test.tsx` cover dependency creation and validation. External secret, proxy and queue failures still need integrated verification. |
| pages | 5 | `publication-and-filters-parity.test.tsx` and the package checks cover metadata and both downloads. Browser installation is outstanding. Feed rename moved to Settings. Inline interaction remains under #1006. See `telemetry.test.tsx` and `ui/scripts/live-core.test.mjs` for metrics and mixed workflows. |

The layout rows in section 1 are separate from the section 3 partial counts.
`ui/scripts/layout.test.mjs` now includes populated Client Devices at both
phone widths and threshold lines in both themes. The earlier empty-state
checks alone do not cover populated networks, secrets or DNSSEC. Keep the
remaining cross-application interaction matrix in #1006 open.

## Historical summary

- **Removed test files (`D`):** 130
- **Modified test files (`M`):** 3 (`ui/scripts/layout.test.mjs`, `ui/src/lib/misc.test.ts`, `ui/src/lib/provenance.test.ts`)
- **Total baseline test / subtest definitions inventoried:** 1441 (top-level `it`/`test`/`it.each` definitions; parameterised `it.each` blocks and the dynamic `t.test(description)` helper in `layout.test.mjs` are counted once each)
- **Blanket skips:** 0 (`ui/src/test/inventory.test.ts` enforces zero `.skip`/`.todo`/`.only`/`.skipIf`/`.runIf`, `x(describe|it|test)`, option-object skips, and `t.skip`/`ctx.skip` across all test files under `ui/{src,console,demo,dev,scripts}`)
- **Live Core integration gate:** Completed following #993 (`167c74dc`). Live authentication, first-run setup, password policy, session expiry/logout, per-account theme, real HTTP reads/writes/409 conflicts/422 inline validation, WebSocket event refresh & reconnect resync, delayed `edge_activation_failed`, in-flight `Load more` guards, 26-route parity + `Object.prototype` safety, and embedded live `ui/dist` CSP/asset/demo-isolation verification are restored and verified separately from demo suites; screen-specific live feature wiring remains tracked in #995–#1005.

### Restored suites added in #994 (and live suites from #993)

| Suite | Scope |
| --- | --- |
| `ui/src/live/live-integration.test.tsx` | Live shell title/WS badge/open-alert count/plain-HTTP/Ctrl+K finder, non-session 401/403 preservation, `GET /identity` bootstrap gating & `X-Picket-Dataset` write headers, same-version reconnect silence, Administration password policy/autocomplete/403/429/refetch, live Alerts in-flight `Load more` guard, and API-error demo-isolation |
| `ui/src/api/paged-lists-fresh.test.tsx` | Static guard ensuring every production `fetchNextPage()` control across `ui/src/{api,features,live}` disables on `isFetching` |
| `ui/src/live/auth.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/scripts/live-core.test.mjs` | Live Core auth/session/logout/theme, live writes/409/422/activation alerts/dataset replacement, and real `picket-core` binary E2E (landed in #993) |
| `ui/src/api/availability-not-built.test.tsx` | Unbuilt endpoint/series detection, partial `fetchChart`, `useMetrics` failed-refresh retention |
| `ui/src/api/events-coalesced.test.tsx` | Coalesced `alert` and `feed_run` bursts, 4-page `ALERT_PAGES_GAP_MS` storm throttling, single-refetch per list, manual-file staleness, defensive parsing |
| `ui/src/api/events-invalidation.test.tsx` | Feed/provider invalidation, first-open refresh, `keptByEvents` key map, in-flight bursts, Load more preservation, `useEventStream` 4401/1006/timeout/recovery/suppression lifecycle |
| `ui/src/api/paged-list.test.tsx` | `withNewest`, `pruned`, `usePagedList` polling/focus/reconnect/recovery, Load older errors, 4xx non-retry |
| `ui/src/api/limits.test.ts` | Captured Core parameter bounds contract and OpenAPI `queryRange`/`rangeProblem` checks |
| `ui/src/api/jobs-order.test.tsx` | `JobsView` epoch/sequence reconciliation, `resyncFence`, foreign-epoch bursts, replacement verification, 50-report retained-job cap, `dropped > 0` invalidation, plus production `useJobs` 408 timeout, 503 retry, buffered-old-first, tie-breaker retry, and foreign-epoch-during-retry |
| `ui/src/features/network/references.test.ts` | Upstream/group/zone consumers, transport/member/cross-check independence, canonical IPs/ports/DNS names, proxy endpoints, UniFi reasons |
| `ui/src/features/queries/search-and-waterfall.test.ts` | Data-layer bounded query & diagnostics URL parsing (`src/features/queries/search.ts`), legacy `?qname=`, prototype-key safety, resolver race waterfall outcomes |
| `ui/src/features/edges/facts-and-feeds.test.ts` | Edge conditions/releases/history/verdict RAM, feed state precedence, export mismatch rules, lookup scope refusals |
| `ui/src/lib/pem-and-ids.test.ts` | PEM trust-store validation, LAN CA root decoding & exact SHA-256 fingerprint, entity/profile IDs, strict IP validation, OpenAPI lookups |
| `ui/console/metrics-catalog.test.tsx` | OpenAPI `MetricSeries` `x-picket-series` metadata, exact 137-series accounting, per-surface chart ownership, and rendered `SystemStatus`/`EdgePerformance` telemetry |
| `ui/console/theme.test.ts` | Dark & light WCAG contrast palettes (4.5:1 text, 3:1 UI, primary/destructive buttons, 12%-tinted pill compositing, tracked shortfalls #1015/#1025/#1039), token parity, `PROFILE_COLOUR` classes |
| `ui/console/routing.test.ts` | Page/icon registry parity, console & live `go`/`go.link` & `settingIndex` target validation, live `readLiveRoute`/`livePathOf` round-trips & `Object.prototype` safety, retained 72h preset/custom/zoomed URL windows, manual-feed gate exclusion |
| `ui/console/model-policy.test.ts` | Schema-derived Core port defaults, normalized MACs, station-linked query bucketing, 5-format feed import/export & lossless editing, safety rules, DNS groups, proxy/SQS validation, 24h delivery gaps |
| `ui/console/components.test.tsx` | `BrowserIntegration` (including available Brave ZIP & Firefox Unsigned XPI fixture), `Backup`, `LanCA`, `SystemStatus`, `TimePicker` bounds, `useDiscardPrompt` dirty-draft guards, `revealSetting` focus |
| `ui/scripts/layout.test.mjs` | Both embedded live `ui/dist` (demo-marker scan, external assets/licences, stubbed Core HTTP/WS sign-in/writes/422/theme/WS refresh/error isolation/logout, all 26 live desktop routes + prototype routes, touch-enabled 320px/390px populated phone checks with query/feed/provider rows, failed provider check detail, timestamps, tapped inspectors, and tapped mobile drawer, separate 320px/390px live empty-state checks, clipped-status and missing-fixture negative checks) and demo `dist-demo` (10 demo suites plus shared live+demo IME checks under Core CSP with strict zero-network isolation) |
| `ui/src/test/inventory.test.ts` | Machine check that all 133 baseline files are uniquely inventoried without raw placeholders, replacement paths exist, and zero skipped tests exist |

## 1. Original `ui/scripts/layout.test.mjs` scenarios (`471eb437` / `ed73878d`)

All 24 top-level `test()` entries from `471eb437` (the first test runs the inner dynamic `L85` form-alignment subtest loop, which §3/§4 count as the 25th definition).

| Original test | Disposition | Replacement | Notes |
| --- | --- | --- | --- |
| side-by-side fields align their labels and controls and stack on phones | Restored (layout) + Partial retired | `ui/scripts/layout.test.mjs` | Redesigned console uses single-column inspector panels (400px desktop, full-width phone) verified with zero overflow at 320px/390px in layout.test.mjs; legacy /new/proxy and /check two-column dialog rows retired. |
| registered pages and their linked tabs share the desktop shell gutters and title typography, their controls show the pointer, and the demo answers every read | Restored (live + demo layout) | `ui/scripts/layout.test.mjs` | All 26 redesigned pages verified across both embedded live ui/dist (stubbed Core HTTP/WS responses, pointer cursors, container/cell bounds) and demo dist-demo (titles, 21px h1 typography, zero overflow, pointer cursors, zero network traffic) in layout.test.mjs. |
| chart headings, technical text and standalone status messages use the shared type scale | Partial (h1 typography restored; chart/status type-scale checks retired) | `ui/scripts/layout.test.mjs` | Console 21px h1 typography across all 26 pages verified in layout.test.mjs; Recharts axis ticks and legacy /dnssec status retired (ui/console/DEMO-GAPS.md §1). |
| panel tables meet the border while filters, empty states and nested grids keep their gutters | Partial retired + Covered (demo verify) | `ui/console/verify.mjs` | Redesigned full-bleed workspace table and empty states verified in verify.mjs and verify-review.mjs. |
| dense tables fit on either side of the sidebar breakpoint and expose their folded details | Partial (container/cell bounds restored; folded details in verify-volume.mjs) | `ui/scripts/layout.test.mjs` | Dense tables (#upstreams, #queries, #clients, #feeds) verified for container/cell bounds at 640px, 768px, and 1024px in layout.test.mjs and folded detail rows in verify-volume.mjs; standalone /safety-checks table retired (ui/console/DEMO-GAPS.md §1). |
| the profile selector, its popup and row actions stay within a phone viewport | Partial (phone controls/drawer bounds) + Partial retired | `ui/scripts/layout.test.mjs` | Touch-enabled 320px/390px live and demo controls, tapped mobile drawer, and zero horizontal overflow verified in layout.test.mjs; legacy /check profile selector popup, /secrets row Replace action, and /history change rows retired (ui/console/DEMO-GAPS.md §1). |
| presets, a group's preset members and the new-group dialog fit a phone viewport (#12) | Restored (layout) + Covered (demo verify) + Partial retired | `ui/scripts/layout.test.mjs` | Phone fit for #upstreams and inspector settings verified in layout.test.mjs and verify-management.mjs; standalone ?presets= catalogue retired (ui/console/DEMO-GAPS.md §1). |
| a settings page shows its cards beside the open part, and a phone brings the part a tap opens into view | Retired + Covered (layout) | `ui/scripts/layout.test.mjs` | Legacy step-card settings navigation was retired in favour of unified grouped Settings and inspector Settings tabs (ui/console/DEMO-REVIEW.md §1); phone fit verified in layout.test.mjs. |
| Find a setting brings the setting into view, and its button fits the narrowest phone | Restored (layout + unit) | `ui/scripts/layout.test.mjs` | Ctrl+K global search, 320px top bar fit, field focus, and manual-feed exclusion for Change limit restored in layout.test.mjs, console/routing.test.ts, and verify-settings.mjs. |
| a record, a result or an update opens beside the place on the page it was chosen at, and closing it leaves that place | Restored (layout) | `ui/scripts/layout.test.mjs` | Table scroll preservation when opening/closing the right-hand inspector restored in layout.test.mjs; standalone /dnssec and /system/queues tables retired (ui/console/DEMO-GAPS.md §1). |
| the secret picker is a dialog on a desktop and a full-height sheet at phone width, its long list scrolling (#122) | Covered (demo verify) | `ui/console/verify-volume.mjs` | Long searchable pickers and nested creation panels verified in verify-volume.mjs and verify-creation.mjs. |
| a long edge name fits the Overview's traffic and the expanded Query Log filter grid | Covered (demo verify) | `ui/console/verify-volume.mjs` | Large inventories and narrow headers verified in verify-volume.mjs and verify-review.mjs. |
| feed collection filters survive reload and Back, and clearing restores the unfiltered URL | Restored (layout) | `ui/scripts/layout.test.mjs` | Feed text and Provider quick-filter counts, Back/Forward selection preservation, reload persistence, and clearing back to full unfiltered row count restored in layout.test.mjs. |
| Back discards a pending feed filter when only the list view changes | Retired (no debounced pending filter) + Back/Forward restored | `ui/scripts/layout.test.mjs` | Redesigned console commits filter edits without a separate pending-debounce buffer; Back/Forward filter restoration and draft discard prompts are verified in layout.test.mjs and verify-review.mjs. |
| feed filters wait for IME composition to finish | Restored (layout + unit) | `ui/scripts/layout.test.mjs`, `ui/console/components.test.tsx` | ListSearch defers `onChange` and URL `q` / fetch updates until `compositionend`, verified across demo feeds, live diagnostics, and unit tests. |
| Back abandons an active IME composition and restores the previous feed filter | Restored (layout + unit) | `ui/scripts/layout.test.mjs`, `ui/console/components.test.tsx` | Browser Back during active IME composition detaches the composing input, discards trailing completions, and restores the previous URL filter cleanly in demo, live, and unit tests. |
| desktop object links, numeric columns and primary actions use the same presentation | Covered (demo verify + layout) | `ui/scripts/layout.test.mjs` | Consistent page headings, controls, and table presentation verified in layout.test.mjs and verify-volume.mjs. |
| linked Settings tabs stay visible and the resolver choice labels both its parts | Covered (demo verify) | `ui/console/verify-coverage.mjs` | Global settings navigation, resolver group choice, and unsaved discard prompt verified in verify-coverage.mjs, verify-settings.mjs, and console/components.test.tsx. |
| phone actions, badges and provider timestamps stay in their own table cells | Restored (live + demo phone bounds, badges, timestamps, failed check detail) + Partial retired | `ui/scripts/layout.test.mjs` | Touch-enabled 320px/390px live checks verify rendered rows, status badges, and timestamps without cell or text clipping across /queries, /feeds (Checks failing), /providers (Failing + tapped inspector failed check detail, error text, and timestamp tooltip), /alerts, and /unifi, plus negative checks for clipped status labels and missing fixtures, alongside demo phone table bounds; legacy /new/edge approval link wrapping and /profiles inline Duplicate action / row disclosure retired. |
| the Queues demo opens a queue detail using the selected drop window | Retired | `ui/console/components.test.tsx` | Standalone /system/queues lane detail sheet retired into System status → Background jobs (ui/console/DEMO-REVIEW.md §1, §2). |
| scrollbar changes and overlays preserve the background on long and short pages | Restored (layout) | `ui/scripts/layout.test.mjs` | Classic-scrollbar background stability (`shift <= 0.5px`) while toggling floating menus restored in layout.test.mjs. |
| the lookup provider edge selector and Theme leave the page scrollbar usable | Restored (layout) | `ui/scripts/layout.test.mjs` | Classic-scrollbar stability and unchanged clientWidth on Theme/Account menus restored in layout.test.mjs. |
| UniFi demo shows the moved console at its current port and keeps the earlier port with the alert | Covered (demo verify) + Deferred (#997 live) | `ui/console/verify-review.mjs` | Recorded evidence vs current device state verified in verify-review.mjs and demo/unifi.test.ts; live Core UniFi icon/history endpoints wait on #997. |
| Protect lists and their editors fit a phone and keep the chosen device in scope | Partial (demo populated lists; live populated /unifi + /profiles + empty /clients, /networks) | `ui/scripts/layout.test.mjs` | Demo 320px/390px phone checks cover populated #networks, #clients, #unifi, #profiles, and profile Settings; live touch-enabled 320px/390px checks cover populated /unifi, /profiles (tapped Settings tab), and /zones, with /clients and /networks checked in the separate live empty-state phone suite (populated live client/network list-to-detail device-scope round-trips are not exercised here). |

## 2. Trimmed helper tests (`ui/src/lib/misc.test.ts` and `ui/src/lib/provenance.test.ts`)

| Trimmed subtest | Disposition | Replacement | Notes |
| --- | --- | --- | --- |
| reads bounded feed and provider filters from linked URLs | Partial (data layer; console readRoute #995/#1004) | `ui/src/features/queries/search-and-waterfall.test.ts` | Bounded query/diagnostics URL parameter validation restored at the data layer in search-and-waterfall.test.ts (`src/features/queries/search.ts`); console `readRoute` (`ui/console/app.tsx`) does not bound `q`/filters yet (tracked in #995/#1004; legacy explicit match modes retired per ui/console/DEMO-REVIEW.md §1). |
| DNSSEC coverage shares: adds up to 100 % with queued and not-logged answers | Retired | `ui/src/features/dnssec/results-events.test.ts` | Standalone /dnssec coverage share breakdown retired with the standalone DNSSEC results page (ui/console/DEMO-GAPS.md §1); latest check stays in Queries and event invalidation in results-events.test.ts. |
| DNSSEC coverage shares: treats the logged answers as the whole when lost heartbeats make not-logged negative | Retired | `ui/src/features/dnssec/results-events.test.ts` | Retired with standalone DNSSEC coverage breakdown (ui/console/DEMO-GAPS.md §1). |
| offers no window longer than the retention | Partial (fixed 72h cap; configurable retention #996/#1013) | `ui/console/routing.test.ts` | Fixed 72-hour ceiling and >= 1-minute span enforcement verified in console/routing.test.ts (readQueryWindow) and console/components.test.tsx (TimePicker); tying the picker ceiling to Core's configurable retention setting waits on #996/#1013. |
| marks locally administered and Hyper-V MACs | Retired / Gap (#997) | `ui/console/model-policy.test.ts` | Redesigned console omits locally-administered and Hyper-V MAC classification badges; seeded normalized MAC format is checked in console/model-policy.test.ts and demo/unifi.test.ts, and live MAC handling parity is tracked in #997. |
| ignores Object.prototype keys in ?tab= | Restored (data layer + layout) | `ui/scripts/layout.test.mjs` | Object.prototype key safety verified in search-and-waterfall.test.ts, references.test.ts, and both page-level (#__proto__, #constructor, #toString) and tab-level (#profiles/default/__proto__, #profiles/default/constructor) browser hash routes in ui/scripts/layout.test.mjs. |
| `ui/src/lib/provenance.test.ts` (all 8 tests) | Covered (existing) | `ui/src/lib/provenance.test.ts` | All 8 tests kept; only type import updated to `SchemaProvenance`. |

## 3. Complete File and Subtest Mapping (all 133 baseline files, 1,441 test definitions)

| Status | Baseline file | Tests | Disposition | Replacement / Tracking | Notes |
| --- | --- | ---: | --- | --- | --- |
| `M` | `ui/scripts/layout.test.mjs` | 25 | Restored (live ui/dist + demo dist-demo + 14 demo verify + retired) | `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-settings.mjs`, `ui/console/verify-volume.mjs` | 18 CSP/Playwright tests in ui/scripts/layout.test.mjs cover both the embedded live Core build (ui/dist: asset/demo-isolation audit, all 26 live desktop routes, unknown/prototype routes, touch-enabled 320px/390px populated phone checks for queries/feeds/providers with failed check detail and timestamps plus tapped inspectors and mobile drawer, separate 320px/390px live empty-state checks, clipped-status and missing-fixture negative checks, stubbed HTTP writes/422/theme/WS refresh/error isolation/logout, extension update links/Edge origins, and live IME deferral/Back abandonment) and the standalone demo build (dist-demo: all restored console suites including IME deferral/Back abandonment with strict zero-network isolation), plus ui/scripts/live-core.test.mjs against picket-core and 14 standalone demo verify suites; per-test mapping in §1. |
| `D` | `ui/src/api/availability-not-built.test.tsx` | 4 | Restored (data layer; live metrics screens #1005) | `ui/src/api/availability-not-built.test.tsx`, #1005 | Unbuilt endpoint/series detection, partial chart fetch, and useMetrics non-retry checks restored at the data layer against ui/src/api/availability.ts and ui/src/api/queries/metrics.ts; live metrics chart screens wait on #1005. |
| `D` | `ui/src/api/events-coalesced.test.tsx` | 9 | Restored (data layer + live Alerts) | `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx` | All 9 coalesced alert and feed_run capture, single-refetch, invalidation, manual-file staleness, and defensive-parsing tests plus the 4-page ALERT_PAGES_GAP_MS alert storm test restored against ui/src/api/events.ts and ui/src/api/queries/alerts.ts, with live Alerts WS refresh verified in live-flows.test.tsx, live-integration.test.tsx, and layout.test.mjs. |
| `D` | `ui/src/api/events-feed-lists.test.tsx` | 2 | Restored (data layer; live Feeds screen #1001) | `ui/src/api/events-invalidation.test.tsx`, #1001 | Feed/provider list invalidation on feed_run/alert, unknown config event ignore, and live feed discovery refresh restored via useEntities + useEventStream; live Feeds screen wiring waits on #1001. |
| `D` | `ui/src/api/events-first-open.test.tsx` | 2 | Partial (data layer + live first-open; socket-down bundle polling #1002) | `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1002 | First-open refresh for bundle status, alerts, and identity plus reconnect resync restored in events-invalidation.test.tsx and live-flows.test.tsx; production socket-down bundle-status polling (removed with ui/src/features/bundles/data.ts) waits on live bundle build wiring in #1002. |
| `D` | `ui/src/api/events-kept-fresh.test.tsx` | 4 | Restored (data layer + live WS refresh) | `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs` | First-open refresh counts (open-alerts badge, alert list, feed statuses, manual feed metadata excluding manual file content — consolidated into one multi-query test) and full keptByEvents key-map audit restored, with live open-alerts badge and bundle-status WS updates verified in live-integration.test.tsx and live-core.test.mjs. |
| `D` | `ui/src/api/events-reads-in-flight.test.tsx` | 6 | Restored (data layer + live Alerts) | `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx` | All 6 in-flight read preservation, rapid-burst anti-starvation, overlapping-filter dedupe, in-flight Load more, failed-read trailing refresh, and invalidateAll replacement tests restored, with live Alerts in-flight Load more gating verified in live-integration.test.tsx. |
| `D` | `ui/src/api/events-socket-state.test.tsx` | 1 | Restored (data layer + live shell) | `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx` | useEventStream / useConnection lifecycle restored including open/unmount/disabled, 4401 expiry & reconnect suppression, 1006 session confirmation & backoff reconnect, stalled sessionCheck timeout abort, open-time session recovery, and live Connecting/Reconnecting shell indicator. |
| `D` | `ui/src/api/failed-refresh.test.tsx` | 1 | Restored (data layer; live metrics screens #1005) | `ui/src/api/availability-not-built.test.tsx`, #1005 | useMetrics preserves loaded chart series when a refresh fails and recovers on refetch; live metrics screens wait on #1005. |
| `D` | `ui/src/api/limits.test.tsx` | 3 | Restored (data layer) + Partial retired | `ui/src/api/limits.test.ts` | Captured Core limit contract and OpenAPI queryRange/rangeProblem checks restored; backtest form UI check retired with legacy provider backtest tab (ui/console/DEMO-REVIEW.md §2). |
| `D` | `ui/src/api/paged-list-errors.test.tsx` | 5 | Restored (data layer + live Alerts/Diagnostics; live Query Log #1004) | `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1004 | All 5 behaviours restored across 4 HTTP-backed tests in paged-list.test.tsx (Load-older error retention/retry, combined list+detail failed-refetch preservation, 4xx non-retry under makeQueryClient, and 1-page then 2-page focus refresh), plus live Diagnostics/Alerts error recovery in live-flows.test.tsx; live Query Log wiring waits on #1004. |
| `D` | `ui/src/api/paged-list.test.tsx` | 29 | Restored (data layer + live Diagnostics) | `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx` | All 29 withNewest, pruned, and usePagedList refresh/poll/reconnect/abort/recovery behaviours restored across 28 hook tests (plus 4 HTTP-backed tests from paged-list-errors, 32 total), with live Diagnostics using usePagedList verified in live-flows.test.tsx. |
| `D` | `ui/src/api/paged-lists-fresh.test.tsx` | 1 | Restored (unit + live) | `ui/src/api/paged-lists-fresh.test.tsx`, `ui/src/live/live-integration.test.tsx` | Static source guard in ui/src/api/paged-lists-fresh.test.tsx enforces that every production fetchNextPage() button across ui/src/{api,features,live} disables on isFetching (fixed in ui/src/live/alerts.tsx), paired with a live Alerts in-flight refresh test in ui/src/live/live-integration.test.tsx. |
| `D` | `ui/src/components/layout/core-changes.test.tsx` | 9 | Restored (live + unit) | `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx` | Live Core version-upgrade banner, dataset-replacement banner and resync without auto-reload, same-version reconnect silence, bootstrap gating until GET /identity settles with Retry, and X-Picket-Dataset header on live writes are all restored across live-flows.test.tsx, live-integration.test.tsx, reads-replaced.test.tsx, and paged-list.test.tsx. |
| `D` | `ui/src/components/layout/shell.test.tsx` | 11 | Restored (live + layout) + Partial retired | `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts` | Live document title tracking, open-alerts sidebar badge and WS updates, live Connecting/Reconnecting indicator, session sign-in/expiry/logout flows, and non-session 401/403 preservation are restored across live-integration.test.tsx, auth.test.tsx, and layout.test.mjs; legacy lazy-route chunk-reload ErrorBoundary was retired with single-bundle Vite routing. |
| `D` | `ui/src/components/patterns/create-dialog-ids.test.tsx` | 3 | Restored (unit) + Partial retired | `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-creation.mjs` | ID/DNS-label derivation rules restored in ui/src/lib/pem-and-ids.test.ts; redesigned console generates hidden UUIDs for most entities and reserves readable DNS keys for profiles (ui/console/DEMO-GAPS.md §1, ui/console/DEMO-REVIEW.md §1). |
| `D` | `ui/src/components/patterns/drafts-control-text.test.tsx` | 1 | Restored (unit + demo verify) | `ui/console/components.test.tsx`, `ui/console/verify-review.mjs` | Dirty-draft discard guard restored in ui/console/components.test.tsx and console import/editor flows in verify-review.mjs; retired legacy FormTextField JSON map widget. |
| `D` | `ui/src/components/patterns/drafts-failed-refetch.test.tsx` | 4 | Partial (unit + live admin; remaining editors #1001) | `ui/src/api/paged-list.test.tsx`, `ui/console/components.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1001 | Failed-refetch data preservation is tested at the query layer and live Administration settings pin base_version across background refreshes in live-flows.test.tsx; live feed/config editor draft retention across background refetch failures waits on #1001. |
| `D` | `ui/src/components/patterns/drafts-tabs-and-sheets.test.tsx` | 1 | Covered (demo verify) | `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs` | Draft survival across inspector tab switches is verified in verify-review.mjs and verify-management.mjs. |
| `D` | `ui/src/components/patterns/edit-form-follows-saved.test.tsx` | 1 | Covered (existing + live 409 conflict; feature editors #996/#1001) | `ui/src/lib/merge.test.ts`, `ui/src/live/live-flows.test.tsx`, #996 | Three-way merge semantics remain tested in ui/src/lib/merge.test.ts and live Administration 409 conflict reload/overwrite flows are verified in live-flows.test.tsx; remaining live config editors wait on #996/#1001. |
| `D` | `ui/src/components/patterns/form-text-fields.test.tsx` | 2 | Retired | — | Legacy schema-form raw JSON/key-value FormTextField component retired; redesigned console uses typed controls in ui/console/manage.tsx and ui/console/actions.tsx (ui/console/DEMO-REVIEW.md §1). |
| `D` | `ui/src/components/patterns/id-follows-name.test.tsx` | 2 | Restored (unit) + Partial retired | `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs` | Hidden UUIDs replaced user-entered slug IDs on creation; profile DNS-name derivation and ID helpers are tested in pem-and-ids.test.ts and verify-management.mjs (ui/console/DEMO-GAPS.md §1). |
| `D` | `ui/src/components/patterns/keep-my-changes.test.tsx` | 2 | Covered (existing) | `ui/src/lib/merge.test.ts` | Coupled-field three-way merge semantics (mergeKeepingMine / COUPLED_FIELDS) remain covered in ui/src/lib/merge.test.ts. |
| `D` | `ui/src/components/patterns/overrides.test.tsx` | 4 | Covered (existing + demo verify) | `ui/src/features/lists/inherit.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-management.mjs` | Override computation and reset logic remain in inherit.test.ts; pending vs committed override resets and override filters are covered in verify-consistency.mjs and verify-management.mjs; bulk override comparison dialog deferred (ui/console/DEMO-REVIEW.md §2). |
| `D` | `ui/src/components/patterns/patterns.test.tsx` | 30 | Partial (unit + layout + retired) | `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs` | Draft discard prompts, accessible labels, pagination, keyboard focus, and responsive tables are covered across console/components.test.tsx, layout.test.mjs, verify-review.mjs, and verify-volume.mjs; retired legacy CollectionTable disclosure rows, PairBadge, and step-card components (ui/console/DEMO-REVIEW.md §1). |
| `D` | `ui/src/components/schema-form/schema-form.test.tsx` | 17 | Partial (unit + retired) | `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts` | Schema classification, defaults, and provenance remain tested in schema.test.ts, provenance.test.ts, and model-policy.test.ts; generic auto-generated SchemaForm component was replaced by typed console editors (ui/console/DEMO-REVIEW.md §1). |
| `D` | `ui/src/features/alerts/alerts.test.tsx` | 49 | Partial (live Alerts + demo verify; full alert kinds/actions #1004) | `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, `ui/src/api/events-coalesced.test.tsx`, #1004 | Live Core alert pagination, in-flight Load more guard, resolve/reopen/delete, manual vs automatic history labels, delayed activation failures, and coalesced event refresh are verified in live-flows.test.tsx, live-integration.test.tsx, and events-coalesced.test.tsx; bulk resolve/delete and three separate alert sub-tabs were retired (ui/console/DEMO-GAPS.md §1); remaining alert kinds/actions wait on #1004. |
| `D` | `ui/src/features/alerts/evidence.test.tsx` | 24 | Partial (unit + demo verify + deferred #1004) | `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004 | Evidence ordering, in-flight Load more invalidation, retained copies, Base64 DNS wire export, and current-list check are covered; live point-in-time snapshot export and real alert evidence pagination wait on #1004. |
| `D` | `ui/src/features/alerts/findings.test.tsx` | 16 | Partial (demo verify + deferred #1002/#1004) | `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004 | Safety overlap alerts, wire-mismatch evidence, and alert links are covered in console tests; live finding detail payloads and PSL/cold-share alert rendering wait on #1002/#1004. |
| `D` | `ui/src/features/alerts/fix.test.tsx` | 8 | Partial (demo verify + deferred #1004) | `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004 | Corrective alert actions (accept/discard held update, linked gateway/device/query/feed navigation) are covered in demo suites; live Core action verification waits on #1004. |
| `D` | `ui/src/features/alerts/kinds.test.ts` | 10 | Deferred (#1004 live) | `ui/src/test/fixtures/alert-kinds.json`, #1004 | Old static 83-kind label map was removed with legacy alerts/kinds.ts; verifying redesigned alert labels/areas against Core's /alert-kinds catalogue belongs to #1004. |
| `D` | `ui/src/features/attention/attention.test.tsx` | 8 | Partial (demo verify + retired) | `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005 | Legacy top-bar attention popover was simplified to the Overview 'Needs attention' preview (up to four open alerts with full open count) and sidebar alert badge (ui/console/DEMO-REVIEW.md §1); live attention counts wait on #1005. |
| `D` | `ui/src/features/bundles/build-now.test.tsx` | 9 | Partial (unit + demo verify + deferred #1002) | `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002 | Job report ordering and missed-end detection are restored in jobs-order.test.tsx; rebuild-pending and Build now flows are in verify-trials.mjs; live Core build tracking waits on #1002. |
| `D` | `ui/src/features/bundles/bundles.test.tsx` | 9 | Partial (unit + demo verify + deferred #1002) | `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002 | Bundle source-feed compatibility, creation, editing, and dependency checks are in model-policy.test.ts and verify-management.mjs; live Core saves/conflicts wait on #1002. |
| `D` | `ui/src/features/bundles/pages.test.tsx` | 27 | Partial (demo verify + deferred #1002 + retired) | `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002 | Bundle overview, IDS Suricata downloads/coverage, and rebuild flows are covered; bundle description field, per-gateway delivery table, and legacy tab redirects retired (ui/console/DEMO-GAPS.md §1); live API writes wait on #1002. |
| `D` | `ui/src/features/bundles/tiering-and-stats.test.tsx` | 1 | Retired | — | Bundle shard/tiering dry-run inspection under Advanced was retired from normal operation (ui/console/DEMO-REVIEW.md §1). |
| `D` | `ui/src/features/check/check.test.tsx` | 14 | Partial (existing + demo verify + retired) | `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998 | Standalone /check page and full simulator were simplified to 'Check a name' inside Profile Overview and Bundle Overview (ui/console/DEMO-GAPS.md §1); core preview logic remains in preview.test.ts; live Core Explain wiring waits on #998/#1002. |
| `D` | `ui/src/features/devices/devices.test.tsx` | 8 | Partial (demo verify + deferred #997/#998) | `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997 | Client/UniFi device inventories, activity links, and unassigned device retention are covered in verify-assignment.mjs and verify-management.mjs; live device reads and /devices/$id redirect parity wait on #997/#998. |
| `D` | `ui/src/features/devices/names.test.tsx` | 1 | Partial (unit + deferred #997) | `ui/console/model-policy.test.ts`, `ui/demo/unifi.test.ts`, #997 | Device naming and normalized MAC fallback are exercised in model-policy.test.ts and demo/unifi.test.ts; live multi-controller name precedence waits on #997. |
| `D` | `ui/src/features/devices/picker.test.tsx` | 1 | Retired | — | Legacy standalone /check device picker was retired alongside the full query preview simulator (ui/console/DEMO-GAPS.md §1). |
| `D` | `ui/src/features/diagnostics/diagnostics.test.tsx` | 13 | Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) | `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004 | Live Core/edge diagnostics loading, offline-gateway gating, export, and error recovery are verified in live-flows.test.tsx, layout.test.mjs, and live-core.test.mjs; data-layer URL parsing restored in search-and-waterfall.test.ts (console readRoute bounding waits on #995/#1004); remaining diagnostic filters/streaming polish wait on #1004. |
| `D` | `ui/src/features/dnssec/dnssec.test.tsx` | 23 | Partial (existing + demo verify + retired) | `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999 | Standalone /dnssec results table retired in favour of Alerts and Latest DNSSEC check in Queries (ui/console/DEMO-GAPS.md §1, ui/console/DEMO-REVIEW.md §1); DNSSEC event invalidation stays in results-events.test.ts; audit settings and cross-check independence are verified in verify-dns.mjs; live Core DNSSEC integration waits on #999. |
| `D` | `ui/src/features/edges/edges.test.tsx` | 61 | Partial (unit + demo verify + deferred #997) | `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997 | Edge condition/release/history wording and verdict RAM calculations restored in facts-and-feeds.test.ts; enrolment, settings, flush cache, and Guard status covered in verify*.mjs; manual edge update UI retired to CLI (ui/console/DEMO-GAPS.md §1); live Core edge writes wait on #997. |
| `D` | `ui/src/features/feed-providers/backtest-fields.test.tsx` | 2 | Retired | — | Legacy provider schedule backtest tab is not exposed in the redesigned console (ui/console/DEMO-REVIEW.md §2). |
| `D` | `ui/src/features/feed-providers/backtest-runs.test.tsx` | 4 | Retired | — | Legacy provider schedule backtest runs UI is not exposed in the redesigned console (ui/console/DEMO-REVIEW.md §2). |
| `D` | `ui/src/features/feed-providers/check-now-progress.test.tsx` | 2 | Partial (unit + demo verify + deferred #1001) | `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-management.mjs`, #1001 | Job report tracking restored in jobs-order.test.tsx and Check now recovery verified in verify-management.mjs; live Core Check now progress waits on #1001. |
| `D` | `ui/src/features/feed-providers/delete-with-feeds.test.tsx` | 1 | Partial (demo verify + deferred #1001) | `ui/console/verify-management.mjs`, #1001 | Deleting a provider and dependency checks are verified in verify-management.mjs; live Core deletion waits on #1001. |
| `D` | `ui/src/features/feed-providers/listing.test.tsx` | 25 | Partial (demo verify + deferred #1001) | `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001 | Provider Files search, pagination, cross-page selection, format detection, bulk feed creation, bundle assignment, and ignore/remove flows are covered in demo suites; live Core listing cursors wait on #1001. |
| `D` | `ui/src/features/feed-providers/new-provider.test.tsx` | 7 | Partial (demo verify + deferred #1001) | `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #1001 | HTTP/GitHub provider creation, presets, credentials, proxies, and nested creation are verified in verify-management.mjs and verify-creation.mjs; live Core provider creation waits on #1001. |
| `D` | `ui/src/features/feed-providers/pages.test.tsx` | 31 | Partial (demo verify + deferred #1001) | `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001 | Provider overview, schedule/UTC preview, preset overrides, and 24-hour check history are covered in verify-management.mjs; live Core reads/writes wait on #1001. |
| `D` | `ui/src/features/feed-providers/planning-budget.test.tsx` | 3 | Retired | — | Legacy provider Advanced schedule-planning budget view is not exposed in the redesigned console (ui/console/DEMO-REVIEW.md §2). |
| `D` | `ui/src/features/feed-providers/presets.test.tsx` | 2 | Partial (demo verify + retired) | `ui/console/verify-management.mjs`, #1001 | Standalone preset catalogue retired; preset picker inside editors verified in verify-management.mjs (ui/console/DEMO-GAPS.md §1); live preset resolution waits on #1001. |
| `D` | `ui/src/features/feed-providers/unread-status.test.tsx` | 1 | Deferred (#1001 live) | `ui/src/api/events-invalidation.test.tsx`, #1001 | Status unavailable vs zero distinction in provider listing waits on live Core provider-status wiring in #1001. |
| `D` | `ui/src/features/feeds/check-views.test.tsx` | 3 | Partial (unit + demo verify + deferred #1001) | `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-parity.mjs`, #1001 | Feed state precedence restored in facts-and-feeds.test.ts and recent update history in verify-parity.mjs; live Core update-run detail views wait on #1001. |
| `D` | `ui/src/features/feeds/entry-allow-ipv6.test.tsx` | 1 | Partial (unit + demo verify + deferred #1001) | `ui/src/lib/misc.test.ts`, `ui/src/features/bundles/rule.test.ts`, `ui/console/verify-consistency.mjs`, #1001 | One-click rule syntax (ruleFor/ruleSafe) stays in misc.test.ts and ui/src/features/bundles/rule.test.ts, and permanent allow confirmation in verify-consistency.mjs; live Core rule append waits on #1001. |
| `D` | `ui/src/features/feeds/entry-allow-name.test.tsx` | 2 | Partial (unit + demo verify + deferred #1001) | `ui/src/lib/misc.test.ts`, `ui/src/features/bundles/rule.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-parity.mjs`, #1001 | Eligible domain rule exception shortcuts and bundle scope selection are verified in misc.test.ts, ui/src/features/bundles/rule.test.ts, and verify-consistency.mjs; live Core append waits on #1001. |
| `D` | `ui/src/features/feeds/export-size.test.tsx` | 1 | Partial (unit + deferred #1001) | `ui/src/api/events-invalidation.test.tsx`, #1001 | First-open export-size refresh is restored in events-invalidation.test.tsx; live export size limits wait on #1001. |
| `D` | `ui/src/features/feeds/import-bounds.test.tsx` | 10 | Partial (unit + demo verify + deferred #1001) | `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001 | Import header/body inspection remains in misc.test.ts and console parseList/4 MiB import bounds in model-policy.test.ts and verify-review.mjs; live Core downloadCap enforcement waits on #1001. |
| `D` | `ui/src/features/feeds/import-conflicts.test.tsx` | 4 | Partial (unit + deferred #1001) | `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/model-policy.test.ts`, #1001 | Format/option/MISP type mismatch checks restored in facts-and-feeds.test.ts and model-policy.test.ts; live Core 409 conflict handling waits on #1001. |
| `D` | `ui/src/features/feeds/import-file-choice.test.tsx` | 8 | Partial (demo verify + deferred #1001) | `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001 | Rules vs File input switching, draft preservation across Export tab, and incompatible-change prompts are covered in verify-review.mjs; live import submission waits on #1001. |
| `D` | `ui/src/features/feeds/import-new-feed.test.tsx` | 3 | Partial (unit + demo verify + deferred #1001) | `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1001 | New-feed creation with Adblock/Hosts/Plain/Suricata/MISP imports covered in model-policy.test.ts and verify-management.mjs; live Core import endpoint waits on #1001. |
| `D` | `ui/src/features/feeds/import-settings.test.tsx` | 7 | Partial (unit + demo verify + deferred #1001) | `ui/src/lib/feed-formats.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001 | Format compatibility and Picket export parsing are covered in feed-formats.test.ts and model-policy.test.ts; live Core declared-settings application waits on #1001. |
| `D` | `ui/src/features/feeds/manual-file-base.test.tsx` | 9 | Partial (unit + demo verify + deferred #1001) | `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001 | Lossless source row editing and comments are covered in model-policy.test.ts and verify-review.mjs; live Core base-version 409 checks wait on #1001. |
| `D` | `ui/src/features/feeds/manual-file-coalesced-runs.test.tsx` | 4 | Restored (unit) + Deferred (#1001 live) | `ui/src/api/events-coalesced.test.tsx`, #1001 | Coalesced feed_run manual-file staleness rules are restored in events-coalesced.test.tsx; live editor UI banner waits on #1001. |
| `D` | `ui/src/features/feeds/manual-file-line.test.tsx` | 16 | Partial (unit + demo verify + retired) | `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001 | CodeMirror raw-file line-gutter error jumping was replaced by inline row editing in Records (ui/console/DEMO-GAPS.md §1, ui/console/DEMO-REVIEW.md §1); rule parsing and comment toggles covered in model-policy.test.ts and verify-review.mjs. |
| `D` | `ui/src/features/feeds/manual-file-recheck.test.tsx` | 3 | Deferred (#1001 live) | `ui/src/api/events-coalesced.test.tsx`, #1001 | Live manual-file recheck-on-return against Core version/saved_at waits on #1001. |
| `D` | `ui/src/features/feeds/manual-file-replaced.test.tsx` | 4 | Partial (demo verify + deferred #1001) | `ui/console/verify-review.mjs`, `ui/src/api/events-coalesced.test.tsx`, #1001 | Selection invalidation on feed replacement verified in verify-review.mjs; live Core concurrent replacement waits on #1001. |
| `D` | `ui/src/features/feeds/manual-file-save-times.test.tsx` | 10 | Restored (unit) + Deferred (#1001 live) | `ui/src/api/events-coalesced.test.tsx`, #1001 | saved_at comparison for stale manual-file detection restored in events-coalesced.test.tsx; live save-time UI waits on #1001. |
| `D` | `ui/src/features/feeds/manual-file-waits.test.tsx` | 10 | Partial (unit + deferred #1001) | `ui/src/api/jobs-order.test.tsx`, #1001 | Running-report settlement restored in jobs-order.test.tsx; live editor save-in-progress wait UI waits on #1001. |
| `D` | `ui/src/features/feeds/pages.test.tsx` | 46 | Partial (unit + demo verify + deferred #1001) | `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001 | Feed list filters, rule handling, update thresholds, held runs, records paging, and format edits are covered in console tests; live Core API integration waits on #1001. |
| `D` | `ui/src/features/feeds/run-coming.test.tsx` | 4 | Partial (unit + deferred #1001) | `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/jobs-order.test.tsx`, #1001 | feed_run event delivery and job-end reconciliation are restored at the API layer; live feed-status UI waits on #1001. |
| `D` | `ui/src/features/find-setting/find-setting.test.tsx` | 11 | Restored (unit + layout) | `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs` | Global setting search index, fieldPath, revealSetting focus & collapsed-details opening, manual-feed gate exclusion, and Ctrl+K browser flow restored across unit and layout suites. |
| `D` | `ui/src/features/history/history.test.tsx` | 3 | Retired | — | Standalone /history configuration change journal and its retention setting were retired (ui/console/DEMO-GAPS.md §1, ui/console/DEMO-REVIEW.md §1). |
| `D` | `ui/src/features/lan-ca/events.test.tsx` | 9 | Partial (unit + deferred #996) | `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996 | lanca and lanca_served event invalidation restored in events-invalidation.test.tsx; live LAN CA event banner/download updates wait on #996. |
| `D` | `ui/src/features/lan-ca/lan-ca.test.tsx` | 30 | Partial (unit + demo verify + deferred #996) | `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996 | Root certificate decoding/fingerprinting, zone validation, and two-step rotation restored in pem-and-ids.test.ts and console/components.test.tsx; live CA endpoints wait on #996. |
| `D` | `ui/src/features/lan-ca/refusals.test.tsx` | 10 | Partial (unit + deferred #996) | `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996 | Client-side zone refusal rules (empty, malformed, missing web/DNS hostname, encrypted DNS as zone) restored in console/components.test.tsx; live Core 409/422 CA refusals wait on #996. |
| `D` | `ui/src/features/lan-ca/rotation.test.tsx` | 17 | Partial (unit + demo verify + deferred #996) | `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996 | Two-step rotation confirmation and download reminder covered in console/components.test.tsx and verify-management.mjs; live Core rotation/reissuance and offline gateway recovery wait on #996. |
| `D` | `ui/src/features/lists/settings.test.ts` | 1 | Covered (existing) | `ui/src/features/lists/inherit.test.ts` | Sparse intent inheritance and override resolution remain covered in ui/src/features/lists/inherit.test.ts. |
| `D` | `ui/src/features/lookup-providers/pages.test.tsx` | 42 | Partial (unit + demo verify + deferred #1000) | `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000 | Lookup scope refusal rules restored in facts-and-feeds.test.ts; DNS/HTTP provider creation, verdict rules, self-test, cache clear, and health stats covered in demo suites; local request limits/recheck knobs retired to system defaults (ui/console/DEMO-GAPS.md §1); live Core lookups wait on #1000. |
| `D` | `ui/src/features/lookup-providers/routes.test.tsx` | 2 | Restored (unit) + Retired | `ui/console/routing.test.ts` | Redesigned console route registry and static link checks restored in console/routing.test.ts; legacy /lookup-providers/$id/settings/* step URLs retired (ui/console/DEMO-REVIEW.md §1). |
| `D` | `ui/src/features/lookup-providers/self-test-reload.test.tsx` | 1 | Deferred (#1000 live) | `ui/console/verify-management.mjs`, #1000 | Demo Test now covered in verify-management.mjs; live Core saved self-test result persistence across reload waits on #1000. |
| `D` | `ui/src/features/overview/overview.test.tsx` | 9 | Partial (demo verify + layout + deferred #1005) | `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005 | Overview DNS activity, time range carry-over, alert preview, and aggregate feed changes are covered in verify.mjs and layout.test.mjs; static totals/busiest-clients cards retired (ui/console/DEMO-REVIEW.md §1); live Core overview data waits on #1005. |
| `D` | `ui/src/features/presets/presets.test.tsx` | 9 | Partial (unit + demo verify + retired) | `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs` | Standalone preset catalogue (?presets=all) retired; inline preset dropdowns in editors covered in model-policy.test.ts, verify-management.mjs, and verify-parity.mjs (ui/console/DEMO-GAPS.md §1). |
| `D` | `ui/src/features/preview/query-preview.test.tsx` | 10 | Retired | `ui/src/features/check/preview.test.ts` | Full interactive query-preview simulator with device context, draft comparisons, custom qtypes, and live lookups was retired (ui/console/DEMO-GAPS.md §1); pure preview evaluation logic remains in preview.test.ts. |
| `D` | `ui/src/features/profiles/profiles.test.tsx` | 24 | Partial (existing + demo verify + deferred #998) | `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998 | Profile model/write intent stays in model.test.ts and writes.test.tsx; creation, duplication, colours, and deletion verified in demo suites; live Core profile CRUD waits on #998. |
| `D` | `ui/src/features/profiles/protection.test.tsx` | 9 | Partial (demo verify + deferred #998) | `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998 | Effective protection explanations (ordinary DNS vs named DoH/DoT, conflicts, None/Network default) covered in demo suites; live Core /devices/{id}/protection integration waits on #998. |
| `D` | `ui/src/features/profiles/settings.test.tsx` | 36 | Partial (existing + demo verify + deferred #998) | `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998 | Profile override model stays in model.test.ts; firewall settings moved to Networks → Settings → Advanced and temporary allows simplified to one 72h switch (ui/console/DEMO-GAPS.md §1); live Core profile settings saves wait on #998. |
| `D` | `ui/src/features/profiles/trials.test.tsx` | 22 | Partial (demo verify + retired + deferred #1002) | `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002 | Standalone trial results page retired into Profile Overview counts + Queries trial filter (ui/console/DEMO-GAPS.md §1); trial creation, logging, enforce, and stop covered in verify-trials.mjs; live Core atomic trial ops wait on #1002. |
| `D` | `ui/src/features/proxies/proxies.test.tsx` | 10 | Partial (unit + demo verify + deferred #996) | `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996 | Proxy protocol formatting and connection validation restored in references.test.ts and model-policy.test.ts; CRUD and simulated connection test in verify-management.mjs; live Core proxy API waits on #996. |
| `D` | `ui/src/features/queries/context.test.tsx` | 9 | Partial (unit + demo verify + layout + deferred #1004) | `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004 | Data-layer query URL parsing restored in search-and-waterfall.test.ts (console readRoute bounding waits on #995/#1004); retained time windows and Back/reload restoration covered in layout.test.mjs and verify-review.mjs; live Core /logs queries wait on #1004. |
| `D` | `ui/src/features/queries/decimal-scores.test.tsx` | 1 | Retired | — | Manual DNS lookup numeric scores were omitted in the redesigned console in favour of readable block reasons (ui/console/DEMO-GAPS.md §1, ui/console/DEMO-REVIEW.md §2). |
| `D` | `ui/src/features/queries/lookup-detail-object.test.tsx` | 2 | Partial (unit + demo verify + deferred #1004) | `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-review.mjs`, #1004 | Provider waterfall span formatting restored in search-and-waterfall.test.ts and Timeline tab verified in verify-review.mjs; live Core trace detail rendering waits on #1004. |
| `D` | `ui/src/features/queries/lookup-detail.test.tsx` | 2 | Partial (unit + demo verify + deferred #1004) | `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-review.mjs`, #1004 | Inline/background lookup timeline outcomes restored in search-and-waterfall.test.ts and verify-review.mjs; live Core lookup detail waits on #1004. |
| `D` | `ui/src/features/queries/name-rule.test.tsx` | 8 | Partial (existing + demo verify + deferred #1004) | `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004 | Rule generation stays in misc.test.ts; Block / Allow permanently destination preview and scope warnings covered in verify-consistency.mjs; live Core rule append waits on #1004. |
| `D` | `ui/src/features/queries/query-log.test.tsx` | 51 | Partial (unit + demo verify + layout + deferred #1004) | `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004 | Data-layer pagination/error handling restored in paged-list.test.tsx and data-layer URL parsing in search-and-waterfall.test.ts (console readRoute bounding waits on #995/#1004); Follow/zoom/export/filters in verify.mjs and verify-review.mjs; separate gateway/IP/bundle filter inputs & explicit match modes retired (ui/console/DEMO-GAPS.md §1); live Core query log reads wait on #1004. |
| `D` | `ui/src/features/queries/volume.test.tsx` | 4 | Partial (unit + demo verify + deferred #1004) | `ui/console/model-policy.test.ts`, `ui/console/verify.mjs`, #1004 | Query decision bucketing restored in model-policy.test.ts and stacked DNS activity chart tested in verify.mjs; live Core volume metrics wait on #1004. |
| `D` | `ui/src/features/queues/job-events.test.tsx` | 25 | Partial (data layer + production useJobs; live screens #1001/#1002/#1005) | `ui/src/api/jobs-order.test.tsx`, #1005 | JobsView epoch/sequence reconciliation, resyncFence, foreign-epoch bursts, replacement verification (both retiring old epoch and confirming same epoch with higher buffered frame), inactive-cache reactivation, 50-report retained-job cap, plus production useJobs 408 timeout, 503 retry, buffered-old-first, tie-breaker retry, and foreign-epoch-during-retry restored in jobs-order.test.tsx (22 tests); live StatusPage queue panel and Build now / Check now UI wait on #1001/#1002/#1005. |
| `D` | `ui/src/features/queues/missed-job-end.test.tsx` | 8 | Partial (data layer; live Build now / Check now #1001/#1002) | `ui/src/api/jobs-order.test.tsx`, #1005 | reportOver non-busy settlement and dropped > 0 status invalidation restored at the data layer in jobs-order.test.tsx; live Build now / Check now UI waits on #1001/#1002. |
| `D` | `ui/src/features/queues/queues.test.tsx` | 3 | Partial (unit + retired + deferred #1005) | `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #1005 | Standalone /system/queues lane detail sheet simplified into System status → Background jobs (ui/console/DEMO-REVIEW.md §1, §2); live Core queue depth metrics wait on #1005. |
| `D` | `ui/src/features/rollout/rollout.test.tsx` | 20 | Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) | `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997 | Legacy four-step rollout-polling bar was replaced by immediate acceptance confirmation plus Alerts for subsequent edge_activation_failed / delayed firewall acks (ui/console/DEMO-GAPS.md §2); live delayed edge_activation_failed details (cause, gateway, resource, logs) and WS auto-resolution are verified in ui/src/live/live-flows.test.tsx; live edge write acceptance waits on #997. |
| `D` | `ui/src/features/safety-checks/findings-pages.test.tsx` | 2 | Partial (unit + demo verify + retired) | `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002 | Standalone /safety-checks and bundle findings tabs retired into Alerts + Settings category defaults (ui/console/DEMO-GAPS.md §1); overlap eligibility rules restored in model-policy.test.ts; live Core compiler findings wait on #1002. |
| `D` | `ui/src/features/safety-checks/new-feed-against.test.tsx` | 1 | Retired | `ui/console/model-policy.test.ts` | Per-feed safety_check_against selector was replaced by global category defaults in Settings (ui/console/DEMO-GAPS.md §1, ui/console/DEMO-REVIEW.md §1). |
| `D` | `ui/src/features/secrets/secret-fields.test.tsx` | 14 | Partial (existing + demo verify + deferred #996) | `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996 | Secret reference parsing remains in secret-refs.test.ts; inline secret pickers and nested creation verified in verify-management.mjs and verify-creation.mjs; live Core secret resolution waits on #996. |
| `D` | `ui/src/features/secrets/secrets.test.tsx` | 15 | Partial (demo verify + deferred #996) | `ui/console/verify-management.mjs`, #996 | Generic and UniFi secret creation, rename, replacement warnings, and in-use delete guards covered in verify-management.mjs; live Core secret endpoints wait on #996. |
| `D` | `ui/src/features/session/session-consistency.test.tsx` | 44 | Restored (live + unit) | `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts` | Session state machine (401/cookie races/confirmation) stays in ui/src/api/session.test.ts, and live UI sign-in/HTML-proxy rejection, OutcomeUnknown probes, named 400 logout overflow, 503/409 logout retry & replacement-session guards, draft preservation across expiry, and account switching are restored in ui/src/live/auth.test.tsx. |
| `D` | `ui/src/features/session/sign-in.test.tsx` | 4 | Restored (live + unit) | `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/session.test.ts`, `ui/src/api/events-invalidation.test.tsx` | Hook-level 4401 close re-auth, 1006 session confirmation, stalled session-check abort, and reconnect suppression restored in events-invalidation.test.tsx; live 4401 expiry keeping drafts, first-run setup, rate-limit feedback, and password-change renewal restored in ui/src/live/auth.test.tsx and live-integration.test.tsx. |
| `D` | `ui/src/features/session/sign-out-deadline.test.ts` | 2 | Restored (live + unit) | `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts` | withDeadline timeout primitive stays in ui/src/api/session.test.ts, and live sign-out OutcomeUnknown timeout and retry flows are restored in ui/src/live/auth.test.tsx. |
| `D` | `ui/src/features/settings/backup.test.tsx` | 5 | Partial (unit + demo verify + deferred #996) | `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996 | Backup summary download and Systemd/Docker offline recovery instructions restored in console/components.test.tsx; live authenticated archive download and recovery history wait on #996. |
| `D` | `ui/src/features/settings/model.test.ts` | 23 | Partial (unit + deferred #996) | `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996 | Schema-derived defaults and settings sections are checked in provenance.test.ts, model-policy.test.ts, and routing.test.ts; full Settings key-coverage audit against live Core Settings model waits on #996. |
| `D` | `ui/src/features/settings/password.test.tsx` | 13 | Restored (live + unit) + Partial retired | `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs` | Live password policy (short passwords, 1,024-byte UTF-8 ceiling, control-char and paste rejection), autocomplete attributes, wrong-password preservation (403), rate-limit Retry-After (429), initial-password reminder clearing, failed session-reread clearing (L90), unknown-outcome session probes after lost/504/200 POST responses (L155), concurrent 409 conflict expiry and replacement-session retention (L205, L218), demo parity in console/components.test.tsx, and real-Core setup/offline passwd/re-login in live-core.test.mjs are restored; external non-local provider hiding (L245) is retired because Core supports only the local admin provider. |
| `D` | `ui/src/features/settings/settings.test.tsx` | 35 | Partial (live admin settings + unit + demo verify; remaining global settings #996) | `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996 | Live Core session-limit writes, Core 422 inline field errors, view.stored resets, 409 conflict/overwrite recovery, pinned base_version, and X-Picket-Dataset headers are verified in live-flows.test.tsx, live-integration.test.tsx, and layout.test.mjs; DNS group eligibility, cross-check independence, retention, and override filters are covered in unit/demo suites; remaining global settings screens wait on #996. |
| `D` | `ui/src/features/sqs-queues/sqs-queues.test.tsx` | 2 | Partial (unit + demo verify + deferred #996) | `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996 | SQS URL/access-key validation and proxy reachability restored in model-policy.test.ts; creation, subscribers, and delete-while-used guard in verify-management.mjs; live Core SQS endpoints wait on #996. |
| `D` | `ui/src/features/status/status.test.tsx` | 16 | Partial (unit + demo verify + deferred #1005) | `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005 | SystemStatus rendering, 24h delivery gap/stale detection, and job-queue event reconciliation restored in components.test.tsx, model-policy.test.ts, and jobs-order.test.tsx; live Core telemetry polling waits on #1005. |
| `D` | `ui/src/features/temporary-allows/device-allows.test.tsx` | 21 | Partial (unit + demo verify + retired + deferred #998) | `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998 | Paged-list polling, focus refresh, and stale-remount mechanics restored in paged-list.test.tsx; active grants, pending/refused states, and revocation covered in verify-management.mjs and verify-coverage.mjs; ended-grants list and per-device quotas retired (ui/console/DEMO-GAPS.md §1); live Core grant writes wait on #998. |
| `D` | `ui/src/features/trust-stores/trust-stores.test.tsx` | 10 | Partial (unit + demo verify + deferred #996) | `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996 | PEM validation, private-key rejection, and 64 KiB cap restored in pem-and-ids.test.ts; trust store names, expiry, and replacement verified in verify-management.mjs; live Core cert validation waits on #996. |
| `D` | `ui/src/features/unifi/device-icon.test.tsx` | 1 | Deferred (#997 live) | `ui/console/verify.mjs`, #997 | Redesigned console uses vector DeviceArt glyphs in demo mode; live Core /api/ui/v1/unifi/icons content-ID loading/fallback verification belongs to #997. |
| `D` | `ui/src/features/unifi/history.test.tsx` | 6 | Partial (demo verify + deferred #997) | `ui/console/verify-review.mjs`, `ui/demo/unifi.test.ts`, #997 | Recorded alert/query device evidence and UniFi inventory snapshots covered in demo/unifi.test.ts and verify-review.mjs; live Core historical location comparison waits on #997. |
| `D` | `ui/src/features/unifi/left-behind.test.tsx` | 3 | Deferred (#997 live) | `ui/demo/unifi.test.ts`, #997 | Stale/orphaned UniFi membership cleanup and MAC-safe links wait on live UniFi controller integration in #997. |
| `D` | `ui/src/features/unifi/unifi.test.tsx` | 49 | Partial (unit + demo verify + deferred #997) | `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997 | Assignment reasons, inventory search, network/client/gateway policy, device previews, and controller recovery are covered in unit and demo suites; live Core UniFi writes and preview tokens wait on #997. |
| `D` | `ui/src/features/upstreams/upstreams.test.tsx` | 41 | Partial (unit + demo verify + deferred #999) | `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999 | Upstream/group consumer checks, mixed-transport rejection, and cross-check independence restored in references.test.ts and model-policy.test.ts; failover, preset exclusions, and route health in demo suites; live Core upstream/group writes wait on #999. |
| `D` | `ui/src/lib/addresses.test.ts` | 3 | Retired + Replaced (unit) | `ui/console/routing.test.ts` | Legacy TanStack Router addressIn/addressOut path rewriter retired; redesigned console hash routing and link validation are tested in console/routing.test.ts and ui/scripts/layout.test.mjs. |
| `M` | `ui/src/lib/misc.test.ts` | 16 | Partial (data layer + unit + retired/gaps) | `ui/src/lib/misc.test.ts`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/routing.test.ts`, `ui/console/model-policy.test.ts`, `ui/scripts/layout.test.mjs` | Retained cron/format/one-click-rules/import-file/edge-dns tests; trimmed bounded search restored at the data layer in search-and-waterfall.test.ts (console readRoute bounding waits on #995/#1004), retention bounds in console/routing.test.ts and console/components.test.tsx, Object.prototype key safety in layout.test.mjs; MAC classification and DNSSEC coverage table retired/omitted (see §2). |
| `M` | `ui/src/lib/provenance.test.ts` | 8 | Covered (existing) | `ui/src/lib/provenance.test.ts` | All 8 schema-default provenance tests remain intact; only the SchemaProvenance type import path changed in a03af8c8. |
| `D` | `ui/src/lib/theme.test.tsx` | 1 | Restored (live + unit + layout) + Partial retired | `ui/src/live/auth.test.tsx`, `ui/console/theme.test.ts`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/console/verify-consistency.mjs` | Legacy ThemeProvider retired; missing window.matchMedia light fallback (L11) is restored in ui/src/live/auth.test.tsx, prefers-color-scheme light first paint without dark flash is verified in console/theme.test.ts and live-core.test.mjs, and per-account Core theme persistence (PUT /account/preferences), browser fallback when unset or signed out, account-switch isolation, and demo Light/Dark/Auto reload persistence are verified across auth.test.tsx, layout.test.mjs, live-core.test.mjs, and verify-consistency.mjs. |
| `D` | `ui/src/lib/utils.test.ts` | 4 | Retired | `ui/scripts/layout.test.mjs` | Tailwind `cn()` / `TEXT_SIZES` helper removed with Tailwind/shadcn; redesigned console typography scale is verified in ui/scripts/layout.test.mjs. |
| `D` | `ui/src/pages/browser-extension-builds.test.tsx` | 2 | Restored (unit) + Deferred (#1003 live) | `ui/console/components.test.tsx`, `ui/console/verify-parity.mjs`, `ui/demo/extension.test.ts`, #1003 | Brave/Firefox build display, unavailable state, and HTTP warning covered in console/components.test.tsx, verify-parity.mjs, and demo/extension.test.ts; live Core /browser-extension downloads wait on #1003. |
| `D` | `ui/src/pages/browser-extension-firefox.test.tsx` | 1 | Restored (unit) + Deferred (#1003 live) | `ui/console/components.test.tsx`, `ui/console/verify-parity.mjs`, #1003 | Unsigned Firefox XPI installation guidance rendered in BrowserIntegration (console/browser.tsx) and checked in console/components.test.tsx and verify-parity.mjs; live Core build metadata waits on #1003. |
| `D` | `ui/src/pages/feed-rename.test.tsx` | 5 | Partial (demo verify + deferred #1001) | `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, #1001 | Inline title rename, Escape cancel, and keeping references intact verified in verify-management.mjs; live Core sparse PUT rename waits on #1001. |
| `D` | `ui/src/pages/flows.test.tsx` | 6 | Partial (live Core + API layer; remaining feature screens #1001/#1004) | `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/src/api/paged-list.test.tsx`, #1004 | Live Core HTTP writes, 409 conflicts, 422 inline validation, WS event refreshes, and real-Core E2E flows are verified in live-flows.test.tsx, live-integration.test.tsx, layout.test.mjs, and live-core.test.mjs; remaining per-feature screen flows wait on #1001/#1004. |
| `D` | `ui/src/pages/metrics-coverage.test.tsx` | 3 | Partial (OpenAPI catalog + rendered SystemStatus/EdgePerformance; live /metrics #1005) | `ui/console/metrics-catalog.test.tsx`, #1005 | OpenAPI MetricSeries x-picket-series metadata, family-level disposition accounting, per-surface series ownership, and rendered SystemStatus/EdgePerformance tests restored in ui/console/metrics-catalog.test.tsx; live Core /metrics per-page coverage waits on #1005 (legacy chart walls retired per ui/console/DEMO-REVIEW.md §1). |
| `D` | `ui/src/pages/smoke.test.tsx` | 2 | Restored (live + demo 26 pages & unknown/prototype routes) + Retired (legacy pages) | `ui/scripts/layout.test.mjs`, `ui/src/live/live-flows.test.tsx`, `ui/scripts/live-core.test.mjs` | All 26 redesigned live and demo console pages plus unknown and Object.prototype routes are verified under Core CSP in ui/scripts/layout.test.mjs (with stubbed HTTP/WS traffic separated from demo zero-network checks) and against picket-core in live-core.test.mjs; legacy standalone pages (/safety-checks, /dnssec, /history, /check) retired (ui/console/DEMO-GAPS.md §1). |
| `D` | `ui/src/routes/routes.test.ts` | 7 | Restored (live + demo unit & layout) | `ui/console/routing.test.ts`, `ui/scripts/layout.test.mjs` | Page/icon registry completeness, literal go/go.link validation across console and live sources, live readLiveRoute/livePathOf round-trips and Object.prototype key safety, and full 26-route live & demo browser parity are restored in console/routing.test.ts and ui/scripts/layout.test.mjs. |
| `D` | `ui/src/theme.test.ts` | 4 | Restored (unit) + Follow-ups (#1015, #1025, #1039) | `ui/console/theme.test.ts` | Both dark and light WCAG contrast palettes (4.5:1 text, 3:1 UI indicators, primary/destructive buttons, 12%-tinted pill compositing), token parity, and PROFILE_COLOUR CSS coverage restored against ui/console/styles.css; tracked light-mode shortfalls: #1015 (primary hover ~3.95:1), #1025 (.title-edit alert ~4.33:1), and #1039 (5 light 12%-tinted tones). |

## 4. Subtest-by-Subtest Baseline Index (`471eb437`)

Every removed or modified test and subtest definition extracted from `471eb437`, grouped by file with its disposition and replacement/tracking target.

<details>
<summary><code>ui/scripts/layout.test.mjs</code> (25 tests — Restored (live ui/dist + demo dist-demo + 14 demo verify; gap #1024 + retired): `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-settings.mjs`, `ui/console/verify-volume.mjs`)</summary>

- L74: side-by-side fields align their labels and controls and stack on phones — *Restored (layout) + Partial retired → `ui/scripts/layout.test.mjs`*
- L85: side-by-side field alignment across New SQS queue, New proxy, and Preview a query dialogs at 1440px, 640px, and 390px — *Restored (layout) + Partial retired → `ui/scripts/layout.test.mjs`*
- L154: registered pages and their linked tabs share the desktop shell gutters and title typography, their controls show the pointer, and the demo answers every read — *Restored (live + demo layout) → `ui/scripts/layout.test.mjs`*
- L241: chart headings, technical text and standalone status messages use the shared type scale — *Partial (h1 typography restored; chart/status type-scale checks retired) → `ui/scripts/layout.test.mjs`*
- L266: panel tables meet the border while filters, empty states and nested grids keep their gutters — *Partial retired + Covered (demo verify) → `ui/console/verify.mjs`*
- L286: dense tables fit on either side of the sidebar breakpoint and expose their folded details — *Partial (container/cell bounds restored; folded details in verify-volume.mjs) → `ui/scripts/layout.test.mjs`*
- L316: the profile selector, its popup and row actions stay within a phone viewport — *Partial (phone controls/drawer bounds) + Partial retired → `ui/scripts/layout.test.mjs`*
- L366: presets, a group's preset members and the new-group dialog fit a phone viewport (#12) — *Restored (layout) + Covered (demo verify) + Partial retired → `ui/scripts/layout.test.mjs`*
- L411: a settings page shows its cards beside the open part, and a phone brings the part a tap opens into view — *Retired + Covered (layout) → `ui/scripts/layout.test.mjs`*
- L450: Find a setting brings the setting into view, and its button fits the narrowest phone — *Restored (layout + unit) → `ui/scripts/layout.test.mjs`*
- L493: a record, a result or an update opens beside the place on the page it was chosen at, and closing it leaves that place — *Restored (layout) → `ui/scripts/layout.test.mjs`*
- L517: the secret picker is a dialog on a desktop and a full-height sheet at phone width, its long list scrolling (#122) — *Covered (demo verify) → `ui/console/verify-volume.mjs`*
- L545: a long edge name fits the Overview's traffic and the expanded Query Log filter grid — *Covered (demo verify) → `ui/console/verify-volume.mjs`*
- L572: feed collection filters survive reload and Back, and clearing restores the unfiltered URL — *Restored (layout) → `ui/scripts/layout.test.mjs`*
- L625: Back discards a pending feed filter when only the list view changes — *Retired (no debounced pending filter) + Back/Forward restored → `ui/scripts/layout.test.mjs`*
- L651: feed filters wait for IME composition to finish — *Gap (#1024) → `ui/scripts/layout.test.mjs`*
- L669: Back abandons an active IME composition and restores the previous feed filter — *Gap (#1024) + Partial restored → `ui/scripts/layout.test.mjs`*
- L692: desktop object links, numeric columns and primary actions use the same presentation — *Covered (demo verify + layout) → `ui/scripts/layout.test.mjs`*
- L722: linked Settings tabs stay visible and the resolver choice labels both its parts — *Covered (demo verify) → `ui/console/verify-coverage.mjs`*
- L771: phone actions, badges and provider timestamps stay in their own table cells — *Restored (live + demo phone bounds, badges, timestamps, failed check detail) + Partial retired → `ui/scripts/layout.test.mjs`*
- L831: the Queues demo opens a queue detail using the selected drop window — *Retired → `ui/console/components.test.tsx`*
- L892: scrollbar changes and overlays preserve the background on long and short pages — *Restored (layout) → `ui/scripts/layout.test.mjs`*
- L933: the lookup provider edge selector and Theme leave the page scrollbar usable — *Restored (layout) → `ui/scripts/layout.test.mjs`*
- L966: UniFi demo shows the moved console at its current port and keeps the earlier port with the alert — *Covered (demo verify) + Deferred (#997 live) → `ui/console/verify-review.mjs`*
- L998: Protect lists and their editors fit a phone and keep the chosen device in scope — *Partial (demo populated lists; live populated /unifi + /profiles + empty /clients, /networks) → `ui/scripts/layout.test.mjs`*

</details>

<details>
<summary><code>ui/src/api/availability-not-built.test.tsx</code> (4 tests — Restored (data layer; live metrics screens #1005): `ui/src/api/availability-not-built.test.tsx`, #1005)</summary>

- L23: tells a missing endpoint from a typo — *Restored (data layer; live metrics screens #1005) → `ui/src/api/availability-not-built.test.tsx`, #1005*
- L34: lists nothing core 826b4d6 serves or records — *Restored (data layer; live metrics screens #1005) → `ui/src/api/availability-not-built.test.tsx`, #1005*
- L44: charts the series core has when one isn't recorded yet, and errors on an unknown one — *Restored (data layer; live metrics screens #1005) → `ui/src/api/availability-not-built.test.tsx`, #1005*
- L67: names the series a chart leaves out under it — *Restored (data layer; live metrics screens #1005) → `ui/src/api/availability-not-built.test.tsx`, #1005*

</details>

<details>
<summary><code>ui/src/api/events-coalesced.test.tsx</code> (9 tests — Restored (data layer + live Alerts): `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`)</summary>

- L24: captured: a burst of 100 alerts raised, then bulk-deleted, lists 64 in each event and says the rest went unlisted — *Restored (data layer + live Alerts) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L42: reads each alert list shown once per event, however many alerts it lists — *Restored (data layer + live Alerts) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L63: marks the alert views and the lists alerts change stale, never the DNSSEC queue (its changes send dnssec_queued) — *Restored (data layer + live Alerts) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L73: reads its alerts defensively: an event whose list can't be read counts as truncated (unit) — *Restored (data layer + live Alerts) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L94: captured: each event lists every run stored since the previous one, several feeds' in one — *Restored (data layer + live Alerts) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L102: checks each run against its feed's closed editor: a later save makes that file stale, its own or an earlier one doesn't — *Restored (data layer + live Alerts) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L126: marks every closed editor's file stale when the event lists only some runs (or can't be read), and an open editor's never — *Restored (data layer + live Alerts) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L137: reads an open feed's runs again for its own runs, not for other feeds' — *Restored (data layer + live Alerts) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L156: reads its runs defensively (unit) — *Restored (data layer + live Alerts) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`*

</details>

<details>
<summary><code>ui/src/api/events-feed-lists.test.tsx</code> (2 tests — Restored (data layer; live Feeds screen #1001): `ui/src/api/events-invalidation.test.tsx`, #1001)</summary>

- L23: invalidates the lists on feed_run and alert, and has no config event — *Restored (data layer; live Feeds screen #1001) → `ui/src/api/events-invalidation.test.tsx`, #1001*
- L37: shows a feed a provider check discovered on an open Feeds page — *Restored (data layer; live Feeds screen #1001) → `ui/src/api/events-invalidation.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/api/events-first-open.test.tsx</code> (2 tests — Partial (data layer + live first-open; socket-down bundle polling #1002): `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1002)</summary>

- L24: a bundle's build status (polled while a build asked for runs and the socket is down): one more read — *Partial (data layer + live first-open; socket-down bundle polling #1002) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1002*
- L31: views that never poll read once more too (polish U1, Opus FO5-5); a reconnect still reads everything — *Partial (data layer + live first-open; socket-down bundle polling #1002) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1002*

</details>

<details>
<summary><code>ui/src/api/events-kept-fresh.test.tsx</code> (4 tests — Restored (data layer + live WS refresh): `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`)</summary>

- L28: the open-alerts badge and the alert list: one more read each, then none (events keep them fresh) — *Restored (data layer + live WS refresh) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`*
- L42: every feed's statuses (the feeds page): one more read, then none — *Restored (data layer + live WS refresh) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`*
- L52: an open manual feed: its definition and export size read once more; its file (the editor decides) doesn't — *Restored (data layer + live WS refresh) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`*
- L61: names exactly the queries an event marks stale (unit) — *Restored (data layer + live WS refresh) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`*

</details>

<details>
<summary><code>ui/src/api/events-reads-in-flight.test.tsx</code> (6 tests — Restored (data layer + live Alerts): `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`)</summary>

- L45: alert events every 50 ms against a 150 ms feeds read: the feeds list shows during the burst (Opus FO1) — *Restored (data layer + live Alerts) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L81: a read in flight, a first one or a refetch, isn't cancelled: it lands, then one more read follows however many events came — *Restored (data layer + live Alerts) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L111: one event reads each query it changed once, however many of its invalidations match it (edge_status, feed_run) — *Restored (data layer + live Alerts) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L132: a Load more in flight isn't lost: its page lands, then every loaded page is read again — *Restored (data layer + live Alerts) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L163: a read that fails is followed by one more read too — *Restored (data layer + live Alerts) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`*
- L176: a read sent after the event (one replacing the read it came during) covers it: nothing more is read — *Restored (data layer + live Alerts) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`*

</details>

<details>
<summary><code>ui/src/api/events-socket-state.test.tsx</code> (1 tests — Restored (data layer + live shell): `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`)</summary>

- L23: is closed again once the app that opened it is gone — *Restored (data layer + live shell) → `ui/src/api/events-invalidation.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`*

</details>

<details>
<summary><code>ui/src/api/failed-refresh.test.tsx</code> (1 tests — Restored (data layer; live metrics screens #1005): `ui/src/api/availability-not-built.test.tsx`, #1005)</summary>

- L14: a chart whose refresh fails keeps its lines and says the refresh failed, with Retry — *Restored (data layer; live metrics screens #1005) → `ui/src/api/availability-not-built.test.tsx`, #1005*

</details>

<details>
<summary><code>ui/src/api/limits.test.tsx</code> (3 tests — Restored (data layer) + Partial retired: `ui/src/api/limits.test.ts`)</summary>

- L20: the contract refuses what the captured core refused, and passes what it answered — *Restored (data layer) + Partial retired → `ui/src/api/limits.test.ts`*
- L39: reads core's bounds from its document; the limits the UI sends are inside them (unit) — *Restored (data layer) + Partial retired → `ui/src/api/limits.test.ts`*
- L61: the backtest refuses days and k outside core's range in the form, with the range, and sends what is inside — *Restored (data layer) + Partial retired → `ui/src/api/limits.test.ts`*

</details>

<details>
<summary><code>ui/src/api/paged-list-errors.test.tsx</code> (5 tests — Restored (data layer + live Alerts/Diagnostics; live Query Log #1004): `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1004)</summary>

- L32: shows the loaded records with an inline error when Load older fails, and retries that page — *Restored (data layer + live Alerts/Diagnostics; live Query Log #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1004*
- L51: keeps the records when a background refetch fails — *Restored (data layer + live Alerts/Diagnostics; live Query Log #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1004*
- L62: keeps a record's detail when reading it again fails — *Restored (data layer + live Alerts/Diagnostics; live Query Log #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1004*
- L80: doesn't retry core's refusal of a search (4xx), with the app's own retry rule — *Restored (data layer + live Alerts/Diagnostics; live Query Log #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1004*
- L88: refetches on focus while one page is loaded; once older pages are, reads the newest page alone, not each page — *Restored (data layer + live Alerts/Diagnostics; live Query Log #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1004*

</details>

<details>
<summary><code>ui/src/api/paged-list.test.tsx</code> (29 tests — Restored (data layer + live Diagnostics): `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`)</summary>

- L24: puts new rows first and keeps the rows they pushed out of the first page, then the older pages — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L31: joins several new pages at the last one — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L38: drops a row the fresh page no longer has above its last row, and keeps changes to the rows it has — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L48: joins at the last shared row in an older page: rows that left the list there are dropped, none twice — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L59: goes on from the fresh page's cursor when it reaches the last loaded row (Load more reads nothing twice) — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L64: takes a fresh page with nothing after it as the whole list — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L69: starts again from fresh pages that share no row with the loaded ones — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L74: keeps what the joined page says of missing lines, or else what the fresh one says — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L83: keeps the loaded pages when the fresh ones hold no row but have more after them, and clears them at the list's end — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L96: keeps the list as it is while every row is in the window — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L100: ends the list at the last row in the window: nothing after it is left to load — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L192: with older pages loaded, reads the newest pages until they meet the loaded rows — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L204: starts the list again from what it read when the loaded rows are too far down — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L215: polls the newest page alone, only while the window has focus, and drops rows that left the window — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L232: keeps the rows still in the window when pruning leaves one page of them — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L248: without a window, reads one page left of several again whole: rows removed from its older end go — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L261: with one page loaded, reads past pages without a row to the newest rows, and keeps the loaded ones still in the window when it finds none — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L281: after reconnect or lagged event, reads every loaded page so rows added and removed among older pages show — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L302: returning to the list once it is stale reads every loaded page — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L311: a reconnect while the newest page is out reads it all again, and the late answer changes nothing — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L323: stops a read of the newest page when the list goes — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L338: shows a failed read of the newest page as the list's error, beside its rows, until Retry has read them all — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L354: reads every page again after a reconnect's read of them failed, not the newest alone — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L369: keeps a failed Load more's error when the newest page read before it lands after — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L382: an event's read that a Load more overtook is made again — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L397: drops the old rows at once, though the first read fails, on lists shown and not — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L415: reads the list once, dropping a read of the old data that is still out — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L441: shows new records on focus, keeping the older ones — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*
- L463: reads the newest records of the search shown, after the search changed — *Restored (data layer + live Diagnostics) → `ui/src/api/paged-list.test.tsx`, `ui/src/live/live-flows.test.tsx`*

</details>

<details>
<summary><code>ui/src/api/paged-lists-fresh.test.tsx</code> (1 tests — Restored (unit + live): `ui/src/api/paged-lists-fresh.test.tsx`, `ui/src/live/live-integration.test.tsx`)</summary>

- L6: each Load more is held while any read of its list is out, not only its own next page — *Restored (unit + live) → `ui/src/api/paged-lists-fresh.test.tsx`, `ui/src/live/live-integration.test.tsx`*

</details>

<details>
<summary><code>ui/src/components/layout/core-changes.test.tsx</code> (9 tests — Restored (live + unit): `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`)</summary>

- L30: shows it on a reconnect to an upgraded core, with Reload; never reloads by itself, and stays — *Restored (live + unit) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`*
- L61: shows it on the first open when core changed after the page loaded — *Restored (live + unit) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`*
- L71: no banner after a reconnect to the same version — *Restored (live + unit) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`*
- L92: on a reconnect to a recovered core: reads everything again and says so, with Reload, never by itself — *Restored (live + unit) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`*
- L118: keeps the page out of reach until it knows its dataset, and says why while core's identity can't be read — *Restored (live + unit) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`*
- L138: reads again what it read before core's identity answered, and takes input once that is read — *Restored (live + unit) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`*
- L176: takes no input while what it read before core's identity answered can't be read again, until Retry reads it — *Restored (live + unit) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`*
- L207: signing in on a page whose own read core refuses shows that refusal there, and takes input (#338) — *Restored (live + unit) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`*
- L253: a page's changes carry the dataset it loaded with, not a later one — *Restored (live + unit) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/reads-replaced.test.tsx`, `ui/src/api/paged-list.test.tsx`*

</details>

<details>
<summary><code>ui/src/components/layout/shell.test.tsx</code> (11 tests — Restored (live + layout) + Partial retired: `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`)</summary>

- L30: counts the open alerts in words, one or many — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L39: shows a question mark, not nothing, when the open alerts cannot be read — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L48: says in words whether updates arrive, and is not the time range's Live — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L63: asks for the password over the page when core says the session ended, and reads again after — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L115: asks core for the session once at startup: signing out is offered while it holds one — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L123: a browser without a session is asked for the password at once, and offered no sign-out — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L130: a 401 that is not about the session, and a 403, do not ask for the password — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L156: says a page whose code is gone after an update needs a reload, and offers it without doing it — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L171: says any other failure with its message, a retry and a way on — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L181: tells a missing chunk from other errors — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*
- L190: names the page, and follows the page — *Restored (live + layout) + Partial retired → `ui/src/live/live-integration.test.tsx`, `ui/src/live/auth.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/api/session.test.ts`*

</details>

<details>
<summary><code>ui/src/components/patterns/create-dialog-ids.test.tsx</code> (3 tests — Restored (unit) + Partial retired: `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-creation.mjs`)</summary>

- L20: rules — *Restored (unit) + Partial retired → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-creation.mjs`*
- L28: creates a manual feed from a name alone — *Restored (unit) + Partial retired → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-creation.mjs`*
- L44: gives a new profile a DNS-label id from its name — *Restored (unit) + Partial retired → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-creation.mjs`*

</details>

<details>
<summary><code>ui/src/components/patterns/drafts-control-text.test.tsx</code> (1 tests — Restored (unit + demo verify): `ui/console/components.test.tsx`, `ui/console/verify-review.mjs`)</summary>

- L46: a sheet asks before dropping unparsed JSON or a map key typed but not added; closes at once when clean — *Restored (unit + demo verify) → `ui/console/components.test.tsx`, `ui/console/verify-review.mjs`*

</details>

<details>
<summary><code>ui/src/components/patterns/drafts-failed-refetch.test.tsx</code> (4 tests — Partial (unit + live admin; remaining editors #1001): `ui/src/api/paged-list.test.tsx`, `ui/console/components.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1001)</summary>

- L46: keeps text typed while a clean editor's reload downloads when the reload fails, and offers Reload — *Partial (unit + live admin; remaining editors #1001) → `ui/src/api/paged-list.test.tsx`, `ui/console/components.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1001*
- L67: keeps the editor's text when the feed's own refetch fails — *Partial (unit + live admin; remaining editors #1001) → `ui/src/api/paged-list.test.tsx`, `ui/console/components.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1001*
- L84: keeps $name's form draft when its page's refetch fails — *Partial (unit + live admin; remaining editors #1001) → `ui/src/api/paged-list.test.tsx`, `ui/console/components.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1001*
- L111: QueryView keeps what it shows on a failed refetch — *Partial (unit + live admin; remaining editors #1001) → `ui/src/api/paged-list.test.tsx`, `ui/console/components.test.tsx`, `ui/src/live/live-flows.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/components/patterns/drafts-tabs-and-sheets.test.tsx</code> (1 tests — Covered (demo verify): `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`)</summary>

- L15: a manual feed's unsaved text stays while another tab shows — *Covered (demo verify) → `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`*

</details>

<details>
<summary><code>ui/src/components/patterns/edit-form-follows-saved.test.tsx</code> (1 tests — Covered (existing + live 409 conflict; feature editors #996/#1001): `ui/src/lib/merge.test.ts`, `ui/src/live/live-flows.test.tsx`, #996)</summary>

- L14: merges three ways — *Covered (existing + live 409 conflict; feature editors #996/#1001) → `ui/src/lib/merge.test.ts`, `ui/src/live/live-flows.test.tsx`, #996*

</details>

<details>
<summary><code>ui/src/components/patterns/form-text-fields.test.tsx</code> (2 tests — Retired: Retired)</summary>

- L27: sends nothing while the text doesn't parse, then the parsed value — *Retired → Retired*
- L43: each value control's name is its field's and its key — *Retired → Retired*

</details>

<details>
<summary><code>ui/src/components/patterns/id-follows-name.test.tsx</code> (2 tests — Restored (unit) + Partial retired: `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`)</summary>

- L11: in a create dialog — *Restored (unit) + Partial retired → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`*
- L30: in an entity create form — *Restored (unit) + Partial retired → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`*

</details>

<details>
<summary><code>ui/src/components/patterns/keep-my-changes.test.tsx</code> (2 tests — Covered (existing): `ui/src/lib/merge.test.ts`)</summary>

- L6: never leaves a bundle Enforce moved in neither list — *Covered (existing) → `ui/src/lib/merge.test.ts`*
- L18: never keeps a stale lanca.zones in settings: the zones aren't grouped with web.names (core c58ba80) — *Covered (existing) → `ui/src/lib/merge.test.ts`*

</details>

<details>
<summary><code>ui/src/components/patterns/overrides.test.tsx</code> (4 tests — Covered (existing + demo verify): `ui/src/features/lists/inherit.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-management.mjs`)</summary>

- L29: counts new, changed and removed ones apart, and says nothing when they stay — *Covered (existing + demo verify) → `ui/src/features/lists/inherit.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-management.mjs`*
- L38: lists a lookup provider's, its own upstream group left out, and takes one or all of them out of the draft — *Covered (existing + demo verify) → `ui/src/features/lists/inherit.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-management.mjs`*
- L62: takes every override of a profile out at once: two inside one object, and a blocked reply whole — *Covered (existing + demo verify) → `ui/src/features/lists/inherit.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-management.mjs`*
- L76: takes every override of an upstream out at once — *Covered (existing + demo verify) → `ui/src/features/lists/inherit.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-management.mjs`*

</details>

<details>
<summary><code>ui/src/components/patterns/patterns.test.tsx</code> (30 tests — Partial (unit + layout + retired): `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`)</summary>

- L51: puts grouped rows under a heading per group, groups in first-seen order and the sort within each — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L69: keeps the identifying, status and action columns as columns at every width; the rest fold into the row's disclosure — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L96: is exactly as wide as a phone screen: set column widths, and a disclosure that spans only the columns shown — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L113: a column hidden below sm is not a column at phone width: the disclosure does not span it, and it is not in the disclosure — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L132: sorts by a heading button and says so with aria-sort — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L151: brings up the bulk actions for a selection, and loads more under the rows — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L186: shows what is given for no rows instead of an empty table — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L194: gives the control its label, help and error, not a wrapper — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L207: shows where a setting's value comes from, offers Reset only for one set here, and a managed one read-only with the reason — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L257: keeps diagnostic inputs out of the save and conflict flow — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L269: lists what keeps the form from being saved, moves focus there, and links each problem to its field — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L285: saves on its own submit only: a form shown from inside it (through a portal) answers its own — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L316: says a problem whose field the form does not show by the field's name and the reason, not as a link to nothing — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L342: puts core's problems on their fields (a path inside a list on the list's field) and clears each when its value changes — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L367: on a conflict keeps the changes and offers the latest or saving over it — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L390: tells the client's own stale check by its class, whatever a build names the class — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L415: takes a newer saved value while nothing is unsaved, and says so when it arrives under an edit — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L429: gives a save the object its draft started from, not the one the latest read brought — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L489: says what a change does in sentences, or why that is not known — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L499: keeps a failed action's reason on the page until it is dismissed — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L541: tells addresses and ranges from other text — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L552: names the entries of an address list that are not addresses — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L560: enters a duration as a number and a unit, written as core reads it — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L578: keeps a saved duration the offered units would make fractional whole, in the unit that divides it (#146) — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L591: checks a typed schedule and shows when it runs next — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L601: returns focus to where it was opened from, or to the element the page names — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L644: says a count that is not exact as 'at least', and one that could not be read with why, never as a number — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L652: a tab change keeps the page's other state and drops what belongs to the tab left — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L665: waits for an offline edge in words, and spins only for an edge that is connected — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*
- L681: on one edge's page the list is named for what it holds, and an empty one says what that means there — *Partial (unit + layout + retired) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-volume.mjs`*

</details>

<details>
<summary><code>ui/src/components/schema-form/schema-form.test.tsx</code> (17 tests — Partial (unit + retired): `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`)</summary>

- L31: renders every field of the schema with its label and description tooltip — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L40: shows the x-picket-warning text while the field holds a listed value — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L47: adds array items from the item schema and edits their fields — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L64: switches a nullable object, named by its label and saying On or Off, between null and its defaults — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L81: shows server-side errors by field path — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L88: renders descriptions and values as text, never HTML — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L101: shows a nullable number's schema default while it is omitted, and Not set once cleared to null — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L118: edits a list of strings as tags — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L129: renders the selected variant of a tagged union and its fields — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L135: switches a union's variant, keeping the fields both share — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L144: shows read-only fields as text in edit mode and hides them when creating — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L154: uses overrides for custom widgets, keeping the default available — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L201: hands the page each field whose description names a secret, and each value of such a map, never by a field's name — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L223: asks for text or a secret where the description offers both, and for a secret where a module takes only references — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L236: shows text boxes where the page gives no secret fields — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L242: lets a map add keys that exist on Object.prototype — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*
- L265: renders a root-level map with Object.prototype keys without reading inherited overrides/labels/errors — *Partial (unit + retired) → `ui/src/lib/schema.test.ts`, `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`*

</details>

<details>
<summary><code>ui/src/features/alerts/alerts.test.tsx</code> (49 tests — Partial (live Alerts + demo verify; full alert kinds/actions #1004): `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, `ui/src/api/events-coalesced.test.tsx`, #1004)</summary>

- L27: shows an edge name with markup and control characters literally — *Partial (demo verify + deferred live #1004)*
- L65: deletes selected alerts in bulk — *Retired (bulk selection removed per ui/console/DEMO-GAPS.md §1)*
- L101: says 'several edges' for dnssec_bogus, upstream_disagrees and category_answered alerts that name none (unit) — *Partial (demo verify + deferred live #1004)*
- L121: without the catalogue, takes an alert about a device's request as raised from records, and no other (unit) — *Partial (demo verify + deferred live #1004)*
- L136: keeps an alert shown, with the error, when its refetch fails — *Partial (demo verify + deferred live #1004)*
- L154: marks manual-block stale after an alert's Add to manual block feed — *Partial (demo verify + deferred live #1004)*
- L179: clears the selection on a filter change, so Delete never takes hidden alerts — *Retired (bulk selection removed per ui/console/DEMO-GAPS.md §1)*
- L208: an alert raised from several edges' records names none: 'several edges', and each copy its edge — *Partial (demo verify + deferred live #1004)*
- L224: knows an alert of several edges from one about no edge (unit) — *Partial (demo verify + deferred live #1004)*
- L246: offers the alert kinds of core's catalogue, by the tab they belong to, and sends the one chosen with the tab's area — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L262: filters the open alerts by kind without another read: they are all read already — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L286: shows each area on its own tab, counting the open alerts of each, and names the origin on every row — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L313: a link that names a kind lands on that kind's tab, which core's catalogue says; changing tab drops the kind, not the other filters — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L327: a link that names a kind under another tab is led to the kind's own; resolved alerts are not asked for the wrong area meanwhile — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L336: a kind core adds later is still shown: the catalogue's title where this version has no label, on the tab of the catalogue's area — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L354: when the catalogue cannot be read, the tabs still file each alert by its own area and the kind filter offers the kinds on screen — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L370: lists a kind named alone by a link (DNSSEC, LAN CA) from every area when the catalogue cannot say its area, never an empty tab — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L382: says an empty tab is empty of that area's open alerts, not that there are no alerts — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L390: a tab's count is 'not known' when the open alerts cannot be read, never zero — *Partial (separate 3-area alert sub-tabs retired per ui/console/DEMO-GAPS.md §1; live alert filters #1004)*
- L400: past the 20,000 open alerts one read returns, counts are 'at least', and the tab lists its own alerts from core a page at a time — *Partial (demo verify + deferred live #1004)*
- L440: shows 200 open alerts at first and more on request, without another read: they are all read already — *Partial (demo verify + deferred live #1004)*
- L453: resolved alerts of a tab are asked from core by area: every page holds this tab's alerts, and Load more reads the next — *Partial (demo verify + deferred live #1004)*
- L485: with several pages loaded, a storm of alert events reads the list again once per gap, not once per event — *Restored (data layer) → `ui/src/api/events-coalesced.test.tsx`*
- L529: resolves a selection one alert at a time, says how many, and leaves an alert it could not resolve said — *Retired (bulk selection removed per ui/console/DEMO-GAPS.md §1)*
- L552: Resolve counts the open alerts of a selection, Delete all of it — *Retired (bulk selection removed per ui/console/DEMO-GAPS.md §1)*
- L565: removing the edge filter keeps focus in the filters, and a kind core does not list is still named as chosen — *Partial (demo verify + deferred live #1004)*
- L578: a kind core does not list, from the address, is said with a way to clear it; core is not asked for it (#413) — *Partial (demo verify + deferred live #1004)*
- L588: counts the open alerts beside Alerts in the sidebar as 'at least' once the read reached its bound (unit) — *Partial (demo verify + deferred live #1004)*
- L595: 'All alerts' on Overview and in the top bar opens the tab that holds most of the open alerts — *Partial (demo verify + deferred live #1004)*
- L605: 'All alerts' is Traffic when nothing is open, when the alerts are not read, and on a tie (unit) — *Partial (demo verify + deferred live #1004)*
- L615: reads the list's state from the URL: the tab as named, the kind beside it, and what is no value is dropped (unit) — *Partial (demo verify + deferred live #1004)*
- L649: honors core's cache flush action after $sequence — *Partial (demo verify + deferred live #1004)*
- L662: offers a flush if a later wrong verdict follows the call errors that opened the alert — *Partial (demo verify + deferred live #1004)*
- L692: says 'Evidence not retained' with why and what would keep it, above the copies it still asks for — *Partial (demo verify + deferred live #1004)*
- L704: says how many answers of the latest raise have no record when the rest is kept — *Partial (demo verify + deferred live #1004)*
- L709: says nothing of the kind when every answer has its record, or for another alert's evidence — *Partial (demo verify + deferred live #1004)*
- L715: a kind raised from query records that keeps no copy says where the records are — *Partial (demo verify + deferred live #1004)*
- L723: says what the alert means and where it comes from before anything else, and has no tabs — *Partial (demo verify + deferred live #1004)*
- L741: links an alert about a request to the device, its profile, the name's queries, the request itself and Check a name — *Partial (demo verify + deferred live #1004)*
- L757: explains a gateway refusal without granting a forwarded request the gateway tag — *Partial (demo verify + deferred live #1004)*
- L764: opens a replay on the recorded edge around the original query, even across midnight — *Partial (demo verify + deferred live #1004)*
- L781: checks the name asked for, not the domain core groups it under, and links the domain's queries apart — *Partial (demo verify + deferred live #1004)*
- L795: a device no controller lists has no page, and its address's queries are offered instead — *Partial (demo verify + deferred live #1004)*
- L808: an alert about Picket itself has no request panel, and says no device asked for anything — *Partial (demo verify + deferred live #1004)*
- L822: resolving says what resolving does; deleting goes back to the alert's tab and says there what was deleted — *Partial (demo verify + deferred live #1004)*
- L844: fewer history rows than times raised is no gap: one raise can count several requests — *Partial (demo verify + deferred live #1004)*
- L855: says rows are missing only when core's cap of history rows is reached, and where the gap is — *Partial (demo verify + deferred live #1004)*
- L868: puts every change core writes to an alert's history in words — *Partial (demo verify + deferred live #1004)*
- L881: says core did not keep details that were too large: it replaces them whole — *Partial (demo verify + deferred live #1004)*

</details>

<details>
<summary><code>ui/src/features/alerts/evidence.test.tsx</code> (24 tests — Partial (unit + demo verify + deferred #1004): `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004)</summary>

- L31: reads an open alert's evidence again when an alert event lists it for new evidence alone (same state and count) — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L69: an alert's own event during its first evidence read: that read's copies show, then the evidence is read once more — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L95: is held until the refresh lands, so the new copies come; then it loads the older page (Opus GO1) — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L149: an alert's own event during its first evidence read reads the evidence again after it — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L178: keeps the selected record open, and its reply's wire, when a newer copy shifts the rows — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L219: names copies by core's record (edge, boot, seq), each once (unit) — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L234: retries a bounded number of times when the pages' total and copies differ, then says so — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L246: a read that copies came into is read again, and the next consistent read is the download — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L270: a run is one count: pages agreeing on a total they don't hold, or a head whose total moved, are read again — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L288: one page is one snapshot: read once, nothing more — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L295: saves what it read and warns when the evidence kept changing — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L328: ignores other alerts' events and reads its own alert's evidence once now and once at the end of the interval — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L379: lists the copy stored last first, though its event time is older, then the older copies — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L396: says when newer copies were stored after the first page was read, and shows them from a fresh first page — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L464: shows the first page with core's total, and loads older copies from its cursor — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L482: keeps the copies when Load older fails, with Retry for that page — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L501: downloads every page (at most 500 copies a request), joined — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L518: reads the loaded pages again for its own alert's events only, at most every 30 s — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L550: joins pages: the first page's breakdown and rule, every copy, each answer once, the last page's total and cursor (unit) — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L582: reads an alert's evidence when the event lists it, not deleted, or lists only some; not for other alerts nor once it is deleted — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L629: says a root alert copies the root's own records only — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L640: shows what a security alert copies, its counts and copies, and saves the evidence — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L668: a copy says what decided it in the words of the record's page, and at phone width its time is under the name only — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L698: saves an answer the copies reference, and counts past 1,000 distinct as others — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/alerts/evidence-order.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/alerts/findings.test.tsx</code> (16 tests — Partial (demo verify + deferred #1002/#1004): `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004)</summary>

- L20: show the counts, the preview, what's new, and every suffix with its rules page by page — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L99: passes section=private and tailors copy for PSL private-section alerts — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L166: a bundle_cold_share alert shows the share against its limit and each deciding feed's share, linked — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L196: shows a wire-mismatch example's SVCB hints with domain's answers (core counts them as answers) — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L220: shows what blocked a category_blocked alert: a lookup provider's verdict, or the feeds — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L251: reads a category_blocked alert's feeds and providers defensively (unit) — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L275: compares a wire_mismatch example with domain's decode and saves it as a fuzz case — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L297: shows a decode error, and for an alert of a kind that keeps none says 'Evidence not retained' without asking for evidence — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L349: a named device on DoT offering TLS 1.2 — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L359: an unnamed device on DoH, no SNI, offering TLS 1.1 or older — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L370: a device behind a client name, told apart by its MAC; a version list without TLS 1.3 — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L379: a handshake without signature algorithms: no version claimed, and no server name the edge could report (#157) — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L390: what a newer edge reports that this UI doesn't know is shown as given, with the general hint — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L398: a value naming an Object.prototype member is unknown, not a lookup into the prototype (review r10 U6) — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L421: shows the missing family and only the interfaces reported by the edge — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*
- L429: shows the reason on the affected family without assuming the other family works — *Partial (demo verify + deferred #1002/#1004) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, `ui/console/verify-creation.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/alerts/fix.test.tsx</code> (8 tests — Partial (demo verify + deferred #1004): `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004)</summary>

- L48: links an alert's device by its ID, else to its address's queries, else nowhere — *Partial (demo verify + deferred #1004) → `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L55: every kind core raises says what corrects it and links to a page that exists — *Partial (demo verify + deferred #1004) → `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L71: leaves out what the alert does not name, and gives a kind core adds later the objects it names — *Partial (demo verify + deferred #1004) → `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L81: accepts a held update there, and links to the update and the gates — *Partial (demo verify + deferred #1004) → `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L107: offers no decision on a newer update than the one the alert is about — *Partial (demo verify + deferred #1004) → `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L121: says what ends the alert, as core's catalogue does — *Partial (demo verify + deferred #1004) → `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L127: reopens an alert resolved by mistake — *Partial (demo verify + deferred #1004) → `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L144: an alert core resolved offers neither a correction nor Reopen — *Partial (demo verify + deferred #1004) → `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/alerts/kinds.test.ts</code> (10 tests — Deferred (#1004 live): `ui/src/test/fixtures/alert-kinds.json`, #1004)</summary>

- L29: all 83 kinds of core's API document have a label, and none is left over — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*
- L35: the captured catalogue lists the kinds of core's API document, each in an area this version has a tab for — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*
- L40: a label is words, not the kind's identifier, and no two kinds share one — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*
- L48: each area has kinds, and an alert's origin says whether a device asked for anything — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*
- L59: every kind says what it means in its own words, not only its area's — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*
- L69: a failed build says what core knows it left, not that edges keep a version (#261) — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*
- L74: a kind core adds later is still shown: the catalogue's title and area, and without the catalogue its identifier as words — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*
- L92: a catalogue that cannot be read leaves the labels of this version and no area — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*
- L101: Settings' alert delays use the same labels — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*
- L106: knows from the catalogue which alerts keep copies of records; a kind it does not list is asked all the same — *Deferred (#1004 live) → `ui/src/test/fixtures/alert-kinds.json`, #1004*

</details>

<details>
<summary><code>ui/src/features/attention/attention.test.tsx</code> (8 tests — Partial (demo verify + retired): `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005)</summary>

- L19: is nothing when the configuration is clean, no edge waits, every secret has a value and the clock is synchronised — *Partial (demo verify + retired) → `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005*
- L25: is one item per cause, each with its effect and where to act — *Partial (demo verify + retired) → `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005*
- L81: counts as new feeds only the alerts that name a feed; a provider's files that got no feed are an item of their own — *Partial (demo verify + retired) → `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005*
- L97: opens the alert an item stands for, and a provider's review for several new feeds — *Partial (demo verify + retired) → `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005*
- L111: opens the alert itself, whatever it is about; several of one cause open the list of their kind — *Partial (demo verify + retired) → `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005*
- L131: reads edge keys waiting for approval and the configuration's problems again every minute, on any page — *Partial (demo verify + retired) → `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005*
- L144: says the conditions on their way to an alert could not be checked when core's attention cannot be read, not that nothing needs attention — *Partial (demo verify + retired) → `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005*
- L165: says core's exact count, and that the list past the first 20,000 may be incomplete, in the top bar and on Overview (A-20) — *Partial (demo verify + retired) → `ui/console/verify.mjs`, `ui/demo/gaps.test.ts`, #1005*

</details>

<details>
<summary><code>ui/src/features/bundles/build-now.test.tsx</code> (9 tests — Partial (unit + demo verify + deferred #1002): `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002)</summary>

- L37: takes a start and end that arrive while the answer is delayed — *Partial (unit + demo verify + deferred #1002) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002*
- L61: takes a status read after the answer that shows the build done as its end (no events) — *Partial (unit + demo verify + deferred #1002) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002*
- L68: takes a build that failed again as before (a status equal to the one read before the click) as failed — *Partial (unit + demo verify + deferred #1002) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002*
- L97: doesn't take an end report as the build's end while the bundle still reads as building — *Partial (unit + demo verify + deferred #1002) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002*
- L111: keeps how the build asked for ended when a later build of the bundle starts or fails — *Partial (unit + demo verify + deferred #1002) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002*
- L131: stops polling once a status read showed the build's end — *Partial (unit + demo verify + deferred #1002) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002*
- L144: doesn't poll while the event socket is open — *Partial (unit + demo verify + deferred #1002) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002*
- L157: doesn't take a status read made while the request is unanswered as the build's end — *Partial (unit + demo verify + deferred #1002) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002*
- L188: shows no progress for a request core refused — *Partial (unit + demo verify + deferred #1002) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #1002*

</details>

<details>
<summary><code>ui/src/features/bundles/bundles.test.tsx</code> (9 tests — Partial (unit + demo verify + deferred #1002): `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002)</summary>

- L50: adds several picked feeds together, says what the change does before saving, and follows it after — *Partial (unit + demo verify + deferred #1002) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*
- L102: keeps a refused save on the page with core's reasons, and the staged change with it — *Partial (unit + demo verify + deferred #1002) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*
- L124: removes a feed only on Save, and says what stops — *Partial (unit + demo verify + deferred #1002) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*
- L138: shows a feed named like an Object.prototype property as not yet built when feed_runs is empty — *Partial (unit + demo verify + deferred #1002) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*
- L158: shows feed freshness from core's behind_feeds rather than comparing latest_run.id in the UI — *Partial (unit + demo verify + deferred #1002) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*
- L186: sends base_revision on bundle feed edits and retries on 409 intent_changed without losing a concurrent edit — *Partial (unit + demo verify + deferred #1002) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*
- L231: doesn't take the failure of a build from before the change for its outcome — *Partial (unit + demo verify + deferred #1002) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*
- L235: takes a later attempt's failure as the change's, and any failure as such without a followed change — *Partial (unit + demo verify + deferred #1002) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*
- L241: says what a failed build left: a retained build, or none after a failed first build (#261) — *Partial (unit + demo verify + deferred #1002) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*

</details>

<details>
<summary><code>ui/src/features/bundles/pages.test.tsx</code> (27 tests — Partial (demo verify + deferred #1002 + retired): `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002)</summary>

- L38: says what each bundle is for, whether it is built, and who uses it — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L57: opens the tab an old address named, where that tab's content is now — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L67: keeps a refused Build now on the page with core's reason — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L79: offers no build for a reference bundle: core reads it where it is used — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L86: says in words how the bundle decides a name, and which rule of which feed decides — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L108: starts a trial of a block bundle on a profile, keeps the outcome, and links to the trial — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L122: offers no trial for a bundle that does not block — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L131: shows the bundle's description on its page and saves a new one with its name (#315) — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L146: shows only what applies to the bundle's purpose — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L164: saves the generated Suricata ruleset toggle and shows its archive link and counts on Overview — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L226: submits the consuming profile's DNS name in the bundle query preview — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L247: saves where a feed's entries live, saying who the change reaches first, and marks the tab while unsaved — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L262: keeps another tab's own form out of the settings form: a search there saves nothing, and a save from there keeps what the tab shows — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L290: does not change the bundle's feeds from the Overview while the settings hold a draft, and says why — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L309: lets a number that must be set be cleared and typed again: the empty box says so and nothing is put in it — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L328: counts a number field's text that is not a number as unsaved work, does not save past it, and Discard changes drops it — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L344: takes only the chosen rule types of a feed — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L356: sends base_revision when saving bundle settings and keeps editing across an in-flight save — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L408: does not offer to delete a system bundle, nor one a profile still names, and says where to change that — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L425: deletes a bundle nothing names after a confirmation that says what is removed, and returns to the collection — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L439: takes its id from the name, starts with the purpose the link named, and opens its page — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L456: asks before leaving with a draft: Keep editing keeps it, Discard leaves; a clean form leaves at once — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L479: refuses an id another bundle has before sending — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L496: works out which feeds are left unchecked from the configuration — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L505: lists findings with what each means, whether each check ran, and what is not checked — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L544: counts a block bundle's findings by kind and narrows them by kind on core's side — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*
- L573: says on an allow bundle that its findings mean entries that do not block, and where they come from — *Partial (demo verify + deferred #1002 + retired) → `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, `ui/console/verify-trials.mjs`, #1002*

</details>

<details>
<summary><code>ui/src/features/bundles/tiering-and-stats.test.tsx</code> (1 tests — Retired: Retired)</summary>

- L14: shows the dry run's count of blocks that would have come from cold, and puts long stats on their own row — *Retired → Retired*

</details>

<details>
<summary><code>ui/src/features/check/check.test.tsx</code> (14 tests — Partial (existing + demo verify + retired): `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998)</summary>

- L33: is in the sidebar under Investigate, and asks for a name and a profile first — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L43: says in one statement what the profile's lists do with the name, then each step in the edge's order — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L68: says 'no rule', not 'allowed', when nothing matches, with the limit of what Explain reads — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L80: an allow bundle's match is said as the lists allowing the name, and the block bundle is not consulted — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L90: does not guess past a bundle that could not be checked, and offers to check again — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L105: refuses an address: lists are checked by the name a device asks for — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L119: checks a typed name in the form it has in a request, and keeps it in the URL — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L131: says that rules limited to certain clients are not counted, and where they are — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L138: asks once per check: coming back to the window does not ask every bundle again — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L153: announces the statement when it arrives — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L161: a bundle the profile names that no longer exists is skipped, as an edge skips it, and the rest still decides — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L175: a lookup provider is asked only for the query types of its scope, and one that does not exist is not asked — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L198: puts a name from a link in the form it has in a request — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*
- L207: says when the profile in the link does not exist — *Partial (existing + demo verify + retired) → `ui/src/features/check/preview.test.ts`, `ui/console/verify-trials.mjs`, `ui/console/verify-management.mjs`, #998*

</details>

<details>
<summary><code>ui/src/features/devices/devices.test.tsx</code> (8 tests — Partial (demo verify + deferred #997/#998): `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997)</summary>

- L36: opens at its one page from a record's link, on its activity, keeping the range — *Partial (demo verify + deferred #997/#998) → `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997*
- L54: opens a UniFi device in the list that has it — *Partial (demo verify + deferred #997/#998) → `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997*
- L62: keeps a page, and its activity, while its edge has no assignment — *Partial (demo verify + deferred #997/#998) → `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997*
- L69: keeps its access editor, so what is typed there, while its activity is open — *Partial (demo verify + deferred #997/#998) → `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997*
- L82: starts a fresh query preview after navigating to another device — *Partial (demo verify + deferred #997/#998) → `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997*
- L115: says when no controller lists the device, without reading anything else about it — *Partial (demo verify + deferred #997/#998) → `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997*
- L122: says when the device is not in the retained log — *Partial (demo verify + deferred #997/#998) → `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997*
- L132: shows a device that isn't on the first page of devices, last seen days ago, without reading that page — *Partial (demo verify + deferred #997/#998) → `ui/console/verify-assignment.mjs`, `ui/console/verify-management.mjs`, `ui/console/verify-links.mjs`, #997*

</details>

<details>
<summary><code>ui/src/features/devices/names.test.tsx</code> (1 tests — Partial (unit + deferred #997): `ui/console/model-policy.test.ts`, `ui/demo/unifi.test.ts`, #997)</summary>

- L10: names a device as its edge's controller does, else as another's, else by its MAC — *Partial (unit + deferred #997) → `ui/console/model-policy.test.ts`, `ui/demo/unifi.test.ts`, #997*

</details>

<details>
<summary><code>ui/src/features/devices/picker.test.tsx</code> (1 tests — Retired: Retired)</summary>

- L8: keeps what is typed over an ID no controller lists when the page around it renders again — *Retired → Retired*

</details>

<details>
<summary><code>ui/src/features/diagnostics/diagnostics.test.tsx</code> (13 tests — Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004): `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004)</summary>

- L70: shows core's lines newest first, loads older ones by cursor and says when older lines were dropped — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L93: sends the severity, time and text filters to core — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L120: an offline edge says its lines can be read only while it is connected, with when it was last seen and a link to the edge — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L132: an edge whose id is core is still the edge, not core — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L141: a connected edge's lines come from it: by process, with older pages, gaps and where it stores them — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L164: a connected edge with no matching lines says so, unlike an offline one — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L175: Load older after core restarted adds no lines and says the older ones are gone — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L189: exports core's lines with the page's filters and says to review the file before sharing it — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L206: keeps an edge's gap note when an older page loads after it — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L222: exports a connected edge's lines with the page's process and filters — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L242: keeps an edge's gap note when Follow joins newer lines to the page that has it — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L266: keeps a sparse search's match while Follow reads only empty pages, and clears it once the log ends without one — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*
- L303: with one page loaded (%s), keeps a sparse search's match while Follow reads only empty pages, and clears it once the log ends without one — *Partial (live Core/edge diagnostics + unit + demo verify; remaining filters #1004) → `ui/src/live/live-flows.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-coverage.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/dnssec/dnssec.test.tsx</code> (23 tests — Partial (existing + demo verify + retired): `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999)</summary>

- L31: does the same for DNSSEC results: a new result shows by polling with older results loaded — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L104: the DNSSEC queue and results: one more read each, then none (events keep them fresh) — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L115: the queue's first read still out when the socket opens: it lands, then one more read follows — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L171: DNSSEC events every 100 ms against 150 ms queue reads: the queue shows during the stream, and each later read lands too (Codex FC1, scaled) — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L244: reads the newest page alone for a list with three pages loaded, and joins it to them — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L260: reads nothing for outcomes the list doesn't show; every outcome's list reads — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L279: under an event a second and slow pages, reads don't cancel each other: the list updates during the burst, throttled — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L302: a newest-page read dropped because the list changed meanwhile is made again — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L332: events while a read is due add none: one read per gap, then quiet — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L364: an event while older results are loading waits for them, and doesn't cancel the load — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L389: a list with one page loaded reads it again whole: rows pushed past the page leave — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L425: reads DNSSEC results and the queue again on a dnssec event; dnssec_queued reads the queue alone; alerts of any kind neither (core a3eb6d5) — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L451: polls DNSSEC results and the queue only while the socket is down, even while the queue holds checks (every change to it sends an event: core a3eb6d5) — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L491: dnssec_queued reads the DNSSEC queue again, not the results — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L541: shows the queue with its depth and what shares each check — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L552: shows Bogus results by default, every outcome on request, and pages with core's cursor — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L590: says it observes and changes no reply, and that nothing fails validation now when no alert is open — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L600: names the open alerts about failed validation, and counts those about resolvers that disagree, as links — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L611: says the audit is off when Settings turn it off, so an empty list is not read as 'all valid' — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L619: puts each outcome in words with the validator's detail, and keeps the outcome shown in the URL — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L640: opens one result over the list by its id in the URL, with what the outcome means and where to look next — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L656: says a result named in a link is not among those loaded, instead of showing nothing — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*
- L663: reads the page's state from the URL, dropping what is no outcome (unit) — *Partial (existing + demo verify + retired) → `ui/src/features/dnssec/results-events.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-coverage.mjs`, #999*

</details>

<details>
<summary><code>ui/src/features/edges/edges.test.tsx</code> (61 tests — Partial (unit + demo verify + deferred #997): `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997)</summary>

- L57: reads the open conditions whatever the list holds, with the edge's own words — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L70: tells never connected from offline — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L76: says where the edge's diagnostics go, why not its SSD, and what was lost — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L86: says each kind of event as a sentence — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L96: totals the lookup providers checked before answering — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L105: derives the charts' lines: processor share, spool age and firewall set fill — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L124: reads the old page's tabs as the tabs that hold their content now — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L163: accepts the captured edge and names each range core checks — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L173: says Default or Set here by the edge's intent (#71), with what it inherits — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L186: lists the keys waiting for approval whole, as claims, and forgets one on request — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L215: is added by the key its machine printed, with core's own fingerprint to compare on the edge — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L236: a waiting key is approved only after it was compared, and its claimed name is never filled in by itself — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L263: a link to a key that is not waiting approves nothing — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L273: explains when an edge needs a manual update — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L281: shows what needs attention, what it answers on, and what it runs of what core published — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L300: says encrypted DNS is off without a name, and that the settings could not be read — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L314: lists the interfaces the edge reports, with each one's link, kind and addresses, and how current the report is (#7) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L345: says an offline edge's interfaces are its last report, and an edge without one says why (#7) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L365: keeps an edge's last read when it cannot list its interfaces, and words an empty, a partial or an unconfirmed report as such (#7) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L383: shows an edge's last read when it cannot list its interfaces now, with each one's link and hardware address (#7) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L406: a report cut short says an interface's addresses were not reported rather than that it has none (#7) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L414: includes the raw interface report on the Advanced tab (#7) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L422: reads the edge's status again when core stops counting its report as current, which core sends no event for (#7) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L441: an edge that never connected is said to be so, and nothing is shown as applied — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L451: asks the edge to flush its answer cache and shows the request waiting until the edge did it — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L476: a flush core refuses says so where it was asked, with core's reason — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L485: offers an update only when core says one is next, and says what happens to the offered release otherwise — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L507: an older release than the edge runs is installed only as a downgrade, after a confirmation that names it (#184) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L530: an update core refuses because the edge turned out to be newer asks for the downgrade instead of failing (409) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L556: another 409 for an update is core's refusal in its own words, with no question — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L567: opens the old page's tab addresses on the tab that holds their content — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L583: shows the configuration core serves and why a newer one waits (#177) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L612: says the edge's first configuration waits while core serves it none (#177) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L636: draws a limit only where one is known: the unit's memory limits on UniFi, the spool's size from the edge's settings — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L680: charts host swap split by disk vs. zram alongside zram physical RAM — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L695: charts firewall set fill per set rather than diluting across empty sets — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L704: History says what happened in words, newest first — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L729: resets action outcomes and open downgrade confirmation when navigating between cached edges — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L751: opens by the edge alone while its controller lists no device, and keeps its tabs and draft when one is listed — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L771: says what it waits for, takes the controller, and opens the gateway's page once core knows the gateway — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L784: lets the edge be deleted, and says so when there is no such edge — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L798: keep their draft while another tab shows, and say so — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L817: keep their draft when the page's refresh fails — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L835: show where each value comes from, and what is managed — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L861: retains network policies on unrelated edits — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L874: says whether the edge has its own UniFi controller and links its UniFi tab, with no site to choose — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L893: save what was changed and follow it to the edge — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L934: put a problem core names on its setting — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L955: say on the cards what is set here, a value pinned at what it would inherit included (#71) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L982: ask again when the other side's overlay budget goes from left out to null while the question is open (#71) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1010: merges non-overlapping edge changes and keeps an absent unifi out of the comparison (#71) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1062: do not write over a change that lands between the read a save composes from and its write (#71) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1078: compose again on what core has when a write lands under a save of mine over it (#71) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1093: leave nothing waiting when the page goes while the question is open (#71) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1115: take their values from one read of core's view, not from an older read of the edges (#71) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1129: are not written over a change made elsewhere: a save asks first, whether or not the page has read the change — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1156: are saved without a question when only the edge's status changed meanwhile — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1171: can still be deleted while core can't read what the edge sets (#71) — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1182: deleting says what it does, then deletes the edge — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1197: warn when the lookup providers checked before answering may take more than the memory planned for them — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*
- L1214: is the one the helpers call CONFIG — *Partial (unit + demo verify + deferred #997) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/console/verify-parity.mjs`, #997*

</details>

<details>
<summary><code>ui/src/features/feed-providers/backtest-fields.test.tsx</code> (2 tests — Retired: Retired)</summary>

- L25: refuses k and Days in the form with the range, sends nothing, and takes them again once readable — *Retired → Retired*
- L78: a second Run with the same Days and k reads again, fresh or stale, and so does a Run back to values read before — *Retired → Retired*

</details>

<details>
<summary><code>ui/src/features/feed-providers/backtest-runs.test.tsx</code> (4 tests — Retired: Retired)</summary>

- L25: is off and shows the backtest running until it lands; Run then asks core again (Codex FC2) — *Retired → Retired*
- L62: feed run events don't re-run the backtest, so Run stays usable through a stream of them (Codex GC1, Opus GO2) — *Retired → Retired*
- L90: Check now on the Backtest tab doesn't re-read it (nor stack a second one on core); Run then does — *Retired → Retired*
- L113: isn't read again when the window regains focus, though stale — *Retired → Retired*

</details>

<details>
<summary><code>ui/src/features/feed-providers/check-now-progress.test.tsx</code> (2 tests — Partial (unit + demo verify + deferred #1001): `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-management.mjs`, #1001)</summary>

- L61: each feed's run from its job events (start, then end), and the check's end on the feed_run event listing their runs — *Partial (unit + demo verify + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-management.mjs`, #1001*
- L88: the check's end on a feed_run event that lists only some runs, none of them the provider's — *Partial (unit + demo verify + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-management.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feed-providers/delete-with-feeds.test.tsx</code> (1 tests — Partial (demo verify + deferred #1001): `ui/console/verify-management.mjs`, #1001)</summary>

- L18: offers no Delete while a feed uses it, and says why — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feed-providers/listing.test.tsx</code> (25 tests — Partial (demo verify + deferred #1001): `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001)</summary>

- L118: lists the root's folders, with their counts, above its files; a folder opens through the URL, the breadcrumb and Back walk up — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L150: reads a big folder 500 entries at a time; Load more appends, and a folder a later page brings lists above the files — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L166: sorts the current folder by name in the browser, folders and files each, and says it covers only the entries loaded — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L196: Add as feed on a later page reads every loaded page again, once, and keeps the row in view — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L220: offers Add as feed only the formats the provider's module writes, starting where its default feed allows, and marks the picker when core refuses the format — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L261: searches every path, 100 matches a page, the search in the URL; each match links to its folder, which leaves the search — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L292: Back out of a search shows the folder again, with its breadcrumb; Forward the search, its text in the box — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L310: sorts folders by the name shown, not core's key order: hosts/ before hosts-extra/ and hosts.d/ — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L321: names a folder named nothing (empty), and reads a typed prefix without its last / as that folder — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L338: an http provider (one URL, one feed) has no Files tab: its overview shows its URL and its feed — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L361: adding a feed by URL says which provider and feed read it — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L386: adding a URL that has its feed says so, and the settings chosen go with the request — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L417: sends the name typed as the feed's name, with its settings; nothing names the provider core creates — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L442: a new http provider's feed is created with the format chosen in the form — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L465: shows a github provider's Files tab when core's module list can't be read — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L476: reads a hand-typed q or prefix that looks like a number as text — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L489: says when there's no listing yet — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L495: a folder's link before the first listing says there's no listing yet, not an empty folder — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L503: the name sort's direction holds from folder to folder, Back included, until chosen again — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L526: an unknown folder lists nothing; a limited listing says so — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L535: keeps the rows when Load more fails, and Retry reads that page — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L560: opens the whole listing for a folder or a search that is taken, not for one dropped past core's bounds — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L600: is told apart by what the alerts name: the provider's cap, the installation's limit, one of the rest, not made yet, not known — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L611: says why in its row and what makes room, and does not offer Add as feed; a file not selected still does — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*
- L631: says so when the alerts could not be read, in a search too — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, `ui/console/verify-volume.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feed-providers/new-provider.test.tsx</code> (7 tests — Partial (demo verify + deferred #1001): `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #1001)</summary>

- L34: shows core's id_taken beside the id until the id changes, then creates under the new one — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #1001*
- L72: drops the refusal when renaming changes the id that follows the name — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #1001*
- L88: lets the admin type the id, refuses one core would refuse without sending it, and sends the module's one file with its feed's settings — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #1001*
- L126: lets the admin remove an unfinished tar pattern after switching to a single file — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #1001*
- L146: offers a module that writes one format only that one, says why, and sends it — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #1001*
- L164: offers a module that writes every format all of them, with no word about it — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #1001*
- L174: starts a new pattern from the module's default feed, and shows core's refusal of a format at the format — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feed-providers/pages.test.tsx</code> (31 tests — Partial (demo verify + deferred #1001): `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001)</summary>

- L112: says each provider's state and how many of its feeds wait for a review, with one link per provider to review them — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L127: shows the sidebar's count of new feeds from core's review queue — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L135: leads with what needs attention, and keeps the addresses of the old tabs — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L156: exposes HTTP archive members after detection and immediately for explicit tar — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L166: keeps the Files tab a link opened while the modules are still being read, and leaves it only for a module that lists no files — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L187: says a provider that is off, failing or paused, with what its feeds do meanwhile — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L198: lists the feeds that are on and in no bundle, whatever the alerts say, with when each was found if core says — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L211: adds several feeds to a bundle with one save of the bundle, says what happened, and moves focus to it — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L235: deletes several feeds with one save of the provider, after showing which and what else changes — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L267: shows every feed the delete takes, the ones not chosen too, and says how many went — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L287: does not say feeds were deleted when nothing was sent, and returns the focus to the button after Cancel — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L313: acts on the rows that are listed only: a selection made under Its feeds is not carried into To review — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L330: says a feed that could not be turned off, with core's reason, where the outcome is said — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L341: turns one feed off from its row, and says what happened where the row was — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L357: keeps the files that got no feed in view, with why, how many, and that core names only the first of them — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L383: shows where its settings come from, sends only what is set here, and keeps the preset's source when the preset is removed — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L411: does not remove a preset chosen in the draft before core says what it gives, nor when core cannot say — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L452: sets the trigger here as one value, and Reset gives it back to the default — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L477: names the feeds a save would delete and asks; nothing more is sent on no, and the confirmed save deletes them — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L506: does not take or delete files from the Files tab while the settings hold a draft, and says why; other decisions stay — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L527: links a problem to its field, and says one no control holds by name, without a link to nothing — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L564: keeps an entry's format in view when the module does not write it, and does not send what core would refuse — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L587: does not offer to delete a provider that has feeds, and deletes one that has none — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L604: draws the checks read so far and says how far back they reach — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L624: labels an archive refusal and keeps core's words, which name the member — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L643: keeps, on Remove preset, every leaf the preset gives, nested ones too, or a broken preset's last definition (#70, unit) — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L657: leaves a files entry's unset rule options and format options out instead of sending null (#70, unit) — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L664: counts a feed as waiting while it is on and in no bundle — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L673: excludes a deleted feed's file as a pattern that matches only it, once, and not past the cap — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L682: reads the skipped files from the two alerts that hold them, and a provider's state from its status — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*
- L696: turns the checks read into a line of those that worked and one of those that failed, an hour a point — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feed-providers/planning-budget.test.tsx</code> (3 tests — Retired: Retired)</summary>

- L19: says a choice fits the budget — *Retired → Retired*
- L25: shows a slowdown with each feed's estimated cost — *Retired → Retired*
- L44: says when no k fits — *Retired → Retired*

</details>

<details>
<summary><code>ui/src/features/feed-providers/presets.test.tsx</code> (2 tests — Partial (demo verify + retired): `ui/console/verify-management.mjs`, #1001)</summary>

- L19: says what a pending install waits for, or why its feeds won't join — *Partial (demo verify + retired) → `ui/console/verify-management.mjs`, #1001*
- L26: shows the pending state on the page, and keeps what an install did under the preset — *Partial (demo verify + retired) → `ui/console/verify-management.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feed-providers/unread-status.test.tsx</code> (1 tests — Deferred (#1001 live): `ui/src/api/events-invalidation.test.tsx`, #1001)</summary>

- L11: shows its health as unknown and the read's error with Retry; Retry shows the status — *Deferred (#1001 live) → `ui/src/api/events-invalidation.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/check-views.test.tsx</code> (3 tests — Partial (unit + demo verify + deferred #1001): `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-parity.mjs`, #1001)</summary>

- L22: marks every feed's status, checks and learned schedule stale; its runs, a run, its entries and its export size only for its listed runs (unit) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-parity.mjs`, #1001*
- L64: an open feed's status and learned schedule read again on an event listing only another feed's run (its check found it unchanged) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-parity.mjs`, #1001*
- L76: an open feed's check history reads again on an event listing only another feed's run — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-parity.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/entry-allow-ipv6.test.tsx</code> (1 tests — Partial (unit + demo verify + deferred #1001): `ui/src/lib/misc.test.ts`, `ui/src/features/bundles/rule.test.ts`, `ui/console/verify-consistency.mjs`, #1001)</summary>

- L7: offers Allow for names and IPv4 addresses only — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/src/features/bundles/rule.test.ts`, `ui/console/verify-consistency.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/entry-allow-name.test.tsx</code> (2 tests — Partial (unit + demo verify + deferred #1001): `ui/src/lib/misc.test.ts`, `ui/src/features/bundles/rule.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-parity.mjs`, #1001)</summary>

- L20: turns core's reversed key back into the name — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/src/features/bundles/rule.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L45: maps each kind of key — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/src/features/bundles/rule.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify-parity.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/export-size.test.tsx</code> (1 tests — Partial (unit + deferred #1001): `ui/src/api/events-invalidation.test.tsx`, #1001)</summary>

- L41: an event listing another feed's run leaves it; one listing its run reads it once — *Partial (unit + deferred #1001) → `ui/src/api/events-invalidation.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/import-bounds.test.tsx</code> (10 tests — Partial (unit + demo verify + deferred #1001): `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001)</summary>

- L25: the streaming classifier keeps only what tells the kind — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L46: sends a file's bytes as they are, a BOM and bytes that aren't UTF-8 included (core checks them) — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L54: refuses a file larger than core takes before reading it, by the download size cap in the settings — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L71: reads the cap from the settings, else takes core's default — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L78: Import… refuses a plain list over the cap without reading it or sending anything — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L108: Import into a new feed refuses a file over the cap without reading it or sending anything — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L132: sends pasted text as it is, a surrogate pair across a read slice included — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L144: refuses an export whose format_options don't read as the feed's (same_format) — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L157: compares a new feed's safety_check_against with the export's as a set — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L170: compares a feed's rule policy as it applies (an unset switch: keep on a manual feed, drop on a provider feed) — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/misc.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/import-conflicts.test.tsx</code> (4 tests — Partial (unit + deferred #1001): `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/model-policy.test.ts`, #1001)</summary>

- L43: test/contract.ts models core's comparisons — *Partial (unit + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/model-policy.test.ts`, #1001*
- L71: test/contract.ts models an import into a feed: the query's settings and an export's format must be the feed's — *Partial (unit + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/model-policy.test.ts`, #1001*
- L100: pins the feed's format for a plain list, misp-warninglist for a MISP list, nothing for an export — *Partial (unit + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/model-policy.test.ts`, #1001*
- L110: shows core's refusal of a MISP list into a line-format feed in the dialog — *Partial (unit + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/model-policy.test.ts`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/import-file-choice.test.tsx</code> (8 tests — Partial (demo verify + deferred #1001): `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001)</summary>

- L20: tells an export whose marker is past 256 KiB but within 64 lines, and sends none of its settings — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001*
- L31: sends no format or category from the Import dialog for such a file — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001*
- L43: still treats a long plain list as one, and a header settled in the head as final — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001*
- L53: mirrors core's read_header: 64 lines of any length, Unicode trim, first-seen and blank lines end it — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001*
- L75: reads across chunks, and stops at the end of the header — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001*
- L118: ignores an earlier file's inspection that ends after a later choice's — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001*
- L133: can't send the previous file while the next one is being read — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001*
- L151: keeps saying it reads while the latest file is still being read, and stops when the choice is cleared — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/console/verify-management.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/import-new-feed.test.tsx</code> (3 tests — Partial (unit + demo verify + deferred #1001): `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1001)</summary>

- L73: sends no format or category for a text file export, and shows what it declares — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1001*
- L101: sends the picked format, category and domains_as for a plain list — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1001*
- L117: builds the query from the file's kind — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/import-settings.test.tsx</code> (7 tests — Partial (unit + demo verify + deferred #1001): `ui/src/lib/feed-formats.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001)</summary>

- L34: reads a picket_feed after a long list while sending, and sends none of the export's settings — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/feed-formats.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L40: still sends the category for a long MISP list without picket_feed — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/feed-formats.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L44: reads top-level keys across chunks, escapes and nesting — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/feed-formats.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L71: reads the version from the feed's status after a feed_run while the editor was closed — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/feed-formats.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L89: says core's words when its middleware refuses the import, not that the file changed — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/feed-formats.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L103: reads the version again after a 409, so the next try goes through — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/feed-formats.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L137: imports a JSON export saved with a BOM — *Partial (unit + demo verify + deferred #1001) → `ui/src/lib/feed-formats.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/manual-file-base.test.tsx</code> (9 tests — Partial (unit + demo verify + deferred #1001): `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001)</summary>

- L35: never reads the file after a save, so a later append makes the next save a 409, not a silent overwrite — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L60: a save core's middleware refuses (an instance recovery replaced the data) is no edit conflict — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L74: reloads a clean editor when a run of another version arrives, and warns a dirty one — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L102: keeps waiting past 4 s instead of showing the previous run, then shows the matching run — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L120: finds the run by polling when no event comes — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L132: says so when a newer save took the run, and when the feed is disabled — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L147: doesn't wait for a run of a disabled feed — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L160: tracks the editor's dirtiness without turning the document into a string per keystroke — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L183: imports into a manual feed with the editor's version, without reading the file again — *Partial (unit + demo verify + deferred #1001) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/manual-file-coalesced-runs.test.tsx</code> (4 tests — Restored (unit) + Deferred (#1001 live): `ui/src/api/events-coalesced.test.tsx`, #1001)</summary>

- L26: shows its save's run from an event listing other feeds' runs too, on that event — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L44: takes another writer's save from its run in a coalesced event without reading the runs; another feed's run of a later save changes nothing — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L64: reads its runs when an event lists only some, so a save it left out is placed — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L78: finds its save's run on an event that lists only some, before the poll's next read — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/manual-file-line.test.tsx</code> (16 tests — Partial (unit + demo verify + retired): `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001)</summary>

- L52: holds only the newest save, however many saves get no run (e.g. a disabled feed's) — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L63: starts a new line for each page (no state shared between pages or tests) — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L71: picks up a manual save run from the feed_run event — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L85: shows the saved text, its version and run, and the next save is based on it — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L119: an editor whose save is out stays open over a tab switch (its draft: polish V1): the save lands as its own, and text typed after it stays — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L159: doesn't take a run of a save still in flight as another writer's — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L180: doesn't take a file read that overlapped a save as another writer's save — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L217: doesn't take a file read that a save started during as another writer's save — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L250: keeps text typed while its save is in flight, unsaved — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L271: opens on a file whose run hasn't ended without reading it again or calling it another writer's — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L283: takes the file when its cache is older than a save the page saw — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L306: doesn't show the banner again after Keep editing — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L328: ends the wait with that run, reloads the clean editor, and the next save is based on the file — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L354: tells a run of the page's own earlier save by its time, without reading the file (F3) — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L382: places a run or read that may be of a write in flight only once the write landed — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*
- L404: marks it stale on a reconnect or lagged stream, without reading it; an open one isn't touched — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-review.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/manual-file-recheck.test.tsx</code> (3 tests — Deferred (#1001 live): `ui/src/api/events-coalesced.test.tsx`, #1001)</summary>

- L62: a failed import: another writer's append whose run arrived meanwhile shows — *Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L78: an unchanged import: the same — *Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L94: pageWrite tells the editors when a write ends without a save to wait for — *Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/manual-file-replaced.test.tsx</code> (4 tests — Partial (demo verify + deferred #1001): `ui/console/verify-review.mjs`, `ui/src/api/events-coalesced.test.tsx`, #1001)</summary>

- L70: a clean editor reads the file once and takes it, older save time and all — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/src/api/events-coalesced.test.tsx`, #1001*
- L81: a read out when the replacement is seen (it read the file before it) is sent again — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/src/api/events-coalesced.test.tsx`, #1001*
- L121: a dirty editor keeps its text and says the file changed; Reload takes the recovered file — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/src/api/events-coalesced.test.tsx`, #1001*
- L133: an editor closed at the time (another tab of the page) opens on the recovered file, read once — *Partial (demo verify + deferred #1001) → `ui/console/verify-review.mjs`, `ui/src/api/events-coalesced.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/manual-file-save-times.test.tsx</code> (10 tests — Restored (unit) + Deferred (#1001 live): `ui/src/api/events-coalesced.test.tsx`, #1001)</summary>

- L46: takes the save time from the save's answer, ignores an older run's event without reading, and reads the runs on its own run's event — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L72: takes another writer's save from its feed_run event: a clean editor reloads, without reading the runs — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L87: ignores events of runs that read no save (a re-ingest, a confirmation) and of other feeds — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L111: doesn't take a file read that shows a save still in flight as another writer's — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L144: doesn't wait for a run after an import that changed nothing — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L167: takes another writer's save from the runs read after a reconnect (events missed) — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L185: takes a newer file a refetch brings (e.g. Retry after a failed read) — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L199: places neither the status nor the runs a poll reads while a save is in flight — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L238: says no run comes when the feed was disabled elsewhere after the save — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*
- L253: keeps the cached file for a run of its own save or an earlier one — *Restored (unit) + Deferred (#1001 live) → `ui/src/api/events-coalesced.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/manual-file-waits.test.tsx</code> (10 tests — Partial (unit + deferred #1001): `ui/src/api/jobs-order.test.tsx`, #1001)</summary>

- L53: keeps text typed while the reload downloads, and says the file changed — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*
- L74: keeps waiting when a run of an older save, in flight before this save, ends after it — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*
- L97: doesn't take an earlier run of a text that comes back as this save's run — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*
- L138: notices another writer's save of a text the editor saw before — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*
- L156: places saves by time, not by version (learn) — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*
- L177: doesn't wait after an import into a disabled feed — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*
- L197: stops waiting when the newest run already read the saved text, and says so — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*
- L217: says when core tries the run again (manual_retry_at), and still shows that run — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*
- L236: refetches everything else; a feed_run marks only a closed editor's file stale — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*
- L255: an open editor reads its runs after a reconnect instead of the file — *Partial (unit + deferred #1001) → `ui/src/api/jobs-order.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/pages.test.tsx</code> (46 tests — Partial (unit + demo verify + deferred #1001): `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001)</summary>

- L77: saves an edit made as the previous filter reaches the router — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L93: ignores blur from an abandoned filter when Back restores another view — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L108: discards an IME completion %s Back and accepts a new composition — *Restored (unit + layout) → `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`*
- L139: says where each feed comes from, its state and which bundles use it; an unused feed says so — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L156: filters to the feeds no bundle takes — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L168: puts a feed's state in one word, worst first (unit) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L181: leads a manual list with its file and a provider's feed with its overview; settings come before the history tabs — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L193: keeps old addresses working: Runs is Updates, Check history is under Advanced — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L203: says a feed in no bundle is used nowhere, and adds it to a bundle with one save and the outcome on the page — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L222: is said on the overview with what the feed uses meanwhile, and opens with why, what happens next and what can be done — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L249: accepts the update reviewed by its content after asking, and says where the accept stands; a rejection says why (A-7) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L280: follows the feed's status once an accept is queued, so an update another gate then rejects can be discarded — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L311: says how a wait ended on the run's row, and that a rejected update is not accepted by hand (A-7) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L325: follows an old number to the update that came of it (an alert or a link names the number it had while it waited) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L337: says a number that is no longer kept is gone, and where to look — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L343: does not call an update gone when it could not be read: the failure shows, with Retry — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L352: says the update is being judged again after its gates are changed, as a job that ends accepted, held or rejected — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L371: says what the damaged files still gave and how many downloads were read again — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L385: says a rejected update is not tried again by itself, and offers the gates — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L396: words a download a newer one replaced, and an import that went stale, as what they are: no gate, no gate action — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L417: works out the change limit as core does (unit) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L427: explains how to recover aggregate history before saving only a hostname policy change — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L440: shows a manual list only the gate that judges a save; a provider's feed has them all — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L456: offers each kind of rule beyond a plain block with its default, saves a choice, and leaves out what cannot apply — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L475: asks before a format change replaces the feed's entries, and sends nothing when the answer is no — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L502: shows the way a plain list's names match when it says none (the name itself), and warns and asks only for another way — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L532: compares what a format reads with, not what is written down (unit) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L542: offers a provider's feed only the formats its provider's module writes, says why, and shows core's refusal at the format — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L570: offers a manual list every format, with no word about a module — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L581: says which reference bundles the feed is checked against, and that no check runs for a feed in no block bundle — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L597: marks each gate Default or Set here by core's view, and a Reset sends the feed without it — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L620: drops the expiry with a mode that does not keep adding, and sends the mode whole — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L637: knows each option's default: a downloaded feed drops redirects and client rules, a manual list keeps them (unit) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L644: reads an option left unset and the same option set to its default as one policy (unit) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L653: calls a rule option that states its default the default, not a value set here — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L667: names the bundles it leaves, deletes it after the confirmation, and returns to the collection — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L682: does not offer to delete a system feed, and finds the bundles a feed is in (unit) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L726: offers a plain list its rule handling and reference bundles, and sends only what is set — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L747: starts the chosen reference bundles from what the category gives — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L764: sends selected hostname, category and reference settings for raw MISP and preserves export settings — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L783: keeps core's refusal, with its problems, in the form; another file clears it and the import goes through — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L821: shows the format the export's entries were read in, and sends an export that reads as the feed does — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L836: does not send an export read in another format, and says which two — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L849: names both ways of matching names when a plain export and a plain feed differ in it — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L858: renders non-string declared domains_as safely and refuses the import — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*
- L868: compares an export with a feed as core does (unit) — *Partial (unit + demo verify + deferred #1001) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-parity.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/features/feeds/run-coming.test.tsx</code> (4 tests — Partial (unit + deferred #1001): `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/jobs-order.test.tsx`, #1001)</summary>

- L40: keeps waiting, saying nothing, while core is idle with nothing to retry but no run read the file yet — *Partial (unit + deferred #1001) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/jobs-order.test.tsx`, #1001*
- L58: says core made no run when the file changed again and the newest run already read the newer text — *Partial (unit + deferred #1001) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/jobs-order.test.tsx`, #1001*
- L75: shows a manual feed's file version and pending retry on its Status tab — *Partial (unit + deferred #1001) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/jobs-order.test.tsx`, #1001*
- L88: polls at once when a job of the feed ends (job event), e.g. a run that failed and is retried — *Partial (unit + deferred #1001) → `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/jobs-order.test.tsx`, #1001*

</details>

<details>
<summary><code>ui/src/features/find-setting/find-setting.test.tsx</code> (11 tests — Restored (unit + layout): `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`)</summary>

- L13: has a part for every setting of a page that is laid out in parts — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L17: finds by name first, then by place or core's path, then by what it does, and needs every word — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L25: puts the settings of the page that is open first among equals — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L31: offers a gate that judges downloads only on feeds that have downloads — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L37: leaves out what an object cannot show: an upstream a preset builds — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L43: finds the edges' DNS ports and name, and a trust store's setting — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L48: knows a page of an object from a list, a trial or a new one — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L56: opens from any page with Ctrl K, asks which object, and lands on the setting's control in its part — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L76: stays on the object that is open, keeping its draft — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L89: gives the focus back when it is closed without a choice — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*
- L101: says when nothing matches, and when no object has the setting — *Restored (unit + layout) → `ui/console/routing.test.ts`, `ui/console/components.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/console/verify-settings.mjs`*

</details>

<details>
<summary><code>ui/src/features/history/history.test.tsx</code> (3 tests — Retired: Retired)</summary>

- L12: lists each change with its object, time and address, and shows what one change replaced — *Retired → Retired*
- L41: keeps its rows and the open change when the next page fails; Retry loads it — *Retired → Retired*
- L73: says so when nothing is recorded, and is where the old Settings tab leads — *Retired → Retired*

</details>

<details>
<summary><code>ui/src/features/lan-ca/events.test.tsx</code> (9 tests — Partial (unit + deferred #996): `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996)</summary>

- L27: captured: rotated names the new root and the one it replaced; it is the one kind core sends — *Partial (unit + deferred #996) → `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996*
- L44: a dirty draft's notice names the root another tab's rotation replaced — *Partial (unit + deferred #996) → `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996*
- L57: this tab's rotation names the root it replaced; lanca_served then shows the listener on the new root, with no notice to wait for — *Partial (unit + deferred #996) → `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996*
- L94: says each state in words with what happens next: current, another root with its fingerprint, no certificate, edge offline — *Partial (unit + deferred #996) → `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996*
- L127: what an offline edge serves is 'not known', and it does not keep the zones from changing — *Partial (unit + deferred #996) → `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996*
- L145: the confirmation lists no certificates when every one is on the current root — *Partial (unit + deferred #996) → `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996*
- L155: lanca_served reads the LAN CA view again, so an edge's progress shows without polling; an edge's status events read nothing of it — *Partial (unit + deferred #996) → `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996*
- L199: a lanca event reads the settings and the identity again, nothing else (unit) — *Partial (unit + deferred #996) → `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996*
- L210: a lanca_served during the first settings read isn't undone by that read's older answer (Codex) — *Partial (unit + deferred #996) → `ui/src/api/events-invalidation.test.tsx`, `ui/console/components.test.tsx`, #996*

</details>

<details>
<summary><code>ui/src/features/lan-ca/lan-ca.test.tsx</code> (30 tests — Partial (unit + demo verify + deferred #996): `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996)</summary>

- L56: only a web certificate from the LAN CA changes with the root (web.tls managed, core's default) — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L69: the new root can't be installed beforehand, and the steps say so instead of promising a download — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L76: the ways back in: the certificate warning, the plain-HTTP port when set, the file on core's host — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L90: the page states the effect and the ways back before anything is confirmed, and again in the confirmation — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L111: with certificate files or no TLS it says this browser is not affected, and lists no way back — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L127: says this browser loses the page on its next connection, and that devices fail as soon as their edge re-issues — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L144: the confirmation and the warning list the steps for core's own web settings — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L157: the done alert says to install the root on this browser now, with the plain-HTTP link when set — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L184: computes a root's fingerprint as core writes it; none without a certificate — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L192: takes exactly one certificate from core's answer, and gives a PEM of the very bytes it fingerprints — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L220: fetches the root at once, checks it against the fingerprint core reported, and offers it to save or copy; the result takes the focus — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L248: asks before leaving until the root is copied, or saved and the save confirmed: a save not confirmed (it may have been cancelled) still asks — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L284: says when the root could not be fetched, fetches it again on request, and still asks before leaving — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L302: warns when the certificate fetched is not the root core reported — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L316: a certificate that isn't the root core reported, saved or copied, still asks before leaving; it is fetched again on request — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L363: an answer with more than one certificate is not taken: nothing to save or copy, and it is fetched again on request — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L383: a Copy that finishes after the certificate was fetched again says nothing and keeps nothing, worked or not — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L429: a certificate this browser can't check is offered, and saving it still asks before leaving — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L453: with certificate files, the root is offered for the devices and leaving asks nothing — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L469: a root replaced by a change made elsewhere is fetched and held too — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L493: finds the edges' name when it is set and core's own names, and says when this page is open under one — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L502: says the edges' name changes with the first zone while it isn't set — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L514: says core's own name changes with the first zone while it has none set — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L522: lists them with where to rename each, and offers no change core would refuse — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L548: shows the edges' certificates apart from what devices trust, and says device trust is not known — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L565: says so when no edge has a certificate, without a table — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L573: a zones draft asks before the page is left; Keep editing keeps it — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L592: links the Identity tab's LAN CA to it — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L600: its old address under Settings leads to the page — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L607: is in the sidebar under Network — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-consistency.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/lan-ca/refusals.test.tsx</code> (10 tests — Partial (unit + deferred #996): `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996)</summary>

- L18: captured: a replaced root is `lanca_root_changed`; core has no 409 for edges that are behind — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*
- L39: lanca_root_changed: names the root core has now, once, and Reload settings puts the draft on it to decide again — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*
- L93: keeps the refusal and says the reload failed; the draft stays off the replaced root; a later reload that reads them rebases — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*
- L143: shows core's 409 for a root replaced meanwhile as 'changed elsewhere', with core's words and the root it has now — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*
- L174: shows core's 422 in words: the names to move first (with the two-step path), or zones core won't take — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*
- L204: tells core's refusals apart: replaced root, clock, orphans, others; only the clock keeps a change from being offered (unit) — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*
- L224: offers no change while core's clock isn't synchronised and says why; a 503 meanwhile shows core's words — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*
- L251: polls while clock_synced is false and stops once it is; the change is offered then — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*
- L279: polls only for a view read that says the clock isn't synchronised (unit) — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*
- L287: doesn't poll a synchronised core's settings — *Partial (unit + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-consistency.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/lan-ca/rotation.test.tsx</code> (17 tests — Partial (unit + demo verify + deferred #996): `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996)</summary>

- L16: shows the current root: fingerprint, zones, when it was made and its downloads — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L33: changes the zones after a warning: one PUT of lanca.zones with the root it replaces, then the new root and what each edge serves; nothing holds up the next change — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L102: a dirty draft whose root another change replaced says so and sends nothing until Reload or Keep my zones — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L146: its own rotation shows at once from core's answer, before the settings are read again — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L184: Reload drops the draft for the zones of the root core has now; a clean form follows a new root by itself — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L207: Undo after another change replaced the root drops the draft and its base: nothing is left unsaved — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L230: a root replaced while the confirmation is open: the change still names the root the admin decided on — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L251: never says the root changed since editing while its own rotation is out — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L300: shows the new root and the re-trust instruction when a proxy timed out (504), Core failed after commit (500), or a proxy returned 503 — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L327: says the outcome isn't known while the root is unchanged, and shows the new root when core's event comes — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L352: a root that changes to other zones after the outcome was left unknown is another change's — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L371: an answer lost while the root went to other zones (another change): no 'rotated', the draft against the root core has — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L404: shows the new root at once from the settings read right after, when the connection dropped or a 2xx came without the settings view — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L443: with core's own web certificate file, a lost answer and a new root say nothing about this browser — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L482: an answer lost and the settings unreadable: says so, and how this browser gets the new root over the plain-HTTP port — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L514: a 200 that kept the root says nothing changed, not 'a new root' — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L533: a 503 is the clock only when core's error code says so (unit) — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/lists/settings.test.ts</code> (1 tests — Covered (existing): `ui/src/features/lists/inherit.test.ts`)</summary>

- L6: shows a percent with two decimals, or the control's word for none — *Covered (existing) → `ui/src/features/lists/inherit.test.ts`*

</details>

<details>
<summary><code>ui/src/features/lookup-providers/pages.test.tsx</code> (42 tests — Partial (unit + demo verify + deferred #1000): `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000)</summary>

- L60: says whether each provider works and which profiles ask it, and when — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L73: a failed call after a wrong verdict says the wrong verdict may be cached, and what clears it (unit) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L85: says a provider no profile asks checks no query — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L91: picks up a scheduled error while the provider list stays open — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L108: shows a call error and its reason in the list and explains the pending confirmation on the overview — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L139: shows no verdict when the provider rate-limits a self-test — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L150: shows core's status in words: calls, failures, latency, verdicts, the published set and the last self-test — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L169: names the profiles that ask it, before or after answering — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L177: runs Test now and keeps the result on the page; shows core's refusal when the module has no self-test — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L216: says core is still loading the saved settings (409), and Retry runs the test once it has — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L237: flushes on every edge and core and names the new generation of verdicts — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L249: charts core's own per-provider series beside the edges' ones, at the old address too — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L266: says where each limit counts, saves one change, and sends Clear cached verdicts only when ticked (off by default: a save keeps them) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L298: keeps the save bar on the other tabs while a change is unsaved — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L321: unparsed JSON stays, out of sight, while another tab shows, is not saved, and Discard changes drops it — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L355: a change to the connection settings says cached verdicts are kept unless the save is asked to clear them (#189) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L377: a change saved elsewhere does not replace unparsed JSON: the text stays and the other fields follow core — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L388: a change saved elsewhere while a setting is edited asks: Load the latest or Save mine over it — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L408: is not offered while a profile asks it: core would refuse, so the profile is named with where to change it — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L419: deletes one nothing names after a confirmation, and returns to the collection — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L431: counts a profile that only alerts on its verdicts as naming it (unit) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L441: does not offer a bundle core refuses in a scope: a safety-check bundle, or a block bundle that can have a part on disk — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L452: counts a feed provider whose file settings check the feeds it adds against the bundle — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L470: is created from a name, a module core lists and the upstream group it asks, and takes its id from the name — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L491: inherits from a preset: shows what it gives, makes its group from the same service's group preset, and saves only the reference with what is set here (#12) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L529: keeps a setting set here when the preset changes under it, and says when the preset does not build (#12) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L552: puts the module and the preset back on Discard changes, and asks core again without them — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L578: starts on the preset the address names, its module included — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L593: names what is missing before sending anything — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L611: says where each setting comes from, sends only what is set here, and Reset brings back what is inherited — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L657: sets one module setting here when one is edited, and Reset gives the setting back to the preset — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L680: turns the preset's self test off with its switch, as a setting of its own with Reset (null over the preset's) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L701: shows the chain it inherits from, and resets the connection to the preset with a save of its own — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L731: says why a preset it names is not applied — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L738: asks before saving over intents changed elsewhere, and keeps a setting the other admin reset as reset — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L762: takes an explicit null set elsewhere as a change: a save from before it asks first — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L784: changes or removes the preset of a saved provider, previewing what changes, and follows what the draft would inherit (#12) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L814: names a preset core cannot apply by its reference, and offers to remove it — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L834: asks for one upstream group, with no server list and no transport, and saves the group by reference — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L864: warns with the plain-DNS words when the group is plain, and the provider says it is unencrypted — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L874: makes a new group from the NextDNS group preset for a provider from the NextDNS preset, asking for the profile (#12) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*
- L897: takes a plain group's warning from the module and leaves out a transport that doesn't apply (unit) — *Partial (unit + demo verify + deferred #1000) → `ui/src/features/edges/facts-and-feeds.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-coverage.mjs`, #1000*

</details>

<details>
<summary><code>ui/src/features/lookup-providers/routes.test.tsx</code> (2 tests — Restored (unit) + Retired: `ui/console/routing.test.ts`)</summary>

- L16: shows the effective proxy, sets one here with Reset back to direct, and leaves the DNS group out while it has one — *Restored (unit) + Retired → `ui/console/routing.test.ts`*
- L56: shows the effective route of the group its names resolve through when it chooses one — *Restored (unit) + Retired → `ui/console/routing.test.ts`*

</details>

<details>
<summary><code>ui/src/features/lookup-providers/self-test-reload.test.tsx</code> (1 tests — Deferred (#1000 live): `ui/console/verify-management.mjs`, #1000)</summary>

- L10: models Test now's refusals: 409 conflict, 422 invalid, 503 busy; nothing else (unit) — *Deferred (#1000 live) → `ui/console/verify-management.mjs`, #1000*

</details>

<details>
<summary><code>ui/src/features/overview/overview.test.tsx</code> (9 tests — Partial (demo verify + layout + deferred #1005): `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005)</summary>

- L26: words an offline edge with how long it has been offline and when its alert opens, by core's count — *Partial (demo verify + layout + deferred #1005) → `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005*
- L34: words a condition an edge reports by its alert kind and key — *Partial (demo verify + layout + deferred #1005) → `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005*
- L42: computes totals from the edges' counters and shows the top lists from the query log — *Partial (demo verify + layout + deferred #1005) → `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005*
- L76: says a total was not recorded or could not be read, never zero — *Partial (demo verify + layout + deferred #1005) → `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005*
- L85: keeps the range and edge in links to Queries and to a device — *Partial (demo verify + layout + deferred #1005) → `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005*
- L118: lists what needs a person: alerts by cause, and what waits without an alert, each with where to act — *Partial (demo verify + layout + deferred #1005) → `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005*
- L141: shows the same items in the top bar's panel — *Partial (demo verify + layout + deferred #1005) → `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005*
- L153: does not say nothing needs attention while a condition is on its way to an alert — *Partial (demo verify + layout + deferred #1005) → `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005*
- L186: says what could not be checked instead of that nothing needs attention — *Partial (demo verify + layout + deferred #1005) → `ui/console/verify.mjs`, `ui/scripts/layout.test.mjs`, #1005*

</details>

<details>
<summary><code>ui/src/features/presets/presets.test.tsx</code> (9 tests — Partial (unit + demo verify + retired): `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`)</summary>

- L33: opens from the Presets button of %s, with that page's presets — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`*
- L51: has the presets that make a provider on Feed providers, and says where the others are — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`*
- L62: says what each group preset is and uses it, and previews its members in Details — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`*
- L89: says what an upstream preset sets, its parameters, and counts the members of groups that name it — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`*
- L103: says what a feed preset installs, and what installing one made — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`*
- L113: installs a manual list from Feeds — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`*
- L124: still says what an install did, or why it failed, once the picker was closed meanwhile — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`*
- L139: is where a preset badge on %s leads, at the preset's entry with its details open — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`*
- L158: starts a group and an upstream on the preset the address names, and refuses one the release lacks — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-parity.mjs`*

</details>

<details>
<summary><code>ui/src/features/preview/query-preview.test.tsx</code> (10 tests — Retired: `ui/src/features/check/preview.test.ts`)</summary>

- L38: shows policy confirmation, provider uncertainty and conditional grants without saving — *Retired → `ui/src/features/check/preview.test.ts`*
- L59: explains unknown source-dependent admission without claiming a refusal — *Retired → `ui/src/features/check/preview.test.ts`*
- L69: shows the ingress limitation even when the source address is known — *Retired → `ui/src/features/check/preview.test.ts`*
- L84: compares the pending profile draft and reports a missing historical version — *Retired → `ui/src/features/check/preview.test.ts`*
- L104: rejects malformed sample records before requesting a preview — *Retired → `ui/src/features/check/preview.test.ts`*
- L118: invalidates an earlier result when the named profile changes — *Retired → `ui/src/features/check/preview.test.ts`*
- L135: compares a pending edit with serving policy — *Retired → `ui/src/features/check/preview.test.ts`*
- L146: reports policy_not_ready without overwrite controls — *Retired → `ui/src/features/check/preview.test.ts`*
- L159: keeps typed input on a prop refresh without creating a save conflict — *Retired → `ui/src/features/check/preview.test.ts`*
- L169: uses serving policy when the pending profile draft disappears — *Retired → `ui/src/features/check/preview.test.ts`*

</details>

<details>
<summary><code>ui/src/features/profiles/profiles.test.tsx</code> (24 tests — Partial (existing + demo verify + deferred #998): `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998)</summary>

- L25: lists each profile with who gets it, what it blocks with and what is on trial — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L52: says in a line what an edit reaches, and which edges' groups and tags are not ready — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L74: is chosen in Basics, said before it is saved, and shown where the profile is named — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L93: starts, for a new profile or a copy, as one no other profile has — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L104: derives the id from the name until the id is typed, creates it and opens it — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L142: resets id and DNS-name derivation when a new profile draft is discarded — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L158: starts as a copy of another profile, without its identity — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L170: waits for the source overrides before offering to create a copy — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L187: copies from core's view alone, not from an older read of the profile (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L198: reads the original again when the copy opens, rather than a view read for another page (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L211: copies a profile that sets nothing here as one that sets nothing, and keeps the reader's edits — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L232: keeps the copy's source and the reader's edits when a later read of the original fails (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L251: starts over from another original when the copy's source changes (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L259: reads the source again when the copy comes back to it after leaving it (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L270: offers no copy while core cannot read what the source sets here (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L279: puts core's problem on its field, in the summary, and marks the field — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L305: checks the id before sending, as core would — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L317: shows who gets the profile, how it is reached and what it does — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L335: shows a separate DNS name in the header, overview addresses, and profiles list — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L355: warns on the overview when the profile blocks nothing and no device gets it — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L364: keeps a draft when the tab changes, marks the tab, and says what saving does on every tab — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L398: asks before leaving the page with unsaved changes — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L410: takes a problem's link in the summary to its field on another tab — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*
- L445: keeps the draft when a refresh of the profile fails, says so, and Retry keeps it — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/src/features/profiles/writes.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-settings.mjs`, #998*

</details>

<details>
<summary><code>ui/src/features/profiles/protection.test.tsx</code> (9 tests — Partial (demo verify + deferred #998): `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998)</summary>

- L16: names each list's controls by the list and the row they act on — *Partial (demo verify + deferred #998) → `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998*
- L35: keeps the focus on a moved row, announces its place once, and says what the order changes — *Partial (demo verify + deferred #998) → `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998*
- L53: after a row is removed puts the focus on the next row, else the previous one, else the add control — *Partial (demo verify + deferred #998) → `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998*
- L72: keeps the focus in the trial list after Enforce and after Stop trial — *Partial (demo verify + deferred #998) → `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998*
- L91: offers a trial only of bundles core accepts, with the reason for the others — *Partial (demo verify + deferred #998) → `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998*
- L110: says when a trial started and what it has counted, with the way to its results — *Partial (demo verify + deferred #998) → `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998*
- L122: does not show a count for a trial whose bundle has no built version, nor a start the journal does not hold — *Partial (demo verify + deferred #998) → `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998*
- L131: warns that a trial sees only what the profile logs — *Partial (demo verify + deferred #998) → `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998*
- L138: attaches a lookup provider, says whether it can block, and saves it as core reads it — *Partial (demo verify + deferred #998) → `ui/console/verify-management.mjs`, `ui/console/verify-assignment.mjs`, #998*

</details>

<details>
<summary><code>ui/src/features/profiles/settings.test.tsx</code> (36 tests — Partial (existing + demo verify + deferred #998): `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998)</summary>

- L21: shows where each value comes from, and Reset writes the default back — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L56: names a profile's forward zones on its closed section, even when nothing else there is set (#149) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L63: says in a closed section of a new profile that nothing in it is set — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L70: renders only the settings that apply, and marks a card about what is in it — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L92: chooses its upstream group in the searchable dialog, plain or encrypted, never a dropdown — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L121: offers confirming the firewall before answering as an enforcing setting, says what it does not cover, and warns about a short grace (#133) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L153: says which lookup providers alert now when the setting means every security provider — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L168: shows what core warned about on a save that went through — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L184: edits a profile's DNS name separately from its id and warns about clients using the old address — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L236: does not report zero named devices when the 24h reach response is incomplete — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L270: sends the saved number, not an empty one, for a limit whose field was emptied and then hidden — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L306: checks the lifetimes before sending: an empty one is said on its field — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L332: says a problem core found in a field the form does not show at the top, by the field's name and why it is not there — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L373: follows core while nothing is unsaved, so a later save keeps what was changed elsewhere — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L389: keeps the draft and says so when the profile changes under it; Load the latest drops the draft — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L404: keeps the reader's changes on top of an enforcement that arrived under the draft — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L418: does not save over a change it has not seen; saving mine keeps the other change where the two do not meet — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L434: says in words what saving mine replaces when both sides changed the lists core checks together — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L462: does not drop a value set elsewhere that equals its default: a rename asks first, and saving mine keeps it — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L478: does not bring back a value reset elsewhere when saving mine over it — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L492: does not write over a change that lands between the read a save composes from and its write — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L507: composes again on what core has when a write lands under a save of mine over it — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L521: takes its values and where they come from from one read of core's view, not from an older read of the profile — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L532: asks again, on what core has then, when a change lands elsewhere while the question is open — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L550: asks again when the other side's value at a confirmed setting moved meanwhile — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L570: leaves nothing waiting when the page goes while the question is open — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L589: keeps a system profile system through a save (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L600: says before saving where both sides set the same setting differently — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L616: never merges firewall entries off from one side with confirmation on from the other: it says so and takes both from mine (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L637: says when mine resets a setting the other side set: saving it follows the default again (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L650: says a value the other side reset is inherited, not set elsewhere (#71) — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L666: deletes a profile nothing names, after saying what it does, and follows the change — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L681: lists who loses a profile, which a network's use alone holds back — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L702: still shows its overview and history, and deletes it — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L721: reads the profile's own changes from the journal (A-32), in words, and says when it holds them all — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*
- L753: says where older changes are when the profile has more than were read — *Partial (existing + demo verify + deferred #998) → `ui/src/features/profiles/model.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, #998*

</details>

<details>
<summary><code>ui/src/features/profiles/trials.test.tsx</code> (22 tests — Partial (demo verify + retired + deferred #1002): `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002)</summary>

- L24: shows what the bundle would have blocked by name with the matching rules, the devices, and what a trial checks — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L71: shows a limit core states that the UI does not already say — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L79: keeps what a trial checks on the page, and counts from the metric, while the results cannot be read — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L88: counts from the chosen edge's metric as core records it (per edge, profile and bundle) — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L100: asks core for the chosen edge's results and the chosen edge's metric — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L110: states the total and the lists only as far as core's limits allow — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L123: counts the devices of a short list whatever the number of matches: core's limits are on different names and devices — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L132: names a device as UniFi does, and has nothing to open for an address, for one no controller lists or for a record without either — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L152: says that a full list holds 100 or more, not how many there are — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L161: reads only the ranges core's trial results take, and says so for a link that asked for another — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L169: says when the trial started, or that the journal's newest rows do not hold its start — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L180: shows waiting, not zero, for a bundle that has no built version — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L189: warns that the trial sees only what the profile logs now — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L198: marks the device the reader came from, and says the trial is the whole profile's — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L208: says that a bundle no longer on trial is enforced, and offers nothing to decide — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L221: enforces for the whole profile after saying who that reaches, and follows the change to the edges — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L241: enforces on the profile's intent as core has it then, keeping what was set elsewhere (#71) — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L255: stops nothing while core cannot read what the profile sets here, so nothing it sets is dropped (#71) — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L268: saves nothing over a profile changed elsewhere: it reads it again and asks again — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L286: asks again after a conflict only once the profile was read again (#148) — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L305: does not ask again when the other change already ended the trial — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*
- L318: stops a trial after saying that no reply changes and its results stay until retention removes them — *Partial (demo verify + retired + deferred #1002) → `ui/console/verify-trials.mjs`, `ui/console/verify-review.mjs`, #1002*

</details>

<details>
<summary><code>ui/src/features/proxies/proxies.test.tsx</code> (10 tests — Partial (unit + demo verify + deferred #996): `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996)</summary>

- L8: creates, edits and removes an unused proxy through the management page — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L43: searches routes and creates one without submitting the provider form — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L73: switches an existing proxy between a typed username and a stored secret, and keeps the password a secret — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L107: says the secrets cannot be read in the picker, with Retry, and keeps the chosen ones — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L122: stores new secrets from both credential fields and chooses them — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L152: keeps a typed username that reads as a reference a typed one on an unrelated save (CodeRabbit) — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L166: lists the feed providers, upstream groups and lookup providers that use a proxy, and keeps Delete off while they do (#66) — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L180: saves where a proxy can be reached from, and shows it in the list (#66) — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L202: shows a listed edge that no longer exists so it can be cleared (#66) — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L220: creates an mTLS tunnel with a client certificate and a stored key, never a username or password (#327) — *Partial (unit + demo verify + deferred #996) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/queries/context.test.tsx</code> (9 tests — Partial (unit + demo verify + layout + deferred #1004): `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004)</summary>

- L24: the record holds the first 16 digits of the head the edge had — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004*
- L29: a different head is 'built again since' only when core built it after the request; built before, the edge was behind — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004*
- L39: a profile's bundles are its allow, block and trial bundles and those its lookups' scopes name — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004*
- L46: is not known without a built head or a recorded version, and says a switch of versions as that — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004*
- L60: takes the profile's own rows newer than the record — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004*
- L66: says 'not changed since' only when the rows read go back past the record — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004*
- L74: explains the recorded UniFi assignment without reselecting from current client rules — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004*
- L85: keeps a missing policy revision explicit on refusal — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004*
- L95: says what is known to have changed since: core's built versions and the profile's journal, and what it does not cover — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/scripts/layout.test.mjs`, `ui/console/verify-review.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/queries/decimal-scores.test.tsx</code> (1 tests — Retired: Retired)</summary>

- L13: shows a lookup's score in the query log as core sends it (0.97) — *Retired → Retired*

</details>

<details>
<summary><code>ui/src/features/queries/lookup-detail-object.test.tsx</code> (2 tests — Partial (unit + demo verify + deferred #1004): `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-review.mjs`, #1004)</summary>

- L13: captured: the record's lookup detail is the object an alert's providers[] holds — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-review.mjs`, #1004*
- L20: shows it as JSON text, never as markup — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-review.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/queries/lookup-detail.test.tsx</code> (2 tests — Partial (unit + demo verify + deferred #1004): `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-review.mjs`, #1004)</summary>

- L14: captured records match its LogDetail, each lookup with every field and a detail that is an object or null — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-review.mjs`, #1004*
- L24: shows a lookup's score and time of 0, and no detail for null — *Partial (unit + demo verify + deferred #1004) → `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify-review.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/queries/name-rule.test.tsx</code> (8 tests — Partial (existing + demo verify + deferred #1004): `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004)</summary>

- L21: an allow rule reaches the profiles that use a bundle holding the list as an allow list, each named once — *Partial (existing + demo verify + deferred #1004) → `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004*
- L28: says what the same line does in a bundle of another kind: an exception for that block bundle only — *Partial (existing + demo verify + deferred #1004) → `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004*
- L37: a block rule reaches the profiles that block with a bundle holding the list; an allow bundle ignores it — *Partial (existing + demo verify + deferred #1004) → `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004*
- L43: a list in no bundle of the rule's kind reaches nobody — *Partial (existing + demo verify + deferred #1004) → `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004*
- L50: a blocked record offers Allow permanently, names the profiles it changes, and says what was added — *Partial (existing + demo verify + deferred #1004) → `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004*
- L78: an answered record offers Block this name, not an allow; the dialog says when no profile is reached — *Partial (existing + demo verify + deferred #1004) → `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004*
- L91: says it is not known who a rule changes when the profiles cannot be read — *Partial (existing + demo verify + deferred #1004) → `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004*
- L100: links a record to Check a name with its name and profile — *Partial (existing + demo verify + deferred #1004) → `ui/src/lib/misc.test.ts`, `ui/console/verify-consistency.mjs`, `ui/console/verify.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/queries/query-log.test.tsx</code> (51 tests — Partial (unit + demo verify + layout + deferred #1004): `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004)</summary>

- L108: lists core's records newest first with the decision in words, why, and the checks' findings — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L129: reads the last 24 hours by default, with no upper bound, and says which interval that is — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L141: sends an exact interval from the URL as core reads it, and shows it as pinned — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L151: sends the filters as core reads them, and pages with core's cursor — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L176: searches the range the bar shows now, not the one the form opened with — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L190: filters by a device picked by its name or MAC, with the controller's ID in the URL — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L223: keeps an ID no controller lists visible, with core's reason for refusing it — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L233: a source address is sent as the source: every query from it, a named device's included — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L242: says why nothing is listed: no match with filters, nothing logged without — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L252: reads an old query-log link's window and name with the current source filter — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L266: reads the list again as time passes while live, and holds the interval with an upper bound once paused — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L301: an exact interval has nothing to follow: it is read once, with both bounds — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L316: preserves the exact-interval editor draft and focus across live ticks — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L341: converts a dirty exact-interval draft when switching timezone while the picker stays open — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L366: preserves the explicit draft instant across an ambiguous DST hour until that field changes — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L412: updates browser-time fields on focus after a live tick rendered a different timezone — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L435: preserves exact-interval draft instants, DST warnings, and incomplete edits across browser timezone changes — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L521: bounds pre-midnight Today reads to the captured day end even when core handles them after midnight — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L573: refreshes bounds before the first resumed fetch after being paused — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L604: refetches a followed calendar window when its effective timezone changes — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L647: keys followed Today and Yesterday windows by calendar day and zone across midnight — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L685: caps previous-day Today requests at midnight and keeps calendar key and bounds aligned on focus or refetch before a live tick — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L752: caps the previous Today key to its captured cutoff when the system timezone changes from New York to Los Angeles while sleeping — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L815: separates Denver and Phoenix March 8 2026 Today and Yesterday keys despite shared 07Z start — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L915: with older records loaded, each live tick adds the new ones and drops those the window has left — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L938: a reconnect reads every loaded page of an exact interval again, with its bounds, and polls nothing after — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L961: opens over the list with the record in the URL, and says first what was decided and why — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L985: is a page of its own at its address — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L993: asks the deciding bundle about the name with today's lists, apart from the record — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1019: resets With today's lists when navigating directly between cached query records — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1083: for a block of the answer, asks the bundle about what it matched, not about the name asked for — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1119: says a failed check failed, and that an allowed query has no bundle to ask — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1131: shows the rules that matched with their roles, the replay's decisive step and the self-check — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1150: says what cancelled an overridden rule and which versions are gone — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1174: separates the local rewrite from a stale target with missing upstream provenance — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1186: shows a local resolution failure even when the stored trace has a broken parent — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1199: shows the cause of an upstream's stale answer passed on fresh — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1208: opens and copies the selected overlapping operation with the keyboard — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1254: labels a %s that answered before the %s — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1278: keeps blocking timeouts visible and separates attempts from different resolutions — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1295: keeps the recorded attempt labels for %s — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1316: keeps the recorded outcome for a %s — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1335: shows the observed %s delivery boundary for %s — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1354: refreshes late Edge and Core timings after opening a query uploaded from an offline Edge — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1382: stops refreshing when a finished lookup has no timing — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1403: keeps delivery and shared background work on independent clocks — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1422: shows the reply from the upstream answer and saves the answer's wire — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1451: shows a trial bundle's would-block as observing, and each lookup's verdict — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1475: says the edge's firewall failed the query, why, and that there was an answer (#133) — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1487: says how many addresses the edge's firewall was opened for — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*
- L1493: says a lookup provider decided, with a link to it — *Partial (unit + demo verify + layout + deferred #1004) → `ui/src/api/paged-list.test.tsx`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/verify.mjs`, `ui/console/verify-review.mjs`, `ui/scripts/layout.test.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/queries/volume.test.tsx</code> (4 tests — Partial (unit + demo verify + deferred #1004): `ui/console/model-policy.test.ts`, `ui/console/verify.mjs`, #1004)</summary>

- L28: has the list's filters and range, and its figures as a table — *Partial (unit + demo verify + deferred #1004) → `ui/console/model-policy.test.ts`, `ui/console/verify.mjs`, #1004*
- L42: reads the names and devices with the most only when they are opened, and each narrows the page — *Partial (unit + demo verify + deferred #1004) → `ui/console/model-policy.test.ts`, `ui/console/verify.mjs`, #1004*
- L57: says when older queries of the range are not counted — *Partial (unit + demo verify + deferred #1004) → `ui/console/model-policy.test.ts`, `ui/console/verify.mjs`, #1004*
- L63: leaves the list in place when it cannot be read — *Partial (unit + demo verify + deferred #1004) → `ui/console/model-policy.test.ts`, `ui/console/verify.mjs`, #1004*

</details>

<details>
<summary><code>ui/src/features/queues/job-events.test.tsx</code> (25 tests — Partial (data layer + production useJobs; live screens #1001/#1002/#1005): `ui/src/api/jobs-order.test.tsx`, #1005)</summary>

- L44: set the jobs view without a request, and a bundle build's refresh its status — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L73: are kept per job, at most 50, the job reported last at the end — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L93: Build now follows its build: queued, running, then how it ended — *Deferred (live Build now / Check now UI #1001/#1002)*
- L119: Build now doesn't take a status read before it as its build's result — *Deferred (live Build now / Check now UI #1001/#1002)*
- L152: Build now polls the bundle's status while the event socket is down — *Deferred (live Build now / Check now UI #1001/#1002)*
- L177: Check now shows the check until core's status says it ended, and its feeds' runs from job events — *Deferred (live Build now / Check now UI #1001/#1002)*
- L211: doesn't take a status read before the click as the check's end — *Deferred (live Build now / Check now UI #1001/#1002)*
- L243: shows no progress for a check scheduled later — *Deferred (live Build now / Check now UI #1001/#1002)*
- L267: ignores a malformed job frame and fails GET /jobs for missing/empty snapshot_epoch, missing/fractional/negative snapshot_seq, and missing light_depth — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L293: settles one foreign epoch with a read sent after its first frame — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L306: rejects multiple delayed equal-counter frames at first open and reconnect with zero extra reads while keeping lifecycle reports, invalidations and newer equal-counter frames live — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L385: prevents a slow in-flight passive poll GET /jobs from rolling back newer WS frames, and rejects delayed frames after a passive poll settles — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L453: handles inactive cache reactivation without letting delayed frames clear staleness or overwrite the reactivated read — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L512: handles restart, rollover, and instance replacement without letting pre-rollover high counters overwrite post-rollover zero — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L624: bounds mounted foreign-epoch bursts to one HTTP read across idle, in-flight GET, and error retry while preserving lifecycle reports and invalidations — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L817: never lets a delayed previous-epoch GET override or falsely retire an empty-cache first frame, covering actually-new-first, buffered-old-first, and tie-breaker retry — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L1042: reconciles confirming GET /jobs with newest buffered foreign-epoch snapshot on routed StatusPage without reverting to running or duplicating GETs — *Partial (data layer in `ui/src/api/jobs-order.test.tsx`; live StatusPage UI #1005)*
- L1146: retains newest pending snapshot per foreign epoch across equal/descending bursts and bounded eviction without accepting superseded epochs — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L1188: keeps live replacement epoch progressing on routed StatusPage when late GET /identity triggers resync(qc, true) after GET /jobs learned it — *Partial (data layer in `ui/src/api/jobs-order.test.tsx`; live StatusPage UI #1005)*
- L1306: fences pre-replacement and pre-reconnect GET /jobs reads on routed StatusPage when GET /identity arrives first or reconnect interrupts a slow read — *Partial (data layer in `ui/src/api/jobs-order.test.tsx`; live StatusPage UI #1005)*
- L1418: enforces resyncFence directly without cancellation and excludes fenced reads from coverage — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L1461: skips queued follow-up GET when a 503 retry already reconciled the epoch, and retains it when retries fail — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L1581: shows pending recovery state on StatusPage and lets Retry replace a stalled post-replacement confirmation GET — *Partial (data layer in `ui/src/api/jobs-order.test.tsx`; live StatusPage UI #1005)*
- L1631: bounds an already-in-flight GET /jobs when an ordinary foreign-epoch frame arrives and surfaces Retry on timeout — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*
- L1709: still runs the queued follow-up GET when a foreign epoch arrives during a retry that settles an earlier one — *Restored (data layer + useJobs) → `ui/src/api/jobs-order.test.tsx`*

</details>

<details>
<summary><code>ui/src/features/queues/missed-job-end.test.tsx</code> (8 tests — Partial (data layer; live Build now / Check now #1001/#1002): `ui/src/api/jobs-order.test.tsx`, #1005)</summary>

- L32: Build now: an end lost to a reconnect ends once a status read after it says no build runs — *Partial (data layer; live Build now / Check now #1001/#1002) → `ui/src/api/jobs-order.test.tsx`, #1005*
- L48: Build now: an end dropped past core's bound (the next event's `dropped`) ends the same way — *Partial (data layer; live Build now / Check now #1001/#1002) → `ui/src/api/jobs-order.test.tsx`, #1005*
- L64: Build now: a result seen while polling stays after the socket opens — *Partial (data layer; live Build now / Check now #1001/#1002) → `ui/src/api/jobs-order.test.tsx`, #1005*
- L80: a running report isn't ended by a status read sent before it arrived — *Partial (data layer; live Build now / Check now #1001/#1002) → `ui/src/api/jobs-order.test.tsx`, #1005*
- L127: a `job` event with dropped > 0 re-reads the bundle, feed and provider statuses and runs — *Partial (data layer; live Build now / Check now #1001/#1002) → `ui/src/api/jobs-order.test.tsx`, #1005*
- L141: Check now: a feed's run whose end was missed ends once the feed's status says it isn't busy — *Partial (data layer; live Build now / Check now #1001/#1002) → `ui/src/api/jobs-order.test.tsx`, #1005*
- L191: the editor's 'running now' note ends once a status read after the run's start says the feed isn't busy — *Partial (data layer; live Build now / Check now #1001/#1002) → `ui/src/api/jobs-order.test.tsx`, #1005*
- L226: the editor's note isn't ended by a status read sent before the run's start arrived — *Partial (data layer; live Build now / Check now #1001/#1002) → `ui/src/api/jobs-order.test.tsx`, #1005*

</details>

<details>
<summary><code>ui/src/features/queues/queues.test.tsx</code> (3 tests — Partial (unit + retired + deferred #1005): `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #1005)</summary>

- L12: opens the selected queue and uses the same drop window in both requests — *Partial (unit + retired + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #1005*
- L25: opens a heavy job detail directly and shows completed steps and current waiting order — *Partial (unit + retired + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #1005*
- L50: distinguishes pending scan counts from a completed sample — *Partial (unit + retired + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #1005*

</details>

<details>
<summary><code>ui/src/features/rollout/rollout.test.tsx</code> (20 tests — Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997): `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997)</summary>

- L59: confirms no edge until core's answer says at which revision the save was made (#251) — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L74: counts an edge, once the save's revision is known but not its new id, only for a configuration newer than the baseline — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L85: judges an edge whose status was not read before the save by when its configuration was named — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L98: says so once core had time to answer and its answer named no configuration — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L105: says an edge the save's effects leave out is not affected, and one they name waits for its builds (A-3) — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L113: keeps an edge core can't render the save for unconfirmed with the failure, apart from changed and unaffected edges (#265) — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L129: drops a blocked edge's render failure once its status names a configuration at the save's revision or later (#395) — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L149: counts only the configuration the save gives the edge, or one core rendered at the save's revision or later (#148, #251) — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L173: says an offline edge is waited for, and an unread status is not confirmed, never applied — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L203: is when every edge applied or failed, or the only ones left are offline — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L213: the Applied stage waits for offline edges in words, spins only for a connected one, and is done only when all confirmed — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L224: lists only the edges that use the bundle, and applied only for the version core published — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L248: words why an edge does not run a version from core's reason, and a refusal as failed — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L258: keeps each save's follow its own: a replaced save's answer or failure leaves the save that replaced it as it is (#251) — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L278: is one mechanism under a key: started by the page that saves, read by the page that shows it, ended by the reader — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L291: polls while the change is on its way, says it is late after the settle time, and stops asking in the end — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L307: does not poll when nothing is followed, or once the rollout settled — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L320: lists the configuration first, then each bundle, by what the edge confirmed — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L329: an offline edge's unconfirmed version waits for it to reconnect — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*
- L335: says failed when core says the edge refused that version, with the edge's own words — *Restored (live activation alerts) + Retired (legacy rollout bar; edge writes #997) → `ui/src/live/live-flows.test.tsx`, `ui/console/verify-parity.mjs`, `ui/console/verify-review.mjs`, #997*

</details>

<details>
<summary><code>ui/src/features/safety-checks/findings-pages.test.tsx</code> (2 tests — Partial (unit + demo verify + retired): `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002)</summary>

- L29: loads the next page on a bundle's Safety findings tab — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*
- L41: loads the next page on the Safety checks page — *Partial (unit + demo verify + retired) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #1002*

</details>

<details>
<summary><code>ui/src/features/safety-checks/new-feed-against.test.tsx</code> (1 tests — Retired: `ui/console/model-policy.test.ts`)</summary>

- L19: shows a field's name once when core's message starts with it — *Retired → `ui/console/model-policy.test.ts`*

</details>

<details>
<summary><code>ui/src/features/secrets/secret-fields.test.tsx</code> (14 tests — Partial (existing + demo verify + deferred #996): `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996)</summary>

- L65: searches the stored secrets, says which has no value and how many places use each, and chooses one — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L88: offers No secret only for a field that may be empty — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L107: stores a new secret in place and chooses it, refusing a name that is stored, and keeps the form it serves unsent — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L130: says why a new secret was not stored, and keeps the dialog open — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L146: shows Choose a secret… while empty, then the secret with Change; Remove only when it may be empty — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L165: says so when it holds text that is not a stored secret, or names a secret that is not stored — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L176: is a text box with Use a secret; a chosen secret replaces it until Type a value instead — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L194: an http_json provider's headers: a credential header always a secret, another text or a secret — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L217: the GitHub token: always a secret, with Remove since it may be empty, saved as the secret's reference — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L235: an SQS queue: the access key id typed or a secret, the secret key always a secret, the queue URL text — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L254: an SQS trigger subscribes to a queue chosen by name — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L265: an http feed's headers: all but the literal ones always a secret, saying why — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L284: offers no new secret while the stored names are not read: it could replace one — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*
- L294: shows the scheme of a value changed from outside — *Partial (existing + demo verify + deferred #996) → `ui/src/lib/secret-refs.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-creation.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/secrets/secrets.test.tsx</code> (15 tests — Partial (demo verify + deferred #996): `ui/console/verify-management.mjs`, #996)</summary>

- L74: finds ${secret:name} anywhere inside a value, as core does — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L79: is a feed provider or a lookup provider by its settings, or an SQS queue by its AWS keys — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L93: counts only a proxy's selected global secret references — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L102: follows core's rule for a name — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L109: links the edge whose controller uses the key and protects it — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L119: lists each secret with whether it has a value and what uses it, and the names used but not stored — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L137: offers Delete only for a secret nothing uses, and deletes after saying the value cannot be recovered — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L155: says so when core refuses a delete because something uses the secret after all — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L165: says core's words when its middleware refuses the delete, not that something uses the secret — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L176: stores a new secret, and checks its name and value before sending — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L201: sets or replaces a value from its row: the name is filled in and the form says which it does — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L223: shows unknown usage when %s cannot be read and explains it before Delete — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L234: says where each value comes from, never the reference syntax, and leaves a read-only source's secrets to it — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L257: says where a secret stands on each edge that needs it: in use only once the edge reports using it — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*
- L286: is where the old Settings tab leads — *Partial (demo verify + deferred #996) → `ui/console/verify-management.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/session/session-consistency.test.tsx</code> (44 tests — Restored (live + unit): `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`)</summary>

- L63: keeps the shell locked when sign-in returns an HTML success page: its outcome is unknown, and the check after it finds no session — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L83: signs in after an unreadable sign-in answer once a valid one comes — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L112: keeps the authenticated session when the startup session read finishes after sign-in — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L148: a sign-out whose answer never arrived is said to be unconfirmed, keeps the page, and can be tried again — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L178: closing the warning returns focus to Sign out — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L201: only core's 204 confirms it: a 200 page from something in between is unconfirmed — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L224: asked while a password change made here is out, it is sent after the change's answer, and wins — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L288: a 401 answering the DELETE is the sign-out's own failure: unconfirmed, with Try again, the page signed in — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L307: a warning about the session the socket then found ended is gone after signing in again, and acts on nothing — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L347: a password change in another tab replaces the session: the socket's check sees the new one, and the old warning's Try again is gone — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L378: a check that finds the same session, or gets no answer, keeps the warning and its Try again — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L420: a Try again queued behind a password change made here is skipped once the change replaced the cookie; a fresh Sign out still goes — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L480: a delayed 401 for the session another tab replaced doesn't sign out the replacement the socket's check saw — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L503: a fresh sign-out queued behind a password change fails before the page read the new session: it can't be named, so there is no Try again; a new Sign out goes — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L551: a startup read with no answer: the socket's check that sees the session offers the sign-out, and an older 401 changes nothing — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L600: a 401 sent before a later read saw the same session, %s — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L626: a 401 held behind a password change that fails, while a read showed another session, is checked once it settled: %s — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L676: the 401 lands first and signs the page out; the later read then shows another tab's replacement: signed in again, everything read again — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L687: the later read lands first with the replacement; the 401 after it is checked with core and the page stays — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L696: keeps the replacement session from an ordinary read when a recovery refetch is offline — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L706: a sign-out confirmed here isn't undone by a read sent before it that shows another session — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L719: the session read and the first check get no answer; once the socket connects, the check that follows offers the sign-out — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L747: the startup read is still out when the socket connects, then %s — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L787: the startup read stalls with the socket connected: past a check's deadline, one check follows and offers the sign-out — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L824: a startup that read its session asks nothing more when the socket connects — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L838: in StrictMode (mounted, cleaned up, mounted again), the shell's broken socket is checked — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L852: after a failed sign-out, neither the socket's check nor an ordinary read loses the warning or its Try again — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L877: a session check that stalls after an abnormal close counts as no answer once its deadline passes: the socket reconnects — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L894: a password change whose answer stalls: its outcome is unknown at the deadline, the sign-out queued behind it goes, and a late answer claims nothing — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L928: a password change whose answer stalls, with nothing queued: core is checked; %s — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L963: after a %s, Try again sends a DELETE with the same session, and signs out — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1032: for the session the browser still holds: it names it, and core signs it out — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1044: after another tab signed in, unseen here: core ends nothing, the page says so, stays signed in, and checks its session — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1067: after another tab's sign-out cleared the cookie, unseen here: core can't confirm the session named, and the page says it is unconfirmed — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1085: for a session already ended (the first DELETE's answer was lost): core clears the stale cookie, and the page is signed out — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1101: is unconfirmed at its deadline, with page and session as they were; what was queued after it goes; a late 204 claims nothing — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1152: its outcome is unknown at the deadline and the queue goes on; %s — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1225: stays signed in when the socket's check of the ended session races the change's answer — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1280: a reconnect core refuses (an abnormal close of a socket that never opened) asks core, and a session that ended signs the page out — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1300: an upgrade refused after a plain close is checked too — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1319: offline, reconnecting goes on: no answer about the session is not a sign-out — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1358: its warning outlasts the session: in the shell, in the sign-in dialog, and after signing in again, until dismissed — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1394: answered while the socket's 4401 is out, it still shows in the sign-in dialog — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L1419: core's 503 says when to try again — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*

</details>

<details>
<summary><code>ui/src/features/session/sign-in.test.tsx</code> (4 tests — Restored (live + unit): `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/session.test.ts`, `ui/src/api/events-invalidation.test.tsx`)</summary>

- L18: a socket closed with 4401 asks for the password, keeps the page's drafts, and connects again once signed in — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/session.test.ts`, `ui/src/api/events-invalidation.test.tsx`*
- L58: a 4401 after a password change made here reconnects: this browser holds the new session — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/session.test.ts`, `ui/src/api/events-invalidation.test.tsx`*
- L71: says when core's limit on sign-ins lets the next one through — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/session.test.ts`, `ui/src/api/events-invalidation.test.tsx`*
- L90: a session that ended stays so when later answers only say there is none — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/src/api/session.test.ts`, `ui/src/api/events-invalidation.test.tsx`*

</details>

<details>
<summary><code>ui/src/features/session/sign-out-deadline.test.ts</code> (2 tests — Restored (live + unit): `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`)</summary>

- L17: sign-out confirmation deadline expires cleanly for stalled headers and stalled response body — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*
- L26: headers that never come: unconfirmed at the deadline; core's 204 in time confirms — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/api/session.test.ts`*

</details>

<details>
<summary><code>ui/src/features/settings/backup.test.tsx</code> (5 tests — Partial (unit + demo verify + deferred #996): `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996)</summary>

- L42: downloads under core's file name, says what it leaves out and that the file holds the keys — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L63: says core's refusal in words — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L77: explains how to restore offline with picket-core recover and renders recent CLI and upgrade outcomes — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L111: says when core's recovery history can't be read and reads it again on Retry — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*
- L131: says each phase in words — *Partial (unit + demo verify + deferred #996) → `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/settings/model.test.ts</code> (23 tests — Partial (unit + deferred #996): `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996)</summary>

- L25: has an entry for every key core stores, and no other — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L34: knows a default for every setting, from core's document — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L41: says when the session limits apply in the words core's document uses — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L48: treats durations by their length, however they are written — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L58: names only the changed keys, each whole, nested as core takes them — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L66: sends a value typed in that equals the default as typed; only Reset sends null — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L73: resets one cross-check field as null, and a whole Reset as the setting's null alone (#71) — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L85: counts a pin or unpin of a setting the form holds as moved, and says when a save undoes it (#249) — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L104: removing one alert delay sends the whole map without that kind — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L109: gives core's refusals to the settings they name — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L122: takes every default, so a setting left alone never blocks a save — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L126: takes an audit's repeat time of up to 30 days, as core does (`check_window`) — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L135: sets no upper bound where core sets none: how often browser lists are rebuilt — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L140: keeps the session limits' bounds: 5 minutes to 7 days idle, at least that and at most 30 days in all — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L147: takes only IP addresses written out as this server's extra addresses, not ranges (`normalize_web_addresses`) — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L153: requires a separate port for each active listener and one address per bind — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L171: asks for the shared upstream group core's resolver and the cross-check name, as core does (#11) — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L181: names a delay that has no time by the words its row shows, and keeps core's 7 days — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L187: keeps the other bounds core states — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L238: reads all stated defaults from the committed OpenAPI document — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L244: reads a clause's minutes as the first number before the word min, in one pass — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L257: offers a delay for the stated kinds only, and lists stored delays of other kinds apart — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*
- L267: has words for every setting — *Partial (unit + deferred #996) → `ui/src/lib/provenance.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/routing.test.ts`, #996*

</details>

<details>
<summary><code>ui/src/features/settings/password.test.tsx</code> (13 tests — Restored (live + unit) + Partial retired: `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`)</summary>

- L35: says each of core's refusals in words, and that nothing was changed — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`, `ui/console/verify-management.mjs`*
- L48: shows this browser's sign-in, and marks the fields for a password manager — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`, `ui/console/verify-management.mjs`*
- L65: checks the new password before sending anything — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/console/components.test.tsx`, `ui/console/verify-management.mjs`*
- L76: changes the password, says who was signed out, clears the fields and reads the new session — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`, `ui/console/verify-management.mjs`*
- L90: drops the old session times when a confirmed password change cannot be reread — *Restored (live + unit — clears stale session times when post-change session reread fails) → `ui/src/live/auth.test.tsx`*
- L108: a change answered while the startup read of the session is still out reads it again for the new cookie: %s — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`, `ui/console/verify-management.mjs`*
- L155: checks the replacement session after %s to the password POST — *Restored (live + unit — probes replacement session after lost/504/200 unexpected password POST outcomes) → `ui/src/live/auth.test.tsx`*
- L179: shows the session policy refusal and its retry delay on a password change — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`, `ui/console/verify-management.mjs`*
- L194: a wrong current password is said in words, and the typed passwords stay — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`, `ui/console/verify-management.mjs`*
- L205: a change made elsewhere at the same moment ended every sign-in: the page says so and asks to sign in — *Restored (live + unit — concurrent 409 conflict ends session and prompts re-sign-in) → `ui/src/live/auth.test.tsx`*
- L218: keeps the replacement session confirmed while a password change was pending — *Restored (live + unit — preserves replacement session confirmed while password POST was pending) → `ui/src/live/auth.test.tsx`*
- L245: offers no form when the sign-in was not checked against Picket's own password, and no way to it in the top bar — *Retired (Core supports only the local admin password provider; no external OIDC provider UI)*
- L254: is reached from the top bar, beside Sign out — *Restored (live + unit) → `ui/src/live/auth.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/live-core.test.mjs`, `ui/console/verify-management.mjs`*

</details>

<details>
<summary><code>ui/src/features/settings/settings.test.tsx</code> (35 tests — Partial (live admin settings + unit + demo verify; remaining global settings #996): `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996)</summary>

- L102: is one draft across the tabs: a tab says it holds changes, and one save sends every changed key — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L125: asks before saving a change that can cut this browser off, and saves nothing when declined — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L139: Reset removes the stored value: the key is sent as null — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L155: marks a setting core stores Set here even at its default, and its Reset sends null (#71) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L170: resets one cross-check field alone, and keeps a field edited to its default set here (#71) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L189: sends the version the draft was edited from; when the settings moved, reads them again, keeps the draft and says what changed — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L236: shows a pin or unpin made elsewhere at the same value, and saves over it only when told to (#249) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L261: says a pin was removed elsewhere as soon as the settings are read again, and Load the latest follows it (#249) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L280: follows a change to a setting the form does not hold: the save goes again on the settings' new version, unasked — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L298: moves the draft's base forward when the settings are read again under it and none it holds moved; not when one did — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L324: stops following after three moves of settings the form does not hold, and says the settings kept changing; nothing was saved — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L351: says so when core refuses for changed settings and they cannot be read again; the draft stays — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L366: keeps the draft when a later read of the settings fails — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L378: shows core's refusal at the setting it names, and its link opens the setting's tab — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L394: queues settings saves: the second, decided on the same version, is refused by core once the first landed, with the settings as they are now — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L415: checks a value before sending it, in words — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L434: is said with why it is not shown, and the switch that shows it says to turn it on — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L456: says at the cross-check's switch that its values are shown while it is on — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L474: each tab names the panel it controls only while that panel is on the page — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L483: reads this browser's session again after a save: the sign-in limits are settings — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L495: Access has no control for the LAN CA's zones: a change there would be a new root, made on the LAN CA page — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L504: can bind only the edge API without changing other audiences — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L514: Access edits the extra addresses of this server, and sends the list whole — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L524: shows the certificate files only for a certificate from files, and warns when encryption is off — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L540: Alerts offers a delay before alerting for the kinds core states one for, and Reset sends the map without the kind — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L577: Audits shows the cross-check's details only while it is on, and sends the cross-check whole with its upstream group (#11) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L611: Audits names the DNSSEC audit's upstream group: Cloudflare's by default, any encrypted group, with no listener or source addresses (#72) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L630: says a cross-check group whose upstreams forward queries, or share their operator, is refused (#11) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L642: shows core's resolver as a shared upstream group with its upstreams, and offers only encrypted groups of up to 8 (#11) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L655: sends core's resolver as a group reference, after asking for the group (#11) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L672: makes a new group from the picker but does not choose one this use refuses, and says why (CodeRabbit) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L709: offers no group until the upstreams are read, and says when they could not be, with Retry (CodeRabbit) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L731: makes a new upstream group from the picker without leaving the page, and chooses it (#11) — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L769: leads the old page's tabs on to where they are now — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*
- L781: ignores Object.prototype keys in the tab query parameter — *Partial (live admin settings + unit + demo verify; remaining global settings #996) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-consistency.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/sqs-queues/sqs-queues.test.tsx</code> (2 tests — Partial (unit + demo verify + deferred #996): `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996)</summary>

- L16: lists each queue with its state and subscribers, and keeps Delete off while a provider subscribes — *Partial (unit + demo verify + deferred #996) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*
- L31: creates a queue with its URL, typed key id and stored secret key — *Partial (unit + demo verify + deferred #996) → `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/status/status.test.tsx</code> (16 tests — Partial (unit + demo verify + deferred #1005): `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005)</summary>

- L39: is the newest recorded point of the series, its lines summed, or nothing — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L54: shows the job queues and the long jobs that finished, from core's events, without another read — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L74: reads the job queues every 5 s while this page hears nothing from core, every 30 s while it does — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L86: says the queues are not known when they cannot be read, not zero — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L96: lists the open alerts about Picket itself by kind, and says when core's clock is not synchronised — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L110: says it is not known whether an alert is open when the alerts cannot be read — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L120: charts the cross-check only while it is on, and says where to turn it on — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L145: draws the evidence limit from the settings and says how close the latest value is — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L160: says the limit is reached, and links the open alert — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L168: draws no line for the disk alert's level, and shows the alert's state and delay instead — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L187: keeps the range in the address, and reads an old link's window — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L212: charts the self-check by result, with the reason of a result other than ok, per edge — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L232: charts what the last database maintenance did, each measure in words and in bytes — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L245: names each queue's lines as System → Queues does, and each drop's reason in words — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L264: charts the files core keeps outside its databases, each part in words and in bytes — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*
- L277: charts core's host swap split by disk vs. zram alongside zram physical RAM — *Partial (unit + demo verify + deferred #1005) → `ui/console/components.test.tsx`, `ui/console/model-policy.test.ts`, `ui/src/api/jobs-order.test.tsx`, `ui/console/verify-dns.mjs`, #1005*

</details>

<details>
<summary><code>ui/src/features/temporary-allows/device-allows.test.tsx</code> (21 tests — Partial (unit + demo verify + retired + deferred #998): `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998)</summary>

- L96: polls the first page of temporary allows with two pages loaded: a new allow from the extension shows, the older page stays — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L136: refreshes the first page on focus with two pages loaded (when stale), not every page — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L165: drops a first-page read that a refetch overtook: an allow that ended doesn't come back — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L206: refetches all loaded pages on stale remount so removed older allows disappear — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L238: sends no first-page read while Load more is out, and drops one that Load more overtakes (its pages replace the data) — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L313: shows a failed first-page refresh above the loaded rows, until a refresh succeeds — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L355: stops reading once the page is left — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L382: the temporary allows: one more read — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L404: polls while the event socket isn't open (core's events say what changed once it is), while one page is loaded — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L415: does the same for temporary allows and DNSSEC results: TanStack's refetch of every page is off past one page (G1 reads the first) — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L440: shows a revoke's acknowledgement when core's temp_allow event arrives, with no polling while the socket is open — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L472: lists a revoked allow under Ended with when the edge acknowledged it and its profile, and no Revoke — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L490: shows a pending revoke on an active allow, without Revoke; an active allow without one offers it — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L506: lists the device's active and ended allows by core's state filter, and revokes an active one — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L524: shows a pending revoke and pages with core's cursor — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L553: shows the profile each name is allowed under; an address's allow has none — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L564: says where an allow is made, and offers no control that would make one — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L572: asks before a revoke, saying when it takes effect, and says what was requested — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L588: says a revoke that failed was not requested, and keeps the allow as it was — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L603: a revoke refused because the allow has ended reads the lists again: the row is not left Active with a Revoke button — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*
- L626: puts each state in words: a revoke not confirmed yet is still in force (unit) — *Partial (unit + demo verify + retired + deferred #998) → `ui/src/api/paged-list.test.tsx`, `ui/console/verify-management.mjs`, `ui/console/verify-coverage.mjs`, #998*

</details>

<details>
<summary><code>ui/src/features/trust-stores/trust-stores.test.tsx</code> (10 tests — Partial (unit + demo verify + deferred #996): `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996)</summary>

- L77: find the first expiry, word it, and refuse anything but certificates — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*
- L99: includes each edge's controller that trusts the store in its impact — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*
- L107: lists each store with what it trusts, first expiry and what uses it, under Network — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*
- L129: creates a store from pasted certificates, refusing a key before sending, then shows what core read — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*
- L155: makes a store of its certificates only, or of Mozilla's roots alone; an empty store needs Mozilla's roots (#73) — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*
- L177: says what uses a store and refuses to delete it until nothing does — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*
- L194: on an upstream: the public authorities by default, a saved store, or one made in place — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*
- L228: asks before dismissing a new store that holds a draft (CodeRabbit) — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*
- L244: on an HTTP lookup provider's connection, not a dns provider's, and saved as its own (never inherited) — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*
- L263: on a feed provider beside its proxy, and on an HTTPS proxy only — *Partial (unit + demo verify + deferred #996) → `ui/src/lib/pem-and-ids.test.ts`, `ui/console/verify-management.mjs`, #996*

</details>

<details>
<summary><code>ui/src/features/unifi/device-icon.test.tsx</code> (1 tests — Deferred (#997 live): `ui/console/verify.mjs`, #997)</summary>

- L5: uses only local content IDs, falls back on errors and retries a new icon — *Deferred (#997 live) → `ui/console/verify.mjs`, #997*

</details>

<details>
<summary><code>ui/src/features/unifi/history.test.tsx</code> (6 tests — Partial (demo verify + deferred #997): `ui/console/verify-review.mjs`, `ui/demo/unifi.test.ts`, #997)</summary>

- L22: shows the original query time and saved device after log expiry for a $source — *Partial (demo verify + deferred #997) → `ui/console/verify-review.mjs`, `ui/demo/unifi.test.ts`, #997*
- L41: leaves a device-free provider match anonymous — *Partial (demo verify + deferred #997) → `ui/console/verify-review.mjs`, `ui/demo/unifi.test.ts`, #997*
- L54: distinguishes a stale wireless observation from a proven location — *Partial (demo verify + deferred #997) → `ui/console/verify-review.mjs`, `ui/demo/unifi.test.ts`, #997*
- L72: explains a history gap (%s) using only the record — *Partial (demo verify + deferred #997) → `ui/console/verify-review.mjs`, `ui/demo/unifi.test.ts`, #997*
- L86: compares the saved port only with a report for this edge and site from the configured controller — *Partial (demo verify + deferred #997) → `ui/console/verify-review.mjs`, `ui/demo/unifi.test.ts`, #997*
- L112: names the current device without a link while the controller gives it no ID — *Partial (demo verify + deferred #997) → `ui/console/verify-review.mjs`, `ui/demo/unifi.test.ts`, #997*

</details>

<details>
<summary><code>ui/src/features/unifi/left-behind.test.tsx</code> (3 tests — Deferred (#997 live): `ui/demo/unifi.test.ts`, #997)</summary>

- L40: shows its groups and their profiles, and keeps the MAC out of every link — *Deferred (#997 live) → `ui/demo/unifi.test.ts`, #997*
- L48: offers no removal without a recent read of the controller — *Deferred (#997 live) → `ui/demo/unifi.test.ts`, #997*
- L54: removes one membership once confirmed, and can be tried again after it failed — *Deferred (#997 live) → `ui/demo/unifi.test.ts`, #997*

</details>

<details>
<summary><code>ui/src/features/unifi/unifi.test.tsx</code> (49 tests — Partial (unit + demo verify + deferred #997): `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997)</summary>

- L59: lists every edge's devices and shows whether changes are possible separately from activation — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L78: finds a device by address beyond the first page and preserves the filter in details — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L93: finds the devices of an edge by its name — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L104: opens a device by its ID alone, and goes back to the list as it was searched — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L119: lists a device the controller gave no ID, without a page to open — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L137: says when the device at a path is not listed — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L143: stays on a device's page with a retry when the devices cannot be read — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L151: says why a device path's list may be incomplete — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L165: says when a device is not listed and the controller status cannot be read — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L172: discards a draft when a replacement controller reuses the client and site — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L189: drops obsolete client edits when the controller reports new values — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L213: gives a client a profile and additional ones in one change, and distinguishes accepted from activated — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L246: offers a UniFi device the same form, with DNS blocked when it has no profile — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L266: renames a UniFi device, saying that it re-provisions — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L286: shows several profiles set in UniFi as a conflict that choosing one resolves — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L302: says why assignment changes wait: $title — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L320: refuses to save a preview for a superseded assignment — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L337: previews a network assignment by stable ID, then invalidates the preview when access changes — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L369: previews and saves every ticked and unticked profile together — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L392: needs a new preview after another tick, and none once the ticks are undone — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L406: confirms or removes a profile left inactive by a replaced controller — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L422: opens a network at its own path and goes back to the list — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L433: reads only the edge in a network's path — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L442: stays on a network's page with a retry when its edge's list cannot be read — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L450: says when the network at a path is not listed — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L458: does not fetch a missing controller or expose write actions during first setup — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L469: updates the edge's own controller by name and omits read-only configuration fields — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L482: explains that only single-site controllers are supported — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L497: asks for a new key when the key can only read, and warns before the connection is replaced — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L512: warns and requires explicit confirmation before replacing a controller — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L525: withholds old assignments until an explicit preview and confirmation on the new controller — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L547: changes a renamed binding by its stable ID and saves what was previewed — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L580: opens edge management and DNS access on the gateway device — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L596: pins one gateway above matching children and filters to edges — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L612: opens the gateway's page without an assignment — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L618: manages the edge while its inventory stalls — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L624: takes core's word for which of two gateways is the edge's — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L631: lists an edge without a gateway row: to finish its setup, or to check its controller — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L639: leaves the edges without a gateway row to UniFi Devices — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L649: reports the edge's activation after reopening its controller tab — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L674: marks the last successful checks as historical when the edge goes offline — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L685: shows incomplete coverage even after controller acceptance — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L701: requires review to reconfirm an unchanged policy under a replacement controller — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L717: confirms both independent choices with the UniFi block warning before switching to monitor — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L737: keeps outstanding cleanup visible when the network disappears — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L744: requires confirmation before clearing a released rule and leaves owned rules for automatic cleanup — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L763: offers only removal for a disabled network with a saved policy — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L774: leaves port 53 of a network without a profile to UniFi, with no IPv6 choice — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*
- L785: offers only removal for a saved policy missing from the latest read — *Partial (unit + demo verify + deferred #997) → `ui/src/features/network/references.test.ts`, `ui/src/features/unifi/search.test.ts`, `ui/demo/unifi.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-policy.mjs`, `ui/console/verify-assignment.mjs`, #997*

</details>

<details>
<summary><code>ui/src/features/upstreams/upstreams.test.tsx</code> (41 tests — Partial (unit + demo verify + deferred #999): `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999)</summary>

- L83: leads with the groups, their upstreams in place, and says what uses each object — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L112: says an upstream's groups are being read, or could not be read, never that it is in none (#149) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L130: keeps groups and profiles with one display name apart (#149) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L156: the old tab addresses and the bare collections land on the one page — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L172: shows where each field comes from, takes a typed value as set here, and Reset gives the preset's back (#12) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L206: shows only what applies to its protocol, and sends none of what does not — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L234: takes the automatic port back when the protocol is reset (CodeRabbit) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L246: saving mine over it drops what the merged protocol refuses (CodeRabbit) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L261: names its problems by field before sending anything, and sends only what it sets — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L289: starts a new one from a preset with its parameters, and saves only the reference (#12) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L307: changes its preset after a preview of what changes, and removes it saying what stops being inherited (#12) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L333: a group's member is read-only: built from its group's preset, with the way to leave it out (#12) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L348: a half-typed port is a draft: leaving asks, Keep editing keeps it, Discard leaves; a clean form leaves at once — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L373: in a group it cannot be deleted: the page says which groups to change first and sends nothing — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L389: in no group it is deleted after a confirm that says nothing uses it — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L402: a delete core refuses stays on the page with core's reason — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L415: the built-in group can be changed but offers no delete; its users are on the page — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L428: the built-in Cloudflare Security group offers no delete either; its members are Cloudflare's malware-blocking resolvers — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L438: inherits from its preset: the chain, its members read-only with Leave out, its own upstreams, and the strategy with Reset (#12) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L476: takes a route through a saved proxy, warns about DNS over TLS through an HTTP proxy, and sends it as set here (#66) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L498: warns that removing the preset takes its members with it, and changes it after a preview (#12) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L518: a new group from a preset: its parameters, its members previewed, some left out, and only the stored form sent (#12) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L537: lists core's resolver, the cross-check, the DNSSEC audit and the dns lookup providers that name it, and what a change does to them (#11, #72) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L557: never says nothing uses a group while the settings or the lookup providers are unread (#11) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L582: warns, before saving, that core's resolver, the DNSSEC audit and a lookup provider would refuse a plain member or more than 8 (#11, #72) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L609: a group of its own upstreams orders them, refuses a mix of encrypted and plain in place, and saves the order — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L633: keeps the keyboard focus in its list of upstreams when one is moved or removed — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L673: a new group needs an upstream and gets its id from its name — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L693: says it routes nothing until a profile lists it, and is created with the id its zone gives — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L730: asks for a group before it is created, and the error summary lands on the picker — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L744: one no profile lists says so on its page and can be deleted — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L763: $what: a plain Save does not write over it; the choice is asked, and saving mine writes — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L792: an upstream: Load the latest takes the other change, and the next save starts from it — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L814: an upstream is used by the groups that list it; a group's only upstream says so — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L821: a group is used by profiles and forward zones; a zone by the profiles that list it — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L837: a group's transport is encrypted, plain, or a mix core refuses — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L846: says why core's resolver, the cross-check, a dns lookup provider, a profile or a forward zone cannot use a group (#11) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L868: finds cross-check upstreams that are not independent of the forwarding ones (#11) — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L888: tells an address from a name, and every-address from one address — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L894: joins an address and port, IPv6 in brackets — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*
- L900: a name is in the zones when it is a zone or under one — *Partial (unit + demo verify + deferred #999) → `ui/src/features/network/references.test.ts`, `ui/console/model-policy.test.ts`, `ui/console/verify-management.mjs`, `ui/console/verify-dns.mjs`, `ui/console/verify-parity.mjs`, #999*

</details>

<details>
<summary><code>ui/src/lib/addresses.test.ts</code> (3 tests — Retired + Replaced (unit): `ui/console/routing.test.ts`)</summary>

- L29: rewrites all 12 legacy path/tab pairs (/profiles/guests/settings, /settings/retention, etc.) bidirectionally between shown path and ?tab=&step= query — *Retired + Replaced (unit) → `ui/console/routing.test.ts`*
- L34: leaves every other address as it is — *Retired + Replaced (unit) → `ui/console/routing.test.ts`*
- L41: every tab a page has is a place: a link to it shows no ?tab= — *Retired + Replaced (unit) → `ui/console/routing.test.ts`*

</details>

<details>
<summary><code>ui/src/lib/misc.test.ts</code> (16 tests — Partial (data layer + unit + retired/gaps): `ui/src/lib/misc.test.ts`, `ui/src/features/queries/search-and-waterfall.test.ts`, `ui/console/routing.test.ts`, `ui/console/model-policy.test.ts`, `ui/scripts/layout.test.mjs`)</summary>

- L12: reads bounded feed and provider filters from linked URLs — *Partial (data layer; console readRoute #995/#1004) → `ui/src/features/queries/search-and-waterfall.test.ts`*
- L19: adds up to 100 % with queued and not-logged answers — *Retired (ui/console/DEMO-GAPS.md §1) → `ui/src/features/dnssec/results-events.test.ts`*
- L33: treats the logged answers as the whole when lost heartbeats make not-logged negative — *Retired (ui/console/DEMO-GAPS.md §1) → `ui/src/features/dnssec/results-events.test.ts`*
- L42: reads 5-field expressions and gives the next runs in UTC — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L51: rejects Object.prototype property names in macros and named fields — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L60: parses durations — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L68: formats sizes and spans — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L72: offers no window longer than the retention — *Partial (fixed 72h cap; configurable retention #996/#1013) → `ui/console/routing.test.ts`*
- L80: marks locally administered and Hyper-V MACs — *Retired / Gap (#997) → `ui/console/model-policy.test.ts`*
- L90: refuses names that could turn into another rule — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L108: sends a JSON export as JSON and anything else, a MISP list included, as the file itself — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L117: sends a chosen file as it is: no copy, no escaping — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L122: tells exports from plain lists by their head — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L141: builds DoH URLs and DoT names from the settings — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L148: has none without a name — *Kept (existing) → `ui/src/lib/misc.test.ts`*
- L155: ignores Object.prototype keys in ?tab= — *Restored (data layer + layout) → `ui/scripts/layout.test.mjs`*

</details>

<details>
<summary><code>ui/src/lib/provenance.test.ts</code> (8 tests — Covered (existing): `ui/src/lib/provenance.test.ts`)</summary>

- L6: reads a field's stated default, by a dotted path or a list of keys — *Covered (existing) → `ui/src/lib/provenance.test.ts`*
- L14: fills what a parent's default leaves out from the field's own schema, and a nullable field is null — *Covered (existing) → `ui/src/lib/provenance.test.ts`*
- L20: lets the parent's default win over the field's own — *Covered (existing) → `ui/src/lib/provenance.test.ts`*
- L33: gives a copy each time, so a Reset value can be edited — *Covered (existing) → `ui/src/lib/provenance.test.ts`*
- L39: refuses a path that names no field, so a renamed field fails a test — *Covered (existing) → `ui/src/lib/provenance.test.ts`*
- L46: is Default when the value equals the stated default, a key left out counting as its default — *Covered (existing) → `ui/src/lib/provenance.test.ts`*
- L59: gives SettingField its provenance, with the default in words for a value set here — *Covered (existing) → `ui/src/lib/provenance.test.ts`*
- L67: claims nothing where the document states no default — *Covered (existing) → `ui/src/lib/provenance.test.ts`*

</details>

<details>
<summary><code>ui/src/lib/theme.test.tsx</code> (1 tests — Restored (live + unit + layout) + Partial retired: `ui/src/live/auth.test.tsx`, `ui/console/theme.test.ts`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/console/verify-consistency.mjs`)</summary>

- L11: falls back to light without throwing when window.matchMedia is missing — *Restored (unit — missing window.matchMedia fallback to light in useBrowserDark/useShellRail) → `ui/src/live/auth.test.tsx`*

</details>

<details>
<summary><code>ui/src/lib/utils.test.ts</code> (4 tests — Retired: `ui/scripts/layout.test.mjs`)</summary>

- L9: keeps a type-scale size beside a text colour — *Retired → `ui/scripts/layout.test.mjs`*
- L13: lets a later size replace an earlier one, and a later colour an earlier colour — *Retired → `ui/scripts/layout.test.mjs`*
- L19: knows exactly the sizes the stylesheet defines — *Retired → `ui/scripts/layout.test.mjs`*
- L24: has no size named like a colour, which would set both at once — *Retired → `ui/scripts/layout.test.mjs`*

</details>

<details>
<summary><code>ui/src/pages/browser-extension-builds.test.tsx</code> (2 tests — Restored (unit) + Deferred (#1003 live): `ui/console/components.test.tsx`, `ui/console/verify-parity.mjs`, `ui/demo/extension.test.ts`, #1003)</summary>

- L13: lists each build with its size and SHA-256, linking only core's own download path — *Restored (unit) + Deferred (#1003 live) → `ui/console/components.test.tsx`, `ui/console/verify-parity.mjs`, `ui/demo/extension.test.ts`, #1003*
- L27: says when the package carries no builds (captured: none installed) — *Restored (unit) + Deferred (#1003 live) → `ui/console/components.test.tsx`, `ui/console/verify-parity.mjs`, `ui/demo/extension.test.ts`, #1003*

</details>

<details>
<summary><code>ui/src/pages/browser-extension-firefox.test.tsx</code> (1 tests — Restored (unit) + Deferred (#1003 live): `ui/console/components.test.tsx`, `ui/console/verify-parity.mjs`, #1003)</summary>

- L18: describes the unsigned build, the editions and the pref, and the accepted risk — *Restored (unit) + Deferred (#1003 live) → `ui/console/components.test.tsx`, `ui/console/verify-parity.mjs`, #1003*

</details>

<details>
<summary><code>ui/src/pages/feed-rename.test.tsx</code> (5 tests — Partial (demo verify + deferred #1001): `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, #1001)</summary>

- L53: opens Settings with Name focused and selected, with what a rename keeps — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, #1001*
- L64: focuses Name once: coming back to Settings later leaves the focus alone — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, #1001*
- L78: saves a manual feed's new name alone, without the entry-replacement warning, and shows it in the heading and the feeds list — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, #1001*
- L99: renames a provider feed, keeping its provider, file and the rest of its settings — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, #1001*
- L113: sends nothing when the new name is discarded — *Partial (demo verify + deferred #1001) → `ui/console/verify-management.mjs`, `ui/console/verify-review.mjs`, #1001*

</details>

<details>
<summary><code>ui/src/pages/flows.test.tsx</code> (6 tests — Partial (live Core + API layer; remaining feature screens #1001/#1004): `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/src/api/paged-list.test.tsx`, #1004)</summary>

- L27: saves with the base version, then shows the run's result from the feed_run event — *Partial (live Core + API layer; remaining feature screens #1001/#1004) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/src/api/paged-list.test.tsx`, #1004*
- L67: explains a stale save (409) and offers a reload — *Partial (live Core + API layer; remaining feature screens #1001/#1004) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/src/api/paged-list.test.tsx`, #1004*
- L83: checks a provider now — *Partial (live Core + API layer; remaining feature screens #1001/#1004) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/src/api/paged-list.test.tsx`, #1004*
- L96: searches core's log (captured records) — *Partial (live Core + API layer; remaining feature screens #1001/#1004) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/src/api/paged-list.test.tsx`, #1004*
- L103: renders a hand-written record — *Partial (live Core + API layer; remaining feature screens #1001/#1004) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/src/api/paged-list.test.tsx`, #1004*
- L117: connects to the page's own origin and refetches alerts on an alert event — *Partial (live Core + API layer; remaining feature screens #1001/#1004) → `ui/src/live/live-flows.test.tsx`, `ui/src/live/live-integration.test.tsx`, `ui/scripts/layout.test.mjs`, `ui/scripts/live-core.test.mjs`, `ui/src/api/events-coalesced.test.tsx`, `ui/src/api/events-invalidation.test.tsx`, `ui/src/api/paged-list.test.tsx`, #1004*

</details>

<details>
<summary><code>ui/src/pages/metrics-coverage.test.tsx</code> (3 tests — Partial (OpenAPI catalog + rendered SystemStatus/EdgePerformance; live /metrics #1005): `ui/console/metrics-catalog.test.tsx`, #1005)</summary>

- L123: reads each series' base name back from the forms the OpenAPI schema writes — *Partial (OpenAPI catalog + rendered SystemStatus/EdgePerformance; live /metrics #1005) → `ui/console/metrics-catalog.test.tsx`, #1005*
- L138: draws each one on a page — *Partial (OpenAPI catalog + rendered SystemStatus/EdgePerformance; live /metrics #1005) → `ui/console/metrics-catalog.test.tsx`, #1005*
- L183: lists invalid answers and scrubbed records by reason per upstream, padding apart — *Partial (OpenAPI catalog + rendered SystemStatus/EdgePerformance; live /metrics #1005) → `ui/console/metrics-catalog.test.tsx`, #1005*

</details>

<details>
<summary><code>ui/src/pages/smoke.test.tsx</code> (2 tests — Restored (live + demo 26 pages & unknown/prototype routes) + Retired (legacy pages): `ui/scripts/layout.test.mjs`, `ui/src/live/live-flows.test.tsx`, `ui/scripts/live-core.test.mjs`)</summary>

- L89: renders all 71 baseline routes, tabs, and legacy redirect URLs against captured Core fixtures with zero unexpected error states — *Restored (26 live + demo pages in `ui/scripts/layout.test.mjs`, real Core in `ui/scripts/live-core.test.mjs`; legacy pages retired)*
- L99: shows an unknown path as not found — *Restored (live + demo layout) → `ui/scripts/layout.test.mjs`*

</details>

<details>
<summary><code>ui/src/routes/routes.test.ts</code> (7 tests — Restored (live + demo unit & layout): `ui/console/routing.test.ts`, `ui/scripts/layout.test.mjs`)</summary>

- L26: every literal link target in the UI is a route — *Restored (live + demo unit & layout) → `ui/console/routing.test.ts`, `ui/scripts/layout.test.mjs`*
- L42: finds the forms a link target is written in, and leaves other `to`s alone — *Restored (live + demo unit & layout) → `ui/console/routing.test.ts`, `ui/scripts/layout.test.mjs`*
- L49: legacy route redirect: /query-log -> /queries — *Restored (live + demo unit & layout) → `ui/console/routing.test.ts`, `ui/scripts/layout.test.mjs`*
- L60: every item is a route, once, in a known group — *Restored (live + demo unit & layout) → `ui/console/routing.test.ts`, `ui/scripts/layout.test.mjs`*
- L71: lists the groups in their order and each group's items by their order — *Restored (live + demo unit & layout) → `ui/console/routing.test.ts`, `ui/scripts/layout.test.mjs`*
- L82: an area's new item appears from its declaration alone — *Restored (live + demo unit & layout) → `ui/console/routing.test.ts`, `ui/scripts/layout.test.mjs`*
- L91: marks the item a page belongs to: its own, one beneath it, or one it owns — *Restored (live + demo unit & layout) → `ui/console/routing.test.ts`, `ui/scripts/layout.test.mjs`*

</details>

<details>
<summary><code>ui/src/theme.test.ts</code> (4 tests — Restored (unit) + Follow-ups (#1015, #1025, #1039): `ui/console/theme.test.ts`)</summary>

- L90: text foreground/background token pairs reach at least 4.5:1 in both dark and light themes — *Restored (unit) → `ui/console/theme.test.ts`*
- L95: UI/tone/border token pairs reach at least 3:1 in both dark and light themes — *Restored (unit) → `ui/console/theme.test.ts`*
- L102: defines every token in both themes — *Restored (unit) → `ui/console/theme.test.ts`*
- L113: each status/badge tone token reads on its own tinted surface in both themes — *Restored (unit, 12% tint compositing; 5 light tones tracked in #1039) → `ui/console/theme.test.ts`*

</details>
