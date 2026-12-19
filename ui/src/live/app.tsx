import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Dialog } from "@base-ui/react/dialog";
import { Search, X } from "lucide-react";
import { errorMessage } from "@/api/errors";
import type { ConnectionState } from "@/api/events";
import { useAllAlerts, useOpenAlerts } from "@/api/queries/alerts";
import { useSecrets } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { useUnifiNetworks } from "@/api/queries/unifi";
import type {
  Alert,
  BundleDef,
  EdgeView,
  FeedDef,
  FeedProviderDef,
  ForwardZoneDef,
  LookupProviderDef,
  NetworkView,
  ProfileDef,
  ProxyDef,
  SecretView,
  SqsQueueDef,
  TrustStoreDef,
} from "@/api/types";
import { displayText, flaggedDomainsOf, unfangDomain } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { hasDraft, useDiscardPrompt } from "../../console/drafts";
import { icons } from "../../console/icons";
import { AlertIcon, Note } from "../../console/primitives";
import {
  cleanLiveFilters,
  link,
  livePathOf,
  navigationIndex,
  pages,
  readLiveRoute,
  shouldResetManageMode,
  TIME_SCOPED_PAGES,
  type Go,
  type LinkProps,
  type LiveFilters,
  type LiveRoute,
  type Page,
  type SelectTab,
} from "../../console/routes";
import { ConsoleShell, SignedOutFrame } from "../../console/shell";
import { ADMIN_ACCESS_FIELDS, ADMIN_CORE_PORTS, LiveAdministration } from "./administration";
import { LiveAlertInspector, LiveAlertsPage } from "./alerts";
import { LiveBrowserPage } from "./browser";
import { LiveBundleInspector, LiveBundlesPage } from "./bundles";
import { LiveClientInspector, LiveClientsPage } from "./clients";
import { LiveDiagnosticsPage } from "./diagnostics";
import { LiveUnifiInspector, LiveUnifiPage } from "./edges";
import { LiveFeedInspector, LiveFeedsPage } from "./feeds";
import { LiveIdsPage, LiveSuricataCoverage } from "./ids";
import { LiveLookupInspector, LiveLookupsPage } from "./lookups";
import { encodeNetworkKey, LiveNetworkInspector, LiveNetworksPage } from "./networks";
import { LiveOverview } from "./overview";
import { LiveProfileInspector, LiveProfilesPage } from "./profiles";
import { LiveProvider, useLiveSession } from "./provider";
import { LiveProviderInspector, LiveProvidersPage } from "./providers";
import { LiveProxiesPage, LiveProxyInspector } from "./proxies";
import { LiveQueriesPage } from "./queries";
import { LiveQueryInspector } from "./query-inspector";
import { LiveQueueInspector, LiveQueuesPage } from "./queues";
import { LiveBackupPage, LiveLanCaPage } from "./recovery";
import { secretDisplayName } from "./references";
import { NotFoundPage } from "./resources";
import { LiveSecretInspector, LiveSecretsPage } from "./secrets";
import { LIVE_SETTINGS_FIELDS, LiveSettingsPage } from "./settings";
import {
  FirstRunSetup,
  IncompleteSignOutBanner,
  SignInScreen,
  SignOutFailureBanner,
} from "./sign-in";
import { LiveSystemStatus } from "./status";
import { LiveTimePicker } from "./time-range";
import { LiveTrustStoreInspector, LiveTrustStoresPage } from "./trust-stores";
import { DEFAULT_PRESET_HOURS, presetRange, type TimeSpan } from "../../console/time-span";
import {
  LiveUpstreamGroupInspector,
  LiveUpstreamGroupsPage,
  LiveUpstreamInspector,
  LiveUpstreamsPage,
} from "./upstreams";
import { LiveForwardZoneInspector, LiveForwardZonesPage } from "./zones";

interface FinderResult {
  page: Page;
  name: string;
  id?: string;
  search?: string;
  detail: string;
  severity?: "critical" | "warning" | "info";
  state?: string;
}

function pageMatchesFinder(page: Page, label: string, needle: string): boolean {
  if (!needle || label.toLowerCase().includes(needle)) return true;
  if (page === "admin" && "password session instance identity".includes(needle)) return true;
  if (page === "health" && "status resources cpu memory disk storage queues jobs delivery".includes(needle)) return true;
  return page === "diagnostics" && "logs".includes(needle);
}

function capFinderGroup(page: Page, matches: FinderResult[], term: string): FinderResult[] {
  if (matches.length <= 5) return matches;
  return [...matches.slice(0, 5), { page, name: "Show matches in " + pages[page], search: term, detail: "Filter" }];
}

function collectEdgeFinderResults(edges: EdgeView[] | undefined, needle: string, term: string): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const e of edges ?? []) {
    const id = e.id ?? "";
    const name = e.name || id;
    if (id && (name.toLowerCase().includes(needle) || id.toLowerCase().includes(needle))) {
      matches.push({ page: "unifi", id, name: escapeControl(name), detail: "Gateway" });
    }
  }
  return capFinderGroup("unifi", matches, term);
}

function collectBundleFinderResults(bundles: BundleDef[] | undefined, needle: string, term: string): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const b of bundles ?? []) {
    const id = b.id ?? "";
    const name = b.name || id;
    if (id && [name, id, b.purpose].some((v) => typeof v === "string" && v.toLowerCase().includes(needle))) {
      matches.push({ page: "bundles", id, name: escapeControl(name), detail: "Bundles" });
    }
  }
  return capFinderGroup("bundles", matches, term);
}

function collectLookupFinderResults(
  lookups: LookupProviderDef[] | undefined,
  needle: string,
  term: string,
): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const p of lookups ?? []) {
    const id = p.id ?? "";
    const name = p.name || id;
    if (id && [name, id, p.module, p.category].some((v) => typeof v === "string" && v.toLowerCase().includes(needle))) {
      matches.push({ page: "lookups", id, name: escapeControl(name), detail: "Lookup providers" });
    }
  }
  return capFinderGroup("lookups", matches, term);
}

function collectAlertFinderResults(alerts: Alert[] | undefined, needle: string, term: string): FinderResult[] {
  const matches: FinderResult[] = [];
  const flagged = flaggedDomainsOf(alerts);
  const rawNeedle = unfangDomain(needle);
  for (const a of alerts ?? []) {
    const fields = [String(a.id), a.title, a.kind, a.area, a.severity];
    if (!fields.some((v) => v.toLowerCase().includes(rawNeedle))) continue;
    const severity = a.severity === "critical" || a.severity === "warning" ? a.severity : "info";
    matches.push({
      page: "alerts",
      id: String(a.id),
      name: displayText(a.title, flagged),
      detail: a.state === "open" ? "Open alert" : "Resolved alert",
      severity,
      state: a.state,
    });
  }
  const ordered = matches.toSorted((a, b) => Number(b.state === "open") - Number(a.state === "open"));
  return capFinderGroup("alerts", ordered, term);
}

function collectNamedFinderResults(
  items: { id?: string; name?: string }[] | undefined,
  page: Page,
  detail: string,
  needle: string,
  term: string,
): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const item of items ?? []) {
    const id = item.id ?? "";
    const name = item.name || id;
    if (id && (name.toLowerCase().includes(needle) || id.toLowerCase().includes(needle))) {
      matches.push({ page, id, name: escapeControl(name), detail });
    }
  }
  return capFinderGroup(page, matches, term);
}

function collectNetworkFinderResults(networks: NetworkView[] | undefined, needle: string, term: string): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const n of networks ?? []) {
    const id = n.id ?? "";
    const name = n.name || id;
    if (id && (name.toLowerCase().includes(needle) || id.toLowerCase().includes(needle))) {
      matches.push({
        page: "networks",
        id: encodeNetworkKey(n.edge, id),
        name: escapeControl(name),
        detail: "Network",
      });
    }
  }
  return capFinderGroup("networks", matches, term);
}

function collectSettingFinderResults(needle: string): FinderResult[] {
  const out: FinderResult[] = [];
  for (const field of LIVE_SETTINGS_FIELDS) {
    const haystack = `${field.label} ${field.sectionTitle} ${field.path} ${field.aliases}`.toLowerCase();
    if (haystack.includes(needle)) {
      out.push({
        page: "settings",
        id: field.section,
        name: field.label,
        detail: `Settings · ${field.sectionTitle}`,
      });
    }
  }
  for (const label of ADMIN_ACCESS_FIELDS) {
    if (`${label} https tls certificate dns doh dot`.toLowerCase().includes(needle)) {
      out.push({ page: "admin", name: label, detail: "Administration · HTTPS and DNS" });
    }
  }
  for (const [, label, base] of ADMIN_CORE_PORTS) {
    if (`${label} core ports ${base}`.toLowerCase().includes(needle)) {
      out.push({ page: "admin", name: label, detail: "Administration · Core ports" });
    }
  }
  if ("permitted zones lan ca root certificate rotate".includes(needle)) {
    out.push({ page: "ca", name: "Permitted zones & root rotation", detail: "LAN CA" });
  }
  if ("safety checks warninglist reference bundles".includes(needle)) {
    out.push({ page: "settings", id: "safety", name: "Safety check reference bundles", detail: "Settings · Safety checks" });
  }
  return out.slice(0, 8);
}

function collectSecretFinderResults(secrets: readonly SecretView[] | undefined, needle: string, term: string): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const s of secrets ?? []) {
    const label = secretDisplayName(s);
    if (label.toLowerCase().includes(needle) || s.name.toLowerCase().includes(needle)) {
      matches.push({ page: "secrets", id: s.name, name: escapeControl(label), detail: "Secret" });
    }
  }
  return capFinderGroup("secrets", matches, term);
}

function collectProxyFinderResults(proxies: readonly ProxyDef[] | undefined, needle: string, term: string): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const p of proxies ?? []) {
    const label = p.name || p.id;
    if (
      label.toLowerCase().includes(needle) ||
      p.id.toLowerCase().includes(needle) ||
      p.address.toLowerCase().includes(needle)
    ) {
      matches.push({ page: "proxies", id: p.id, name: escapeControl(label), detail: "Proxy" });
    }
  }
  return capFinderGroup("proxies", matches, term);
}

function collectForwardZoneFinderResults(
  zones: readonly ForwardZoneDef[] | undefined,
  needle: string,
  term: string,
): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const z of zones ?? []) {
    const id = z.id ?? "";
    const label = z.zone || id;
    if (
      id &&
      [label, id, z.group].some((v) => typeof v === "string" && v.toLowerCase().includes(needle))
    ) {
      matches.push({ page: "zones", id, name: escapeControl(label), detail: "Forward zone" });
    }
  }
  return capFinderGroup("zones", matches, term);
}

interface FinderData {
  edges?: EdgeView[];
  profiles?: ProfileDef[];
  networks?: NetworkView[];
  bundles?: BundleDef[];
  feeds?: FeedDef[];
  providers?: FeedProviderDef[];
  upstreams?: { id?: string; name?: string }[];
  groups?: { id?: string; name?: string }[];
  zones?: ForwardZoneDef[];
  lookups?: LookupProviderDef[];
  alerts?: Alert[];
  secrets?: SecretView[];
  stores?: TrustStoreDef[];
  proxies?: ProxyDef[];
  queues?: SqsQueueDef[];
}

function buildFinderResults(term: string, data: FinderData): FinderResult[] {
  const trimmed = term.trim();
  const needle = trimmed.toLowerCase();
  const pageHits: FinderResult[] = [];
  for (const [key, label] of Object.entries(pages)) {
    const page = key as Page;
    if (pageMatchesFinder(page, label, needle)) {
      pageHits.push({ page, name: label, detail: "Page" });
    }
  }
  if (!needle) return pageHits.slice(0, 40);
  const groups = [
    pageHits.slice(0, 8),
    collectSettingFinderResults(needle),
    collectEdgeFinderResults(data.edges, needle, trimmed),
    collectNamedFinderResults(data.profiles, "profiles", "Profile", needle, trimmed),
    collectNetworkFinderResults(data.networks, needle, trimmed),
    collectBundleFinderResults(data.bundles, needle, trimmed),
    collectNamedFinderResults(data.feeds, "feeds", "Feeds", needle, trimmed),
    collectNamedFinderResults(data.providers, "providers", "Feed providers", needle, trimmed),
    collectNamedFinderResults(data.upstreams, "upstreams", "Upstream", needle, trimmed),
    collectNamedFinderResults(data.groups, "groups", "Upstream group", needle, trimmed),
    collectForwardZoneFinderResults(data.zones, needle, trimmed),
    collectLookupFinderResults(data.lookups, needle, trimmed),
    collectAlertFinderResults(data.alerts, needle, trimmed),
    collectSecretFinderResults(data.secrets, needle, trimmed),
    collectNamedFinderResults(data.stores, "stores", "Trust store", needle, trimmed),
    collectProxyFinderResults(data.proxies, needle, trimmed),
    collectNamedFinderResults(data.queues, "queues", "SQS queue", needle, trimmed),
  ];
  return groups.flat();
}

function moveFinderFocus(e: ReactKeyboardEvent<HTMLAnchorElement>, input: HTMLInputElement | null) {
  if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
  e.preventDefault();
  const target = e.currentTarget;
  if (e.key === "ArrowDown") {
    (target.nextElementSibling as HTMLElement | null)?.focus();
    return;
  }
  const prev = target.previousElementSibling;
  if (prev?.matches("a,button")) (prev as HTMLElement).focus();
  else input?.focus();
}

function handleFinderInputKey(e: ReactKeyboardEvent<HTMLInputElement>) {
  const list = e.currentTarget.parentElement?.nextElementSibling;
  if (e.key === "Enter") {
    e.preventDefault();
    list?.querySelector<HTMLElement>("a,button")?.click();
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    list?.querySelector<HTMLElement>("a,button")?.focus();
  }
}

function LiveFinderRow({
  result,
  go,
  onKeyDown,
}: Readonly<{
  result: FinderResult;
  go: Go;
  onKeyDown: (e: ReactKeyboardEvent<HTMLAnchorElement>) => void;
}>) {
  const Icon = icons[result.page];
  const linkProps = go.link(result.page, result.id, result.search);
  return (
    <a href={linkProps.href} onClick={linkProps.onClick} onKeyDown={onKeyDown}>
      {result.severity ? (
        <AlertIcon severity={result.severity} state={result.state ?? "open"} size={16} />
      ) : (
        <Icon size={16} />
      )}
      <span>{result.name}</span>
      <small>{result.detail}</small>
    </a>
  );
}

function LiveFinder({
  go,
  close,
  openAlerts,
}: Readonly<{ go: Go; close: () => void; openAlerts: Alert[] | undefined }>) {
  const input = useRef<HTMLInputElement>(null);
  const [term, setTerm] = useState("");
  const alertsQuery = useAllAlerts();
  const edgesQuery = useEdges();
  const profilesQuery = useEntities("profiles");
  const networksQuery = useUnifiNetworks();
  const bundlesQuery = useEntities("bundles");
  const upstreamsQuery = useEntities("upstreams");
  const groupsQuery = useEntities("upstream-groups");
  const zonesQuery = useEntities("forward-zones");
  const proxiesQuery = useEntities("proxies");
  const lookupsQuery = useEntities("lookup-providers");
  const feedsQuery = useEntities("feeds");
  const providersQuery = useEntities("feed-providers");
  const secretsQuery = useSecrets();
  const storesQuery = useEntities("trust-stores");
  const queuesQuery = useEntities("sqs-queues");
  const alerts = alertsQuery.data ?? openAlerts;
  const results = useMemo(
    () =>
      buildFinderResults(term, {
        edges: edgesQuery.data,
        profiles: profilesQuery.data,
        networks: networksQuery.data,
        bundles: bundlesQuery.data,
        feeds: feedsQuery.data,
        providers: providersQuery.data,
        upstreams: upstreamsQuery.data,
        groups: groupsQuery.data,
        zones: zonesQuery.data,
        lookups: lookupsQuery.data,
        alerts,
        secrets: secretsQuery.data,
        stores: storesQuery.data,
        proxies: proxiesQuery.data,
        queues: queuesQuery.data,
      }),
    [
      term,
      edgesQuery.data,
      profilesQuery.data,
      networksQuery.data,
      bundlesQuery.data,
      feedsQuery.data,
      providersQuery.data,
      upstreamsQuery.data,
      groupsQuery.data,
      zonesQuery.data,
      lookupsQuery.data,
      alerts,
      secretsQuery.data,
      storesQuery.data,
      proxiesQuery.data,
      queuesQuery.data,
    ],
  );

  return (
    <Dialog.Root open onOpenChange={(open) => !open && close()}>
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="finder popup" initialFocus={input}>
          <Dialog.Title className="sr">Search Picket</Dialog.Title>
          <div className="find-input">
            <Search size={19} />
            <input
              ref={input}
              aria-label="Search everywhere"
              placeholder="Search pages, settings, alerts, gateways, feeds, bundles, upstreams, secrets and resources"
              value={term}
              onChange={(e) => setTerm(e.target.value)}
              onKeyDown={handleFinderInputKey}
            />
            <Dialog.Close className="icon" aria-label="Close search">
              <X />
            </Dialog.Close>
          </div>
          <div className="matches">
            {results.length === 0 && <p>No matching pages or live items.</p>}
            {results.map((r) => (
              <LiveFinderRow
                key={`${r.page}:${r.id ?? ""}:${r.search ?? ""}:${r.name}`}
                result={r}
                go={go}
                onKeyDown={(e) => moveFinderFocus(e, input.current)}
              />
            ))}
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function LiveSessionBanners() {
  const { datasetReplaced, incompleteSignOut, signOutFailure } = useLiveSession();
  if (!datasetReplaced && !incompleteSignOut && !signOutFailure) return null;
  return (
    <div className="session-banners">
      <IncompleteSignOutBanner />
      <SignOutFailureBanner />
      {datasetReplaced && (
        <div role="alert">
          <Note severity="critical" title="Core data replaced">
            <p>An instance recovery replaced Core's data. Reload the page to continue making changes.</p>
            <div className="live-banner-actions">
              <button type="button" className="action primary" onClick={() => window.location.reload()}>
                Reload page
              </button>
            </div>
          </Note>
        </div>
      )}
    </div>
  );
}

function LiveBanners({
  page,
  go,
  skippedInitialPassword,
  dismissedHttpWarning,
  onDismissHttpWarning,
}: {
  page: Page;
  go: Go;
  skippedInitialPassword: boolean;
  dismissedHttpWarning: boolean;
  onDismissHttpWarning: () => void;
}) {
  const { account, accountQuery, identity, themeError, clearThemeError, coreUpdated } = useLiveSession();

  const plainHttp = !dismissedHttpWarning && Boolean(identity?.plain_http);
  const showInitialReminder = Boolean(account?.initial_password && skippedInitialPassword && page !== "admin");
  const hasBanners =
    plainHttp ||
    Boolean(coreUpdated) ||
    showInitialReminder ||
    Boolean(themeError) ||
    Boolean(accountQuery.error);

  if (!hasBanners) return null;

  return (
    <div className="live-banners">
      {coreUpdated && (
        <div aria-live="polite">
          <Note title={`Picket Core updated to v${escapeControl(coreUpdated)}`}>
            <p>Reload the page to load the matching console assets.</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => window.location.reload()}>
                Reload page
              </button>
            </div>
          </Note>
        </div>
      )}
      {plainHttp && (
        <Note
          severity="warning"
          title="Unencrypted connection"
          action={
            <button type="button" className="text-link" onClick={onDismissHttpWarning}>
              Dismiss
            </button>
          }
        >
          <p>This console is served over plain HTTP. Use HTTPS before entering credentials on a shared network.</p>
        </Note>
      )}
      {showInitialReminder && (
        <Note
          severity="warning"
          title="Still using the initial password"
          action={
            <a className="text-link" {...go.link("admin")}>
              Change password
            </a>
          }
        >
          <p>Replace the setup password in Administration so Core removes its initial-password file.</p>
        </Note>
      )}
      {themeError && (
        <div role="alert">
          <Note
            severity="warning"
            title="Theme preference not saved"
            action={
              <button type="button" className="text-link" onClick={clearThemeError}>
                Dismiss
              </button>
            }
          >
            <p>{themeError}</p>
          </Note>
        </div>
      )}
      {accountQuery.error && (
        <div role="alert">
          <Note
            severity="warning"
            title="Account preferences unavailable"
            action={
              <button type="button" className="text-link" onClick={() => void accountQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(accountQuery.error)}</p>
          </Note>
        </div>
      )}
    </div>
  );
}

function LiveInspectorContent({
  page,
  id,
  tab,
  filters,
  setTab,
  range,
  onRangeChange,
  go,
  dismiss,
}: {
  page: Page;
  id: string;
  tab: string;
  filters?: LiveFilters;
  setTab: SelectTab;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  dismiss: () => void;
}) {
  switch (page) {
    case "queries":
      return (
        <LiveQueryInspector
          key={id}
          recordId={id}
          tab={tab}
          routeFilters={filters}
          setTab={setTab}
          go={go}
          dismiss={dismiss}
        />
      );
    case "alerts":
      return <LiveAlertInspector key={id} alertId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "unifi":
      return (
        <LiveUnifiInspector
          key={id}
          id={id}
          tab={tab}
          setTab={setTab}
          range={range}
          onRangeChange={onRangeChange}
          go={go}
          dismiss={dismiss}
        />
      );
    case "networks":
      return <LiveNetworkInspector key={id} networkKey={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "clients":
      return (
        <LiveClientInspector
          key={id}
          clientKey={id}
          tab={tab}
          setTab={setTab}
          range={range}
          onRangeChange={onRangeChange}
          go={go}
          dismiss={dismiss}
        />
      );
    case "profiles":
      return (
        <LiveProfileInspector
          key={id}
          profileId={id}
          tab={tab}
          setTab={setTab}
          range={range}
          onRangeChange={onRangeChange}
          go={go}
          dismiss={dismiss}
        />
      );
    case "bundles":
      return <LiveBundleInspector key={id} bundleId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "feeds":
      return <LiveFeedInspector key={id} feedId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "providers":
      return <LiveProviderInspector key={id} providerId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "ids":
      return (
        <>
          <div className="panel-head">
            <strong>Suricata coverage</strong>
            <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
              <X />
            </button>
          </div>
          <div className="panel-body">
            <div className="tab-body">
              <LiveSuricataCoverage key={id} bundleId={id} go={go} />
            </div>
          </div>
        </>
      );
    case "upstreams":
      return <LiveUpstreamInspector key={id} upstreamId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "groups":
      return <LiveUpstreamGroupInspector key={id} groupId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "zones":
      return <LiveForwardZoneInspector key={id} zoneId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "secrets":
      return <LiveSecretInspector key={id} secretName={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "stores":
      return <LiveTrustStoreInspector key={id} storeId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "proxies":
      return <LiveProxyInspector key={id} proxyId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    case "queues":
      return <LiveQueueInspector key={id} queueId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
    default:
      return <LiveLookupInspector key={id} providerId={id} tab={tab} setTab={setTab} go={go} dismiss={dismiss} />;
  }
}

function LivePageContent({
  route,
  range,
  onRangeChange,
  go,
  rowLink,
  selectRow,
  updateRoute,
}: Readonly<{
  route: LiveRoute;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  rowLink: (targetPage: Page) => (rowId: string) => LinkProps;
  selectRow: (targetPage: Page) => (rowId: string) => void;
  updateRoute: (patch: { search?: string; filters?: LiveFilters }) => void;
}>) {
  const { page, id, search, filters, notFound } = route;
  if (notFound) return <NotFoundPage path={notFound} go={go} />;
  const onSearchChange = (next: string) => updateRoute({ search: next });
  switch (page) {
    case "overview":
      return <LiveOverview go={go} range={range} onRangeChange={onRangeChange} />;
    case "health":
      return <LiveSystemStatus range={range} onRangeChange={onRangeChange} go={go} />;
    case "admin":
      return <LiveAdministration />;
    case "settings":
      return <LiveSettingsPage section={id} go={go} />;
    case "ca":
      return <LiveLanCaPage go={go} />;
    case "backup":
      return <LiveBackupPage />;
    case "queries":
      return (
        <LiveQueriesPage
          selectedId={id}
          search={search}
          filters={filters}
          onRouteChange={updateRoute}
          rowLink={rowLink("queries")}
          selectRow={selectRow("queries")}
        />
      );
    case "browser":
      return <LiveBrowserPage go={go} />;
    case "ids":
      return <LiveIdsPage key={id ?? ""} selectedId={id} go={go} />;
    case "alerts":
      return (
        <LiveAlertsPage
          selectedId={id}
          rowLink={rowLink("alerts")}
          selectRow={selectRow("alerts")}
          search={search}
          filters={filters}
          onRouteChange={updateRoute}
        />
      );
    case "diagnostics":
      return (
        <LiveDiagnosticsPage
          source={id ?? "core"}
          search={search}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "unifi":
      return (
        <LiveUnifiPage
          selectedId={id}
          rowLink={rowLink("unifi")}
          selectRow={selectRow("unifi")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "networks":
      return (
        <LiveNetworksPage
          selectedId={id}
          rowLink={rowLink("networks")}
          selectRow={selectRow("networks")}
          search={search}
          onSearchChange={onSearchChange}
        />
      );
    case "clients":
      return (
        <LiveClientsPage
          selectedId={id}
          rowLink={rowLink("clients")}
          selectRow={selectRow("clients")}
          search={search}
          onSearchChange={onSearchChange}
          range={range}
          onRangeChange={onRangeChange}
        />
      );
    case "profiles":
      return (
        <LiveProfilesPage
          selectedId={id}
          rowLink={rowLink("profiles")}
          selectRow={selectRow("profiles")}
          search={search}
          onSearchChange={onSearchChange}
          range={range}
          onRangeChange={onRangeChange}
          go={go}
        />
      );
    case "bundles":
      return (
        <LiveBundlesPage
          selectedId={id}
          rowLink={rowLink("bundles")}
          selectRow={selectRow("bundles")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "feeds":
      return (
        <LiveFeedsPage
          selectedId={id}
          rowLink={rowLink("feeds")}
          selectRow={selectRow("feeds")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "providers":
      return (
        <LiveProvidersPage
          selectedId={id}
          rowLink={rowLink("providers")}
          selectRow={selectRow("providers")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "upstreams":
      return (
        <LiveUpstreamsPage
          selectedId={id}
          rowLink={rowLink("upstreams")}
          selectRow={selectRow("upstreams")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "groups":
      return (
        <LiveUpstreamGroupsPage
          selectedId={id}
          rowLink={rowLink("groups")}
          selectRow={selectRow("groups")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "zones":
      return (
        <LiveForwardZonesPage
          selectedId={id}
          rowLink={rowLink("zones")}
          selectRow={selectRow("zones")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "proxies":
      return (
        <LiveProxiesPage
          selectedId={id}
          rowLink={rowLink("proxies")}
          selectRow={selectRow("proxies")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "lookups":
      return (
        <LiveLookupsPage
          selectedId={id}
          rowLink={rowLink("lookups")}
          selectRow={selectRow("lookups")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "secrets":
      return (
        <LiveSecretsPage
          selectedId={id}
          rowLink={rowLink("secrets")}
          selectRow={selectRow("secrets")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "stores":
      return (
        <LiveTrustStoresPage
          selectedId={id}
          rowLink={rowLink("stores")}
          selectRow={selectRow("stores")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
    case "queues":
      return (
        <LiveQueuesPage
          selectedId={id}
          rowLink={rowLink("queues")}
          selectRow={selectRow("queues")}
          search={search}
          onSearchChange={onSearchChange}
          go={go}
        />
      );
  }
}

function destination(
  [nextPage, nextId, nextSearch = "", nextTab, _field, nextFilters]: Parameters<Go>,
  range?: TimeSpan,
): LiveRoute {
  return {
    page: nextPage,
    id: nextId,
    search: nextSearch,
    tab: nextTab,
    filters: cleanLiveFilters(nextFilters),
    ...(TIME_SCOPED_PAGES.has(nextPage) && range ? { range } : {}),
  };
}

function isFinderShortcutKey(e: KeyboardEvent, typing: boolean): boolean {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") return true;
  return e.key === "/" && !typing;
}

function handleLiveShortcutKey(
  e: KeyboardEvent,
  inspecting: boolean,
  onOpenFinder: () => void,
  onDismissInspector: () => void,
) {
  if (e.defaultPrevented || !(e.target instanceof Element)) return;
  if (document.querySelector("[role=dialog],.floating") || e.target.closest(".floating,[role=dialog]")) return;
  const typing = e.target.matches("input,textarea");
  if (isFinderShortcutKey(e, typing)) {
    e.preventDefault();
    onOpenFinder();
    return;
  }
  if (e.key === "Escape" && inspecting) onDismissInspector();
}

function useLiveShortcuts(
  active: boolean,
  inspecting: boolean,
  onOpenFinder: () => void,
  onDismissInspector: () => void,
) {
  useEffect(() => {
    if (!active) return;
    const onKey = (e: KeyboardEvent) => handleLiveShortcutKey(e, inspecting, onOpenFinder, onDismissInspector);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [active, inspecting, onOpenFinder, onDismissInspector]);
}

// Tracks this window's active history entry index so a cancelled Back/Forward traversal returns here.
let liveHistoryIndex = 0;

function syncHistoryUrl(nextPath: string, replace: boolean) {
  const curPath = window.location.pathname + window.location.search;
  if (nextPath === curPath) return;
  if (!replace) liveHistoryIndex++;
  history[replace ? "replaceState" : "pushState"]({ picketIndex: liveHistoryIndex }, "", nextPath);
}

function handleLivePopState(
  event: PopStateEvent,
  page: Page,
  id: string | undefined,
  onCommit: (next: LiveRoute) => void,
) {
  const previousIndex = navigationIndex(event.state);
  const nextIndex = previousIndex ?? liveHistoryIndex + 1;
  if (nextIndex === liveHistoryIndex) return;
  if (previousIndex === undefined) history.replaceState({ picketIndex: nextIndex }, "");
  const next = readLiveRoute();
  const leavesEditor = page !== next.page || id !== next.id;
  if (leavesEditor && hasDraft() && !window.confirm("Discard unsaved changes?")) {
    history.go(liveHistoryIndex - nextIndex);
    return;
  }
  liveHistoryIndex = nextIndex;
  onCommit(next);
}

const PRESET_REFRESH_MS = 30_000;

function useLiveRouter(
  active: boolean,
  guard: (fn: () => void) => void,
  onClearDiscard: () => void,
  onClearManageMode: () => void,
  onCloseMenus: () => void,
) {
  const [route, setRoute] = useState<LiveRoute>(() => readLiveRoute());
  const [activeRange, setActiveRange] = useState<TimeSpan>(
    () => route.range ?? presetRange(DEFAULT_PRESET_HOURS),
  );
  const range = route.range ?? activeRange;
  const { page, id, search, filters } = route;

  useLayoutEffect(() => {
    liveHistoryIndex = navigationIndex(history.state) ?? 0;
    history.replaceState({ picketIndex: liveHistoryIndex }, "");
  }, []);

  // Advance relative preset windows ("Last N hours") periodically so live views do not freeze at initial load time.
  const presetHours = range.hours;
  useEffect(() => {
    if (!active || presetHours === undefined) return;
    const timer = window.setInterval(() => {
      const next = presetRange(presetHours, Date.now());
      setActiveRange(next);
      setRoute((cur) => (cur.range?.hours === presetHours ? { ...cur, range: next } : cur));
    }, PRESET_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [active, presetHours]);

  function commitRoute(next: LiveRoute, replace = false) {
    if (shouldResetManageMode(page, next.page)) onClearManageMode();
    if (next.range) setActiveRange(next.range);
    setRoute(next);
    syncHistoryUrl(livePathOf(next), replace);
  }

  function navigate(next: LiveRoute, replace = false) {
    if (page !== next.page || id !== next.id) guard(() => commitRoute(next, replace));
    else commitRoute(next, replace);
  }

  function updateRoute(patch: { search?: string; filters?: LiveFilters }) {
    commitRoute({ ...route, ...patch }, true);
  }

  const carriedRange = range.hours === DEFAULT_PRESET_HOURS ? undefined : range;

  const go: Go = Object.assign(
    (...args: Parameters<Go>) => {
      navigate(destination(args, carriedRange));
      onCloseMenus();
    },
    {
      link: (...args: Parameters<Go>) => {
        const next = destination(args, carriedRange);
        return link(livePathOf(next), () => {
          navigate(next);
          onCloseMenus();
        });
      },
    },
  );

  const setTab: SelectTab = Object.assign(
    (nextTab: string) => navigate({ ...route, tab: nextTab === "Overview" ? undefined : nextTab }, true),
    {
      link: (nextTab: string) => {
        const next = { ...route, tab: nextTab === "Overview" ? undefined : nextTab };
        return link(livePathOf(next), () => navigate(next, true));
      },
    },
  );

  function setRange(nextRange: TimeSpan) {
    setActiveRange(nextRange);
    commitRoute({ ...route, range: nextRange }, true);
  }

  function dismissInspector() {
    const opener = document.querySelector<HTMLElement>(".workspace tr[aria-selected=true] a");
    guard(() => {
      commitRoute(
        { page, search, filters, ...(TIME_SCOPED_PAGES.has(page) && route.range ? { range: route.range } : {}) },
        true,
      );
      requestAnimationFrame(() => opener?.focus({ preventScroll: true }));
    });
  }

  const rowLink = (targetPage: Page) => (rowId: string) => {
    const next: LiveRoute = {
      page: targetPage,
      id: rowId,
      search,
      filters: targetPage === page ? filters : undefined,
      ...(TIME_SCOPED_PAGES.has(targetPage) && route.range ? { range: route.range } : {}),
    };
    return link(livePathOf(next), () => navigate(next));
  };

  const selectRow = (targetPage: Page) => (rowId: string) => {
    navigate({
      page: targetPage,
      id: rowId,
      search,
      filters: targetPage === page ? filters : undefined,
      ...(TIME_SCOPED_PAGES.has(targetPage) && route.range ? { range: route.range } : {}),
    });
  };

  useEffect(() => {
    const onPop = (event: PopStateEvent) =>
      handleLivePopState(event, page, id, (next) => {
        onClearDiscard();
        if (shouldResetManageMode(page, next.page)) onClearManageMode();
        if (next.range) setActiveRange(next.range);
        setRoute(next);
      });
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (hasDraft()) e.preventDefault();
    };
    window.addEventListener("popstate", onPop);
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => {
      window.removeEventListener("popstate", onPop);
      window.removeEventListener("beforeunload", onBeforeUnload);
    };
  }, [page, id, onClearDiscard, onClearManageMode]);

  return { route, range, setRange, go, setTab, dismissInspector, rowLink, selectRow, updateRoute };
}

function ConnectionStatusBadge({ connection }: { connection: ConnectionState }) {
  if (connection === "open") return null;
  const dotClass = connection === "connecting" ? "dot amber" : "dot red";
  const label = connection === "connecting" ? "Connecting…" : "Reconnecting…";
  return (
    <output className="live-status">
      <i className={dotClass} aria-hidden="true" />
      {label}
    </output>
  );
}

function LiveAuthenticatedShell({
  active,
  skippedInitialPassword,
}: {
  active: boolean;
  skippedInitialPassword: boolean;
}) {
  const {
    signedIn,
    sessionView,
    identity,
    connection,
    theme,
    themeChoice,
    setTheme,
    signOutPending,
    signOut,
    toast,
    clearToast,
  } = useLiveSession();

  const [finder, setFinder] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const [compact, setCompact] = useState(false);
  const [manageMode, setManageMode] = useState<"labels" | "icons" | "hidden">();
  const [dismissedHttpWarning, setDismissedHttpWarning] = useState(false);
  const panel = useRef<HTMLElement>(null);
  const { guard, clear: clearDiscard, dialog } = useDiscardPrompt();
  const clearManageMode = useCallback(() => setManageMode(undefined), []);

  const { route, range, setRange, go, setTab, dismissInspector, rowLink, selectRow, updateRoute } = useLiveRouter(
    active,
    guard,
    clearDiscard,
    clearManageMode,
    () => {
      setFinder(false);
      setMobileNav(false);
    },
  );

  const openAlertsQuery = useOpenAlerts(undefined, signedIn);
  const activeAlerts = openAlertsQuery.data?.length ?? 0;

  const { page, id, notFound } = route;
  const tab = route.tab ?? "Overview";

  const inspecting =
    !notFound &&
    Boolean(id) &&
    (page === "queries" ||
      page === "alerts" ||
      page === "unifi" ||
      page === "networks" ||
      page === "clients" ||
      page === "profiles" ||
      page === "bundles" ||
      page === "feeds" ||
      page === "providers" ||
      page === "upstreams" ||
      page === "groups" ||
      page === "zones" ||
      page === "proxies" ||
      page === "lookups" ||
      page === "secrets" ||
      page === "stores" ||
      page === "queues" ||
      (page === "ids" && tab === "Coverage"));

  useEffect(() => {
    if (!active) return;
    document.title = notFound ? "Page not found · Picket" : `${pages[page]} · Picket`;
  }, [active, page, notFound]);

  useLiveShortcuts(active, inspecting, () => setFinder(true), dismissInspector);

  const userLabel = sessionView?.user
    ? sessionView.user.charAt(0).toUpperCase() + sessionView.user.slice(1)
    : "Admin";

  const inspector =
    inspecting && id ? (
      <aside className="inspector" tabIndex={-1} ref={panel} aria-label="Details">
        <LiveInspectorContent
          page={page}
          id={id}
          tab={tab}
          filters={route.filters}
          setTab={setTab}
          range={range}
          onRangeChange={setRange}
          go={go}
          dismiss={dismissInspector}
        />
      </aside>
    ) : null;

  return (
    <ConsoleShell
      page={page}
      go={go}
      activeAlerts={activeAlerts}
      version={identity?.version ?? ""}
      userLabel={userLabel}
      theme={theme}
      themeChoice={themeChoice}
      onThemeChange={(next) => void setTheme(next)}
      compact={compact}
      onCompactChange={setCompact}
      selected={inspecting}
      onOpenFinder={() => setFinder(true)}
      mobileNav={mobileNav}
      onMobileNavChange={setMobileNav}
      manageMode={manageMode}
      onManageModeChange={setManageMode}
      onLogOut={() => guard(() => void signOut())}
      logOutDisabled={signOutPending}
      onSubmitCapture={clearToast}
      inspectorRef={panel}
      toast={toast}
      banners={
        <LiveBanners
          page={page}
          go={go}
          skippedInitialPassword={skippedInitialPassword}
          dismissedHttpWarning={dismissedHttpWarning}
          onDismissHttpWarning={() => setDismissedHttpWarning(true)}
        />
      }
      sessionBanners={<LiveSessionBanners />}
      topExtras={<ConnectionStatusBadge connection={connection} />}
      inspector={inspector}
      overlays={
        <>
          {dialog}
          {finder && <LiveFinder go={go} close={() => setFinder(false)} openAlerts={openAlertsQuery.data} />}
        </>
      }
    >
      <div className="page-heading">
        <h1>{notFound ? "Page not found" : pages[page]}</h1>
        {!notFound && TIME_SCOPED_PAGES.has(page) && <LiveTimePicker range={range} onChange={setRange} />}
      </div>
      <LivePageContent
        route={route}
        range={range}
        onRangeChange={setRange}
        go={go}
        rowLink={rowLink}
        selectRow={selectRow}
        updateRoute={updateRoute}
      />
    </ConsoleShell>
  );
}

function BootstrapErrorFrame({
  title,
  error,
  onRetry,
  onSignOut,
  signOutPending,
}: {
  title: string;
  error: unknown;
  onRetry: () => void;
  onSignOut?: () => void;
  signOutPending?: boolean;
}) {
  return (
    <SignedOutFrame title={title}>
      <p>{errorMessage(error)}</p>
      <IncompleteSignOutBanner />
      {onSignOut && <SignOutFailureBanner />}
      <div className="signed-out-actions">
        <button type="button" className="primary full" onClick={onRetry}>
          Retry
        </button>
        {onSignOut && (
          <button type="button" className="text-link" disabled={signOutPending} onClick={onSignOut}>
            Log out
          </button>
        )}
      </div>
    </SignedOutFrame>
  );
}

function renderBootstrapFrame(ctx: ReturnType<typeof useLiveSession>) {
  const { signedIn, sessionQuery, account, accountQuery, identity, identityQuery, signOut, signOutPending } = ctx;
  if (!signedIn) {
    if (sessionQuery.error) {
      return (
        <BootstrapErrorFrame
          title="Unable to reach Picket Core"
          error={sessionQuery.error}
          onRetry={() => void sessionQuery.refetch()}
        />
      );
    }
    return (
      <SignedOutFrame title="Connecting to Picket">
        <p>Checking your session with Picket Core…</p>
      </SignedOutFrame>
    );
  }
  if (!account) {
    if (accountQuery.isError) {
      return (
        <BootstrapErrorFrame
          title="Unable to load account"
          error={accountQuery.error}
          onRetry={() => void accountQuery.refetch()}
          onSignOut={() => void signOut()}
          signOutPending={signOutPending}
        />
      );
    }
    return (
      <SignedOutFrame title="Connecting to Picket">
        <p>Loading your account…</p>
      </SignedOutFrame>
    );
  }
  if (!identity) {
    if (identityQuery.isError) {
      return (
        <BootstrapErrorFrame
          title="Unable to load Core identity"
          error={identityQuery.error}
          onRetry={() => {
            void identityQuery.refetch();
            void accountQuery.refetch();
          }}
          onSignOut={() => void signOut()}
          signOutPending={signOutPending}
        />
      );
    }
    return (
      <SignedOutFrame title="Connecting to Picket">
        <p>Loading Core identity…</p>
      </SignedOutFrame>
    );
  }
  return null;
}

function resolveWorkspaceTitle(
  sessionState: string,
  bootstrapped: boolean,
  needsFirstRun: boolean,
): string | null {
  if (sessionState !== "ok") {
    return (sessionState === "expired" ? "Session expired" : "Sign in") + " · Picket";
  }
  if (!bootstrapped) return "Picket";
  if (needsFirstRun) return "Set administrator password · Picket";
  return null;
}

function resolveMountedOverlay(
  sessionState: string,
  bootstrapFrame: ReactNode,
  needsFirstRun: boolean,
  onSkipFirstRun: () => void,
) {
  if (sessionState === "expired") return <SignInScreen />;
  if (bootstrapFrame) return bootstrapFrame;
  if (needsFirstRun) return <FirstRunSetup onSkip={onSkipFirstRun} />;
  return null;
}

function LiveWorkspace() {
  const qc = useQueryClient();
  const ctx = useLiveSession();
  const { sessionState, signedIn, sessionView, sessionQuery, account, identity } = ctx;
  const [skippedSessionId, setSkippedSessionId] = useState<string | null>(null);
  const [mountedAccountKey, setMountedAccountKey] = useState<string | null>(null);
  const currentSessionId = sessionView?.id ?? sessionQuery.data?.id ?? null;
  const skippedInitialPassword = skippedSessionId !== null && skippedSessionId === currentSessionId;
  const bootstrapped = signedIn && account !== undefined && identity !== undefined;
  const needsFirstRun = bootstrapped && account.initial_password && !skippedInitialPassword;
  const currentAccountKey = bootstrapped ? `${account.provider}:${account.user}` : null;

  // Keep the shell mounted (hidden + inert) across session expiry so unsaved drafts survive re-sign-in,
  // while unmounting completely on explicit sign-out.
  if (currentAccountKey && !needsFirstRun && mountedAccountKey !== currentAccountKey) {
    setMountedAccountKey(currentAccountKey);
  } else if (sessionState === "signed_out" && mountedAccountKey !== null) {
    setMountedAccountKey(null);
  }

  useEffect(() => {
    if (sessionState === "expired") {
      qc.removeQueries({ type: "inactive" });
    }
  }, [sessionState, qc]);

  const title = resolveWorkspaceTitle(sessionState, bootstrapped, needsFirstRun);
  useEffect(() => {
    if (title) document.title = title;
  }, [title]);

  if (sessionState === "signed_out") {
    return <SignInScreen />;
  }

  const bootstrapFrame = sessionState === "ok" ? renderBootstrapFrame(ctx) : null;
  if (mountedAccountKey !== null) {
    const overlay = resolveMountedOverlay(sessionState, bootstrapFrame, needsFirstRun, () =>
      setSkippedSessionId(currentSessionId),
    );
    const hidden = overlay !== null;
    return (
      <>
        <div hidden={hidden} inert={hidden || undefined}>
          <LiveAuthenticatedShell
            key={mountedAccountKey}
            active={!hidden}
            skippedInitialPassword={skippedInitialPassword}
          />
        </div>
        {overlay}
      </>
    );
  }

  if (sessionState === "expired") {
    return <SignInScreen />;
  }

  if (bootstrapFrame) {
    return bootstrapFrame;
  }

  if (needsFirstRun) {
    return <FirstRunSetup onSkip={() => setSkippedSessionId(currentSessionId)} />;
  }

  return (
    <div hidden={false}>
      <LiveAuthenticatedShell
        key={currentAccountKey ?? "live"}
        active
        skippedInitialPassword={skippedInitialPassword}
      />
    </div>
  );
}

export function LiveApp({ queryClient }: { queryClient?: QueryClient }) {
  return (
    <LiveProvider queryClient={queryClient}>
      <LiveWorkspace />
    </LiveProvider>
  );
}
