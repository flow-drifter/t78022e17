import {
  useCallback,
  useEffect,
  useEffectEvent,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
  type RefObject,
} from "react";
import { flushSync } from "react-dom";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Dialog } from "@base-ui/react/dialog";
import { Menu } from "@base-ui/react/menu";
import { ArrowLeft, KeyRound, MonitorSmartphone, Router, Search, X } from "lucide-react";
import { ApiError, errorMessage, isUnreachable } from "@/api/errors";
import type { ConnectionState } from "@/api/events";
import { useAlertCounts, useAllAlerts, useAttention } from "@/api/queries/alerts";
import { useSecrets, useSettings } from "@/api/queries/core";
import { useEdges, usePendingEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { usePlugins } from "@/api/queries/plugins";
import { useDownloadModules } from "@/api/queries/lists";
import { useLookupModules } from "@/api/queries/lookups";
import {
  useKnownDevices,
  useUnifiBindings,
  useUnifiClients,
  useUnifiDevices,
  useUnifiNetworkPolicies,
  useUnifiNetworks,
} from "@/api/queries/unifi";
import { hrefOf, pageAddress } from "@/lib/address";
import { escapeControl } from "@/lib/text";
import { hasDraft, useDiscardPrompt } from "../../console/drafts";
import { handleFinderInputKey, showFirstResult } from "../../console/finder-input";
import { isComposingKey } from "../../console/keyboard";
import { icons } from "../../console/icons";
import { HeadingActions, HeadingTools, SaveDock, ShellOverlayContext, UnreachableShown, useShellOverlay } from "../../console/overlay-context";
import { AlertIcon, DisabledMark, LinkRow, Note, Panels, Section, Toggle } from "../../console/primitives";
import {
  cleanLiveFilters,
  CREATE_ID,
  PANEL_PAGES,
  currentAddress,
  link,
  livePathOf,
  lowerLabel,
  navigationIndex,
  pages,
  readLiveRoute,
  shouldResetManageMode,
  TIME_SCOPED_PAGES,
  type Go,
  type LinkProps,
  type PanelKind,
  type LiveFilters,
  type LiveRoute,
  type Page,
  type SelectCopy,
  type SelectTab,
  type ViewState,
} from "../../console/routes";
import { ViewContext } from "../../console/view-state";
import { revealSetting } from "../../console/setting-focus";
import { ConsoleShell, overlayBlocksShortcut, SignedOutFrame } from "../../console/shell";
import { LiveAdministration } from "./administration";
import { LiveAlertInspector, LiveAlertsPage } from "./alerts";
import { BackupTransferBanner, hasVisibleBackupBanner, useLiveBackupTransferLifecycle } from "./backup";
import { useBackupTransfer } from "./backup-transfer";
import { LiveBrowserPage } from "./browser";
import { LiveBundleInspector, LiveBundlesPage } from "./bundles";
import { resolveCrossInventoryDevice } from "./client-model";
import { LiveClientInspector, LiveClientsPage } from "./clients";
import { LiveDiagnosticsPage } from "./diagnostics";
import { LiveUnifiInspector, LiveUnifiPage } from "./edges";
import { LiveFeedInspector, LiveFeedsPage } from "./feeds";
import {
  buildFinderResults,
  collectChosenSettingTargets,
  resolveLiveSettingTarget,
  type FinderResult,
  type LiveSettingHit,
} from "./finder-index";
import { LiveIdsPage } from "./ids";
import { Loading, Startup, loadingPanels } from "./loading";
import { InspectorShell } from "./inspector-shell";
import { LiveLookupInspector, LiveLookupsPage } from "./lookups";
import { LiveNetworkInspector, LiveNetworksPage } from "./networks";
import { LiveOverview } from "./overview";
import { keepPanelPlace, readPanelPlace, type PanelPlace } from "./panel-place";
import { LiveProfileInspector, LiveProfilesPage } from "./profiles";
import { CreateRouteContext, type CreateRoutes } from "./create-route";
import { PasswordPanel } from "./password-panel";
import { LivePluginInspector, LivePluginsPage } from "./plugins";
import { LiveProvider, useLiveSession, type Notify } from "./provider";
import { LiveProviderInspector, LiveProvidersPage } from "./providers";
import { LiveProxiesPage, LiveProxyInspector } from "./proxies";
import {
  buildQueryWindowFilters,
  FOLLOW_TICK_MS,
  isFollowRefreshInFlight,
  LiveQueriesPage,
  readLiveQueryWindow,
  snapToSecond,
} from "./queries";
import { LiveQueryInspector } from "./query-inspector";
import { LiveQueueInspector, LiveQueuesPage } from "./queues";
import { LiveBackupPage, LiveLanCaPage } from "./recovery";
import { PageReadNote, ReadErrorNote, UnreachableNote, useCoreUnreachable } from "./read-note";
import { NotFoundPage } from "./resources";
import { SaveWarnings } from "./save-warnings";
import { LiveSecretInspector, LiveSecretsPage } from "./secrets";
import { LiveSettingsPage } from "./settings";
import {
  FirstRunSetup,
  IncompleteSignOutBanner,
  SignInScreen,
  SignOutFailureBanner,
} from "./sign-in";
import { LiveSystemStatus } from "./status";
import { SubdomainsReviewDialog } from "./subdomains-review";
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
import { ShortIdChoice, useShortId } from "./short-id";

function moveFinderFocus(e: ReactKeyboardEvent<HTMLElement>, input: HTMLInputElement | null) {
  if (isComposingKey(e.nativeEvent) || (e.key !== "ArrowUp" && e.key !== "ArrowDown")) return;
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

function LiveFinderRow({
  result,
  go,
  onNarrow,
  onNavigate,
  onKeyDown,
}: Readonly<{
  result: FinderResult;
  go: Go;
  onNarrow: (to: { setting?: LiveSettingHit; page?: Page }) => void;
  onNavigate: () => void;
  onKeyDown: (e: ReactKeyboardEvent<HTMLElement>) => void;
}>) {
  const Icon = icons[result.page];
  if (result.setting || result.all) {
    return (
      <button
        type="button"
        onKeyDown={onKeyDown}
        onClick={() => onNarrow(result.setting ? { setting: result.setting } : { page: result.page })}
      >
        <Icon size={16} />
        <span>{result.name}</span>
        <small>{result.detail}</small>
      </button>
    );
  }
  const linkProps = go.link(result.page, result.id, result.search, result.tab, result.field, result.filters);
  return (
    <a
      className={result.page === "queries" && (result.filters?.qname || result.filters?.source_addr) ? "query-action" : undefined}
      href={linkProps.href}
      onClick={(e) => {
        if (!e.defaultPrevented && e.button === 0 && !e.ctrlKey && !e.metaKey && !e.shiftKey && !e.altKey) {
          onNavigate();
        }
        linkProps.onClick(e);
      }}
      onKeyDown={onKeyDown}
    >
      {result.severity ? (
        <AlertIcon severity={result.severity} state={result.state ?? "open"} size={16} />
      ) : (
        <Icon size={16} />
      )}
      <span>{result.name}</span>
      <small>{result.detail}{result.disabled && <> ·<DisabledMark>{result.disabled}</DisabledMark></>}</small>
    </a>
  );
}

/**
 * Where the focus goes from an opened result: to the panel of its record, else to the page. A setting takes it itself,
 * and the question about a draft that would be lost gives it back to the draft.
 */
function openedResult() {
  if (readLiveRoute().field || hasDraft()) return false;
  const close = document.querySelector<HTMLElement>('.inspector [aria-label="Close details"]');
  // Base UI would go on to the first control of the page.
  if (!close) document.querySelector<HTMLElement>(".workspace")?.focus();
  return close ?? false;
}

function LiveFinder({
  go,
  close,
}: Readonly<{ go: Go; close: () => void }>) {
  const input = useRef<HTMLInputElement>(null);
  const navigating = useRef(false);
  const [term, setTerm] = useState("");
  const [chosen, setChosen] = useState<LiveSettingHit>();
  const [listed, setListed] = useState<Page>();
  const [objectTerm, setObjectTerm] = useState("");
  const trimmed = term.trim();

  const alertsQuery = useAllAlerts();
  const edgesQuery = useEdges();
  const unifiDevicesQuery = useUnifiDevices();
  const unifiClientsQuery = useUnifiClients();
  const settingsQuery = useSettings();
  const profilesQuery = useEntities("profiles");
  const networksQuery = useUnifiNetworks();
  const networkBindingsQuery = useUnifiBindings();
  const networkPoliciesQuery = useUnifiNetworkPolicies();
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
  const pluginsQuery = usePlugins();
  const lookupModulesQuery = useLookupModules();
  const downloadModulesQuery = useDownloadModules();
  const alerts = alertsQuery.data?.items;
  const results = useMemo(
    () =>
      chosen
        ? collectChosenSettingTargets(chosen, objectTerm)
        : buildFinderResults(term, {
            edges: edgesQuery.data,
            unifiDevices: unifiDevicesQuery.data,
            unifiClients: unifiClientsQuery.data,
            settings: settingsQuery.data,
            profiles: profilesQuery.data,
            networks: networksQuery.data,
            networkBindings: networkBindingsQuery.data,
            networkPolicies: networkPoliciesQuery.data,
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
            plugins: pluginsQuery.data?.items,
            lookupModules: lookupModulesQuery.data,
            downloadModules: downloadModulesQuery.data,
          }, listed),
    [
      chosen,
      listed,
      objectTerm,
      term,
      edgesQuery.data,
      unifiDevicesQuery.data,
      unifiClientsQuery.data,
      settingsQuery.data,
      profilesQuery.data,
      networksQuery.data,
      networkBindingsQuery.data,
      networkPoliciesQuery.data,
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
      pluginsQuery.data,
      lookupModulesQuery.data,
      downloadModulesQuery.data,
    ],
  );

  /** Without a target it goes back to the whole search. */
  function narrow({ setting, page }: { setting?: LiveSettingHit; page?: Page } = {}) {
    setChosen(setting);
    setListed(page);
    setObjectTerm("");
    input.current?.focus();
    const list = input.current?.parentElement?.nextElementSibling;
    if (list) list.scrollTop = 0;
  }

  const searching =
    !chosen &&
    trimmed.length > 0 &&
    (unifiClientsQuery.isPending || unifiDevicesQuery.isPending);

  const scope = chosen?.page ?? listed;
  let emptyMessage = "No matching pages or live items.";
  if (searching) emptyMessage = "Searching…";
  else if (scope) emptyMessage = "No matching records.";

  const active = useShellOverlay();

  return (
    <Dialog.Root open={active} onOpenChange={(open) => !open && close()}>
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup
          className="finder popup"
          initialFocus={input}
          finalFocus={() => active && (!navigating.current || openedResult())}
        >
          <Dialog.Title className="sr">Search Picket</Dialog.Title>
          <div className="find-input">
            {scope ? (
              <button type="button" className="icon" aria-label="Back to search" onClick={() => narrow()}>
                <ArrowLeft size={18} />
              </button>
            ) : (
              <Search size={19} />
            )}
            <input
              ref={input}
              aria-label="Search everywhere"
              placeholder={
                scope
                  ? "Search " + lowerLabel(pages[scope])
                  : "Search pages, settings, clients, UniFi devices, alerts, feeds and resources"
              }
              value={chosen ? objectTerm : term}
              onChange={(e) => {
                (chosen ? setObjectTerm : setTerm)(e.target.value);
                showFirstResult(e.currentTarget);
              }}
              onKeyDown={handleFinderInputKey}
            />
            <Dialog.Close className="icon" aria-label="Close search">
              <X />
            </Dialog.Close>
          </div>
          <div className="matches">
            {chosen && (
              <div className="setting-context">
                {chosen.name} · {pages[chosen.page]}
              </div>
            )}
            {listed && <div className="setting-context">{pages[listed]}</div>}
            {results.length === 0 && <p>{emptyMessage}</p>}
            {results.map((r) => (
              <LiveFinderRow
                key={
                  r.setting
                    ? `setting:${r.page}:${r.name}`
                    : `${r.page}:${r.id ?? ""}:${r.tab ?? ""}:${r.field ?? ""}:${r.search ?? ""}:${r.filters?.qname ?? ""}:${r.name}`
                }
                result={r}
                go={go}
                onNarrow={narrow}
                onNavigate={() => {
                  navigating.current = true;
                }}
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
  const { datasetReplaced } = useLiveSession();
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
      <SaveWarnings />
    </div>
  );
}

function LiveBanners({
  page,
  go,
  onChangePassword,
  skippedInitialPassword,
  dismissedHttpWarning,
  onDismissHttpWarning,
  unreachable,
}: Readonly<{
  page: Page;
  go: Go;
  onChangePassword: (from: HTMLButtonElement) => void;
  skippedInitialPassword: boolean;
  dismissedHttpWarning: boolean;
  onDismissHttpWarning: () => void;
  unreachable: boolean;
}>) {
  const {
    account,
    accountQuery,
    identity,
    themeError,
    clearThemeError,
    compactRowsError,
    clearCompactRowsError,
    coreUpdated,
  } = useLiveSession();
  const backupTransfer = useBackupTransfer();

  const accountError = unreachable && isUnreachable(accountQuery.error) ? null : accountQuery.error;
  const plainHttp = !dismissedHttpWarning && Boolean(identity?.plain_http);
  const showInitialReminder = Boolean(account?.initial_password && skippedInitialPassword);
  const showBackupBanner = hasVisibleBackupBanner(page, backupTransfer);
  const hasBanners =
    unreachable ||
    plainHttp ||
    Boolean(coreUpdated) ||
    showInitialReminder ||
    showBackupBanner ||
    Boolean(themeError) ||
    Boolean(compactRowsError) ||
    Boolean(accountError);

  if (!hasBanners) return null;

  return (
    <div className="live-banners">
      {unreachable && (
        <div role="alert">
          <UnreachableNote>
            Check the network or whether picket-core is running. This page may be out of date.
          </UnreachableNote>
        </div>
      )}
      <BackupTransferBanner page={page} go={go} />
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
            <button type="button" className="text-link" onClick={(e) => onChangePassword(e.currentTarget)}>
              Change password
            </button>
          }
        >
          <p>Replace the setup password so Core removes its initial-password file.</p>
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
      {compactRowsError && (
        <div role="alert">
          <Note
            severity="warning"
            title="Compact rows preference not saved"
            action={
              <button type="button" className="text-link" onClick={clearCompactRowsError}>
                Dismiss
              </button>
            }
          >
            <p>{compactRowsError}</p>
          </Note>
        </div>
      )}
      {accountError && (
        <div role="alert">
          <ReadErrorNote
            title="Account preferences unavailable"
            error={accountError}
            onRetry={() => void accountQuery.refetch()}
          />
        </div>
      )}
    </div>
  );
}

function LiveDeviceResolver({
  deviceId,
  edgeFilter,
  range,
  go,
  onReplaceTarget,
}: Readonly<{
  deviceId: string;
  edgeFilter?: string;
  range: TimeSpan;
  go: Go;
  onReplaceTarget: (page: "clients" | "unifi", id: string, nextRange?: TimeSpan) => void;
}>) {
  const knownQuery = useKnownDevices();
  const edgesQuery = useEdges();

  const resolution = useMemo(
    () =>
      knownQuery.data
        ? resolveCrossInventoryDevice(deviceId, edgeFilter, knownQuery.data, edgesQuery.data)
        : null,
    [deviceId, edgeFilter, knownQuery.data, edgesQuery.data],
  );

  const uniqueTarget = resolution?.kind === "unique" ? resolution.target : null;
  const readyToRedirect = Boolean(uniqueTarget && (!uniqueTarget.known.unifi_device || edgesQuery.data !== undefined));

  useEffect(() => {
    if (!readyToRedirect || !uniqueTarget) return;
    onReplaceTarget(uniqueTarget.destination.page, uniqueTarget.destination.id, range);
  }, [readyToRedirect, uniqueTarget, onReplaceTarget, range]);

  if (knownQuery.error) {
    return (
      <PageReadNote query={knownQuery} title="Could not resolve device link" />
    );
  }

  if (knownQuery.isPending || !resolution || readyToRedirect) {
    return <Loading layout="list">Resolving device…</Loading>;
  }

  if (resolution.kind === "ambiguous") {
    return (
      <div className="log-gap">
        <Note severity="warning" title="Multiple gateways list this device ID">
          <p>
            Identifier <code>{escapeControl(deviceId)}</code> matches devices on more than one gateway. Choose the
            gateway you want to inspect.
          </p>
        </Note>
        <Section title="Matching devices">
          {resolution.candidates.map((c) => (
            <LinkRow
              key={`${c.known.edge}:${c.known.id}:${c.known.mac}`}
              go={go}
              page={c.destination.page}
              id={c.destination.id}
              label={c.destination.label}
              meta={`${c.destination.meta} · ${c.edgeLabel} · ${escapeControl(c.known.mac)}`}
              icon={c.destination.page === "clients" ? <MonitorSmartphone size={16} /> : <Router size={16} />}
            />
          ))}
        </Section>
      </div>
    );
  }

  return (
    <div className="log-gap">
      <Note severity="warning" title="Device not found">
        <p>
          Picket doesn&apos;t list a device <code>{escapeControl(deviceId)}</code>
          {edgeFilter ? ` on gateway ${escapeControl(edgeFilter)}` : ""}.
        </p>
      </Note>
      <Section title="Browse inventories">
        <LinkRow
          go={go}
          page="clients"
          label="Open Client Devices"
          meta="Clients"
          icon={<MonitorSmartphone size={16} />}
        />
        <LinkRow
          go={go}
          page="unifi"
          label="Open UniFi Devices"
          meta="Gateways and equipment"
          icon={<Router size={16} />}
        />
      </Section>
    </div>
  );
}

function LiveInspectorContent({
  page,
  id,
  tab,
  copy,
  filters,
  setTab,
  selectCopy,
  range,
  onRangeChange,
  go,
  dismiss,
}: Readonly<{
  page: Page;
  id: string;
  tab: string;
  copy?: string | null;
  filters?: LiveFilters;
  setTab: SelectTab;
  selectCopy: SelectCopy;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  dismiss: () => void;
}>) {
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
      return (
        <LiveAlertInspector
          key={id}
          alertId={id}
          tab={tab}
          selectedCopy={copy}
          selectCopy={selectCopy}
          setTab={setTab}
          go={go}
          dismiss={dismiss}
        />
      );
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
    case "plugins":
      return (
        <LivePluginInspector
          key={id}
          module={id}
          tab={tab}
          setTab={setTab}
          go={go}
          dismiss={dismiss}
          range={range}
          onRangeChange={onRangeChange}
        />
      );
    default:
      return (
        <LiveLookupInspector
          key={id}
          providerId={id}
          tab={tab}
          setTab={setTab}
          go={go}
          dismiss={dismiss}
          range={range}
          onRangeChange={onRangeChange}
        />
      );
  }
}

function LivePageContent({
  route,
  range,
  queriesFallbackSpan,
  queriesFollowing,
  onPauseQueriesFollow,
  onRangeChange,
  onPendingRootChange,
  go,
  rowLink,
  updateRoute,
  replaceDeviceTarget,
  onChangePassword,
}: Readonly<{
  route: LiveRoute;
  range: TimeSpan;
  queriesFallbackSpan: TimeSpan;
  queriesFollowing: boolean;
  onPauseQueriesFollow: () => void;
  onRangeChange: (next: TimeSpan) => void;
  onPendingRootChange: (pending: boolean) => void;
  go: Go;
  rowLink: (targetPage: Page) => (rowId: string) => LinkProps;
  updateRoute: (patch: { search?: string; filters?: LiveFilters }, replace?: boolean) => void;
  replaceDeviceTarget: (page: "clients" | "unifi", id: string, nextRange?: TimeSpan) => void;
  onChangePassword: (from: HTMLButtonElement) => void;
}>) {
  const { page, id, deviceResolveId, field, search, filters, notFound } = route;
  if (notFound) return <NotFoundPage path={notFound} go={go} />;
  if (deviceResolveId) {
    return (
      <LiveDeviceResolver
        deviceId={deviceResolveId}
        edgeFilter={filters?.edge}
        range={range}
        go={go}
        onReplaceTarget={replaceDeviceTarget}
      />
    );
  }
  switch (page) {
    case "overview":
      return <LiveOverview go={go} range={range} onRangeChange={onRangeChange} />;
    case "health":
      return <LiveSystemStatus range={range} onRangeChange={onRangeChange} go={go} />;
    case "admin":
      return <LiveAdministration go={go} onChangePassword={onChangePassword} />;
    case "settings":
      return <LiveSettingsPage section={id} field={field} go={go} />;
    case "ca":
      return <LiveLanCaPage go={go} onPendingRootChange={onPendingRootChange} />;
    case "backup":
      return <LiveBackupPage />;
    case "queries":
      return (
        <LiveQueriesPage
          selectedId={id}
          search={search}
          filters={filters}
          fallbackSpan={queriesFallbackSpan}
          following={queriesFollowing}
          onPauseFollow={onPauseQueriesFollow}
          onRouteChange={updateRoute}
          rowLink={rowLink("queries")}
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
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "networks":
      return (
        <LiveNetworksPage
          selectedId={id}
          rowLink={rowLink("networks")}
          filters={filters}
          onRouteChange={updateRoute}
        />
      );
    case "clients":
      return (
        <LiveClientsPage
          selectedId={id}
          rowLink={rowLink("clients")}
          search={search}
          filters={filters}
          onRouteChange={updateRoute}
          range={range}
          onRangeChange={onRangeChange}
        />
      );
    case "profiles":
      return (
        <LiveProfilesPage
          selectedId={id}
          rowLink={rowLink("profiles")}
          range={range}
          onRangeChange={onRangeChange}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "bundles":
      return (
        <LiveBundlesPage
          selectedId={id}
          rowLink={rowLink("bundles")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "feeds":
      return (
        <LiveFeedsPage
          selectedId={id}
          rowLink={rowLink("feeds")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "providers":
      return (
        <LiveProvidersPage
          selectedId={id}
          rowLink={rowLink("providers")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "upstreams":
      return (
        <LiveUpstreamsPage
          selectedId={id}
          rowLink={rowLink("upstreams")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "groups":
      return (
        <LiveUpstreamGroupsPage
          selectedId={id}
          rowLink={rowLink("groups")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "zones":
      return (
        <LiveForwardZonesPage
          selectedId={id}
          rowLink={rowLink("zones")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "proxies":
      return (
        <LiveProxiesPage
          selectedId={id}
          rowLink={rowLink("proxies")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "lookups":
      return (
        <LiveLookupsPage
          selectedId={id}
          rowLink={rowLink("lookups")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "secrets":
      return (
        <LiveSecretsPage
          selectedId={id}
          rowLink={rowLink("secrets")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "stores":
      return (
        <LiveTrustStoresPage
          selectedId={id}
          rowLink={rowLink("stores")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "queues":
      return (
        <LiveQueuesPage
          selectedId={id}
          rowLink={rowLink("queues")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
    case "plugins":
      return (
        <LivePluginsPage
          selectedId={id}
          rowLink={rowLink("plugins")}
          filters={filters}
          onRouteChange={updateRoute}
          go={go}
        />
      );
  }
}

function destination(
  [nextPage, nextId, nextSearch = "", nextTab, nextField, nextFilters]: Parameters<Go>,
  range?: TimeSpan,
): LiveRoute {
  let filters = cleanLiveFilters(nextFilters);
  const suppliesRange = Boolean(filters?.from || filters?.to || filters?.window);
  if (nextPage === "queries" && !nextId && !suppliesRange && range) {
    filters =
      range.hours !== undefined
        ? cleanLiveFilters({ ...filters, window: `${range.hours}h` })
        : buildQueryWindowFilters(filters, range);
  }
  return {
    page: nextPage,
    id: nextId,
    search: nextSearch,
    tab: nextTab,
    ...(nextField ? { field: nextField } : {}),
    filters,
    ...(TIME_SCOPED_PAGES.has(nextPage) && range ? { range } : {}),
  };
}

function freshCarriedRange(range: TimeSpan | undefined): TimeSpan | undefined {
  if (!range) return undefined;
  return range.hours !== undefined ? presetRange(range.hours, Date.now()) : range;
}

function leavesLiveEditor(current: LiveRoute, next: LiveRoute): boolean {
  if (current.page !== next.page || (current.page !== "settings" && current.id !== next.id)) return true;
  // The form for a copy and the record's settings each have a draft of their own.
  return (current.tab === "Duplicate") !== (next.tab === "Duplicate");
}

/** The first control of a list: what adds a record, a search or a filter. */
const LIST_START = ".workspace :is(.heading-actions, .heading-tools, .log-tools) :is(a, button, input)";

function selectedRowLink() {
  return document.querySelector<HTMLAnchorElement>(".workspace tr[aria-selected=true] a.row-link");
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
  if (e.defaultPrevented || isComposingKey(e) || !(e.target instanceof Element)) return;
  if (overlayBlocksShortcut(e.target)) return;
  const typing = Boolean(e.target.closest("input,textarea,select,[contenteditable]"));
  if (isFinderShortcutKey(e, typing)) {
    e.preventDefault();
    onOpenFinder();
    return;
  }
  if (!inspecting) return;
  if (e.key === "Escape") {
    onDismissInspector();
    return;
  }
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
  if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || hasDraft()) return;
  // Leave arrows in tabs, editors, pickers and other controls to their owners. A click on a row leaves the focus on
  // its link or the page.
  if (!e.target.matches('body, .workspace, tr[aria-selected=true] .row-link, .inspector, .inspector [aria-label="Close details"]')) return;
  const selected = selectedRowLink()?.closest("tr");
  const adjacent = e.key === "ArrowDown" ? selected?.nextElementSibling : selected?.previousElementSibling;
  const link = adjacent?.querySelector<HTMLAnchorElement>("a.row-link");
  if (link) {
    e.preventDefault();
    link.click();
  }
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

type ListEntry = { index: number; path: string };

function inspectorListEntry(): ListEntry | undefined {
  return (history.state as { picketList?: ListEntry } | null)?.picketList;
}

type QueryWindow = Pick<LiveFilters, "window" | "from" | "to">;

/** The exact times of a preset on Queries, which its address leaves out. Back and a reload read the same list again. */
function pinnedWindow({ page, filters }: LiveRoute): QueryWindow | undefined {
  if (page !== "queries" || !filters?.window || !filters.from || !filters.to) return undefined;
  return { window: filters.window, from: filters.from, to: filters.to };
}

/** Puts today's address in the place of one of 1.0.5. */
function replaceOldAddress() {
  const shown = pageAddress();
  const { pathname, search } = currentAddress(shown);
  if (pathname === shown.pathname && search === shown.search) return;
  history.replaceState(history.state, "", hrefOf(pathname + search + shown.hash));
}

/** The route of the address, with what its history entry keeps beside it. */
function currentRoute(): LiveRoute {
  replaceOldAddress();
  const kept = history.state as { picketWindow?: QueryWindow; picketId?: string } | null;
  const read = readLiveRoute();
  // The address leaves out the gateway of a client, device or network.
  const named = kept?.picketId ? { ...read, id: kept.picketId } : read;
  const route = livePathOf(named) === livePathOf(read) ? named : read;
  const pinned = kept?.picketWindow;
  if (route.page !== "queries" || !pinned || route.filters?.from || route.filters?.to) return route;
  if ((route.filters?.window ?? `${DEFAULT_PRESET_HOURS}h`) !== pinned.window) return route;
  return { ...route, filters: { ...route.filters, ...pinned } };
}

function syncHistoryUrl(current: LiveRoute, next: LiveRoute, replace: boolean) {
  const nextPath = livePathOf(next);
  const shown = pageAddress();
  const curPath = shown.pathname + shown.search;
  const picketWindow = pinnedWindow(next);
  if (nextPath === curPath) {
    history.replaceState({ ...(history.state as object | null), picketId: next.id, ...(picketWindow && { picketWindow }) }, "");
    return;
  }
  // Keep the opening list across tabs and row switches. Back can still revisit
  // clicked rows, while Close returns directly to the list that opened them.
  let list: ListEntry | undefined;
  if (current.page === next.page && next.id) {
    if (current.id) list = inspectorListEntry();
    else if (!replace && !current.deviceResolveId && !current.notFound) {
      list = { index: liveHistoryIndex, path: livePathOf(current) };
    }
  }
  if (!replace) liveHistoryIndex++;
  const state = { picketIndex: liveHistoryIndex, ...(next.id && { picketId: next.id }), ...(list && { picketList: list }), ...(picketWindow && { picketWindow }) };
  history[replace ? "replaceState" : "pushState"](state, "", hrefOf(nextPath));
}

const LEAVE_PENDING_ROOT_CONFIRM =
  "Leave without confirming you saved the replacement LAN CA root? Devices need the new root to trust certificates, and under managed HTTPS this browser may not reconnect until you trust it.";

function handleLivePopState(
  event: PopStateEvent,
  current: LiveRoute,
  hasPendingRoot: () => boolean,
  approvedClose: ListEntry | undefined,
  onCommit: (next: LiveRoute) => void,
) {
  const previousIndex = navigationIndex(event.state);
  const nextIndex = previousIndex ?? liveHistoryIndex + 1;
  if (nextIndex === liveHistoryIndex) return;
  if (previousIndex === undefined) history.replaceState({ picketIndex: nextIndex }, "");
  const next = currentRoute();
  const blocksRoot = current.page === "ca" && next.page !== "ca" && hasPendingRoot() && !window.confirm(LEAVE_PENDING_ROOT_CONFIRM);
  const discarded = approvedClose?.index === nextIndex && approvedClose.path === livePathOf(next);
  const blocksDraft = !blocksRoot && !discarded && leavesLiveEditor(current, next) && hasDraft() &&
    !window.confirm("Discard unsaved changes?");
  if (blocksRoot || blocksDraft) {
    history.go(liveHistoryIndex - nextIndex);
    return;
  }
  liveHistoryIndex = nextIndex;
  onCommit(next);
}

const PRESET_REFRESH_MS = 30_000;
/**
 * How long such a window keeps moving in a hidden tab: long enough for going back and forth between
 * two tabs, and then a forgotten one stops reading.
 */
const HIDDEN_REFRESH_MS = 5 * 60_000;

function sameQueryWindow(a: LiveFilters | undefined, b: LiveFilters | undefined): boolean {
  return (["window", "from", "to", "parentFrom", "parentTo"] as const).every((key) => a?.[key] === b?.[key]);
}

function useLiveRouter(
  active: boolean,
  unreachable: boolean,
  guard: (fn: () => void, nextPage?: Page) => void,
  hasPendingRoot: () => boolean,
  onClearDiscard: () => void,
  onClearManageMode: () => void,
  onCloseMenus: () => void,
) {
  const qc = useQueryClient();
  const [route, setRoute] = useState<LiveRoute>(() => currentRoute());
  const [revealSeq, setRevealSeq] = useState(() => (route.field ? 1 : 0));
  const latestRouteRef = useRef(route);
  const approvedClose = useRef<ListEntry | undefined>(undefined);
  const focusRow = useRef<HTMLElement | null>(null);
  const focusInspector = useRef(false);
  /** Where the next record opens in the panel, until the user moves there. */
  const nextPlace = useRef<{ place: PanelPlace; page: Page; id?: string; tab?: string } | undefined>(undefined);
  const [queriesFallbackSpan, setQueriesFallbackSpan] = useState<TimeSpan>(() =>
    presetRange(DEFAULT_PRESET_HOURS, snapToSecond(Date.now())),
  );
  const [activeRange, setActiveRange] = useState<TimeSpan>(() => {
    if (route.range) return route.range;
    if (route.page === "queries") {
      const win = readLiveQueryWindow(route.filters, queriesFallbackSpan);
      if (win.validBounds && (win.hasExplicitBounds || route.filters?.window !== undefined)) {
        return win.activeSpan;
      }
    }
    return presetRange(DEFAULT_PRESET_HOURS);
  });
  const [queriesFollow, setQueriesFollow] = useState(false);
  const [prevActive, setPrevActive] = useState(active);
  if (active !== prevActive) {
    setPrevActive(active);
    if (!active && queriesFollow) setQueriesFollow(false);
  }
  const range = route.range ?? activeRange;
  const { page, id, search, filters, notFound } = route;
  const queryWindow = useMemo(
    () => (page === "queries" ? readLiveQueryWindow(filters, queriesFallbackSpan) : null),
    [page, filters, queriesFallbackSpan],
  );
  const queriesFollowing =
    queriesFollow && active && page === "queries" && !notFound && !id && !(queryWindow?.zoomed ?? false);

  // A record or form that was left and opened again is another one, though its address is the same.
  const form = id === CREATE_ID || route.tab === "Duplicate" ? (route.tab ?? "New") : undefined;
  const [opened, setOpened] = useState({ page, id, form });
  if (opened.page !== page || opened.id !== id || opened.form !== form) setOpened({ page, id, form });
  const latestOpened = useRef(opened);
  useLayoutEffect(() => {
    latestOpened.current = opened;
  }, [opened]);

  useLayoutEffect(() => {
    latestRouteRef.current = route;
    if (focusInspector.current) {
      focusInspector.current = false;
      document.querySelector<HTMLElement>('.inspector [aria-label="Close details"]')?.focus({ preventScroll: true });
    }
    if (!route.id && focusRow.current) {
      focusRow.current.focus();
      focusRow.current = null;
    }
    const next = nextPlace.current;
    if (next?.page === route.page && next.id === route.id && next.tab === route.tab) {
      return keepPanelPlace(next.place, () => {
        nextPlace.current = undefined;
      });
    }
    nextPlace.current = undefined;
  }, [route]);

  useLayoutEffect(() => {
    const index = navigationIndex(history.state);
    liveHistoryIndex = index ?? 0;
    if (index === undefined) history.replaceState({ picketIndex: liveHistoryIndex }, "");
  }, []);

  // Advance relative preset windows ("Last N hours") periodically so live views do not freeze at initial load time,
  // but not while Core can't be reached: the page keeps the window it could read.
  const presetHours = range.hours;
  const windowOverdue = useEffectEvent(() => Date.now() - range.to >= PRESET_REFRESH_MS);
  useEffect(() => {
    if (!active || unreachable || presetHours === undefined) return;
    const move = () => {
      const next = presetRange(presetHours, Date.now());
      setActiveRange(next);
      setRoute((cur) => (cur.range?.hours === presetHours ? { ...cur, range: next } : cur));
    };
    let timer: number | undefined = window.setInterval(move, PRESET_REFRESH_MS);
    let pause: number | undefined;
    // After a new sign-in or an outage the page is still there, with the window it had.
    if (windowOverdue()) move();
    const onVisibility = () => {
      window.clearTimeout(pause);
      if (document.hidden) {
        pause = window.setTimeout(() => {
          window.clearInterval(timer);
          timer = undefined;
        }, HIDDEN_REFRESH_MS);
        return;
      }
      // A browser may also hold back a hidden tab's timers itself: then the window is overdue too.
      if (timer !== undefined && !windowOverdue()) return;
      window.clearInterval(timer);
      timer = window.setInterval(move, PRESET_REFRESH_MS);
      // At once: the queries read again on return as well, and must do so for the new window only.
      flushSync(move);
    };
    if (document.hidden) onVisibility();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      window.clearTimeout(pause);
      window.clearInterval(timer);
    };
  }, [active, unreachable, presetHours]);

  const syncRangeForRoute = useCallback((cur: LiveRoute, next: LiveRoute, nextFallback: TimeSpan) => {
    if (next.page === "queries") {
      // Opening a row or changing another filter chooses no time range. Reading the window again then would turn
      // a preset whose pinned end is over a minute old into a fixed range on every other page.
      if (cur.page === "queries" && sameQueryWindow(cur.filters, next.filters)) return;
      const win = readLiveQueryWindow(next.filters, nextFallback);
      if (win.validBounds) setActiveRange(win.activeSpan);
      return;
    }
    if (next.range) {
      setActiveRange(next.range);
    } else if (!next.notFound && TIME_SCOPED_PAGES.has(next.page)) {
      setActiveRange((cur) => (cur.hours === DEFAULT_PRESET_HOURS ? cur : presetRange(DEFAULT_PRESET_HOURS)));
    }
  }, []);

  const applyCommittedRoute = useCallback(
    (cur: LiveRoute, next: LiveRoute, replace = false, reveal = false) => {
      latestRouteRef.current = next;
      if (shouldResetManageMode(cur.page, next.page)) onClearManageMode();
      let nextFallback = queriesFallbackSpan;
      if (
        next.page === "queries" &&
        next.filters?.from === undefined &&
        next.filters?.to === undefined
      ) {
        nextFallback = presetRange(DEFAULT_PRESET_HOURS, snapToSecond(Date.now()));
        setQueriesFallbackSpan(nextFallback);
      }
      if (
        next.page !== "queries" ||
        Boolean(next.id) ||
        Boolean(next.notFound) ||
        readLiveQueryWindow(next.filters, nextFallback).zoomed
      ) {
        setQueriesFollow(false);
      }
      syncRangeForRoute(cur, next, nextFallback);
      setRoute(next);
      if (reveal && next.field) setRevealSeq((n) => n + 1);
      syncHistoryUrl(cur, next, replace);
    },
    [onClearManageMode, queriesFallbackSpan, syncRangeForRoute],
  );

  // An address opened with a UniFi ID alone gets its gateway here. The address itself stays short.
  const shortId = useShortId(route.page, route.id);
  const target = shortId.matches.length === 1 ? shortId.matches[0] : undefined;
  useEffect(() => {
    const current = latestRouteRef.current;
    if (!target || current.id === target.id) return;
    const next = { ...current, page: target.page, id: target.id };
    applyCommittedRoute(current, target.page === current.page ? next : { ...next, tab: undefined }, true, false);
  }, [target, applyCommittedRoute]);

  function commitRoute(next: LiveRoute, replace = false, reveal = false) {
    applyCommittedRoute(route, next, replace, reveal);
  }

  // Advance [from, to) via replaceState every 3s while Follow is active on live Queries,
  // skipping ticks while the previous refresh or manual Retry is in flight or paused offline.
  useEffect(() => {
    if (!queriesFollowing) return;
    const timer = window.setInterval(() => {
      const cur = latestRouteRef.current;
      if (cur.page !== "queries" || cur.id || cur.notFound) return;
      if (isFollowRefreshInFlight(qc)) return;
      const win = readLiveQueryWindow(cur.filters, queriesFallbackSpan);
      const hours = win.period.hours ?? win.presetHours ?? DEFAULT_PRESET_HOURS;
      const nextSpan = presetRange(hours, snapToSecond(Date.now()));
      const nextFilters = buildQueryWindowFilters(cur.filters, nextSpan);
      applyCommittedRoute(cur, { ...cur, filters: nextFilters }, true, false);
    }, FOLLOW_TICK_MS);
    return () => window.clearInterval(timer);
  }, [queriesFollowing, queriesFallbackSpan, applyCommittedRoute, qc]);

  function guardRoute(next: LiveRoute, proceed: () => void) {
    if (leavesLiveEditor(route, next)) guard(proceed, next.page);
    else proceed();
  }

  function navigate(next: LiveRoute, replace = false, reveal = false) {
    guardRoute(next, () => commitRoute(next, replace, reveal));
  }

  const updateRoute = useCallback(
    (patch: { search?: string; filters?: LiveFilters }, replace = true) => {
      applyCommittedRoute(route, { ...route, ...patch }, replace, false);
    },
    [route, applyCommittedRoute],
  );

  // One event can change two values, before the page is drawn with the first.
  const changeView = useCallback(
    (patch: ViewState) => {
      const cur = latestRouteRef.current;
      applyCommittedRoute(cur, { ...cur, view: { ...cur.view, ...patch } }, true);
    },
    [applyCommittedRoute],
  );
  const viewRoute = useMemo(() => ({ view: route.view, change: changeView }), [route.view, changeView]);

  const replaceDeviceTarget = useCallback(
    (targetPage: "clients" | "unifi", targetId: string, nextRange?: TimeSpan) => {
      const carried = nextRange && nextRange.hours !== DEFAULT_PRESET_HOURS ? nextRange : undefined;
      applyCommittedRoute(
        latestRouteRef.current,
        {
          page: targetPage,
          id: targetId,
          search: "",
          ...(carried ? { range: carried } : {}),
        },
        true,
        false,
      );
    },
    [applyCommittedRoute],
  );

  const pauseQueriesFollow = useCallback(() => setQueriesFollow(false), []);

  const setQueriesFollowEnabled = useCallback(
    (on: boolean) => {
      if (!on) {
        setQueriesFollow(false);
        return;
      }
      const win = readLiveQueryWindow(route.filters, queriesFallbackSpan);
      const hours = win.period.hours ?? win.presetHours ?? DEFAULT_PRESET_HOURS;
      const nextSpan = presetRange(hours, snapToSecond(Date.now()));
      const nextFilters = buildQueryWindowFilters(route.filters, nextSpan);
      const preserveInHistory =
        Boolean(route.id) || (win.validBounds && (win.zoomed || win.activeSpan.hours === undefined));
      applyCommittedRoute(
        route,
        { ...route, id: undefined, tab: undefined, filters: nextFilters },
        !preserveInHistory,
        false,
      );
      setQueriesFollow(true);
    },
    [route, queriesFallbackSpan, applyCommittedRoute],
  );

  const setQueriesRange = useCallback(
    (nextRange: TimeSpan) => {
      setQueriesFollow(false);
      const nextFilters = buildQueryWindowFilters(route.filters, nextRange);
      applyCommittedRoute(route, { ...route, filters: nextFilters }, false, false);
    },
    [route, applyCommittedRoute],
  );

  const carriedRange = range.hours === DEFAULT_PRESET_HOURS ? undefined : range;

  /** The form for a new record keeps its list's search and filters, for when it is cancelled. */
  const overList = (next: LiveRoute): LiveRoute =>
    next.page === page && next.id === CREATE_ID ? { ...next, search, filters } : next;
  const go: Go = Object.assign(
    (...args: Parameters<Go>) => {
      // A slow save ends when something else may be open. Its message still says that it is done.
      if (latestOpened.current !== opened) return;
      const next = overList(destination(args, freshCarriedRange(carriedRange)));
      // A new record takes the place of its form, which Back would only open empty.
      const created = (id === CREATE_ID || route.tab === "Duplicate") && next.page === page && Boolean(next.id);
      navigate(next, created, Boolean(next.field));
      onCloseMenus();
    },
    {
      link: (...args: Parameters<Go>) => {
        const preview = overList(destination(args, carriedRange));
        return link(livePathOf(preview), () => {
          const next = overList(destination(args, freshCarriedRange(carriedRange)));
          navigate(next, false, Boolean(next.field));
          onCloseMenus();
        });
      },
      // A slow deletion ends when another page may be open.
      list: () => {
        const { page: openPage, id: openId } = latestRouteRef.current;
        if (openPage === page && openId === id) closeInspector(true);
      },
    },
  );

  const tabRoute = (nextTab: string, view?: ViewState): LiveRoute => ({
    ...route,
    field: undefined,
    copy: undefined,
    tab: nextTab === "Overview" ? undefined : nextTab,
    view: view ? { ...route.view, ...view } : route.view,
  });
  const setTab: SelectTab = Object.assign(
    // Back closes the form for a copy.
    (nextTab: string, view?: ViewState) => navigate(tabRoute(nextTab, view), nextTab !== "Duplicate"),
    {
      link: (nextTab: string, view?: ViewState) => {
        const next = tabRoute(nextTab, view);
        return link(livePathOf(next), () => navigate(next, true));
      },
    },
  );

  const selectCopy: SelectCopy = Object.assign(
    (recordId: string | null, replace = false) =>
      navigate(
        {
          ...route,
          field: undefined,
          tab: "Recorded evidence",
          copy: recordId,
        },
        replace,
      ),
    {
      link: (recordId: string | null) => {
        const next: LiveRoute = {
          ...route,
          field: undefined,
          tab: "Recorded evidence",
          copy: recordId ?? undefined,
        };
        return link(livePathOf(next), () => navigate(next, false));
      },
    },
  );

  function setRange(nextRange: TimeSpan) {
    setActiveRange(nextRange);
    commitRoute({ ...route, range: nextRange }, true);
  }

  const createRoutes: CreateRoutes = {
    kind: id === CREATE_ID ? ((route.tab as PanelKind | undefined) ?? "New") : undefined,
    link: (kind) => {
      const next: LiveRoute = { page, id: CREATE_ID, tab: kind === "New" ? undefined : kind, search, filters, range: route.range };
      return link(livePathOf(next), () => navigate(next));
    },
    // The panel asked about its draft already. What it created may be open by now.
    close: () => {
      if (latestOpened.current === opened && readLiveRoute().id === CREATE_ID) returnToList(false);
    },
  };

  function returnToList(deleted: boolean) {
    // After a slow deletion the list can have another search than when it began.
    const current = latestRouteRef.current;
    const list = { page: current.page, search: current.search, filters: current.filters, range: current.range };
    const entry = inspectorListEntry();
    if (!deleted && entry && entry.index < liveHistoryIndex && entry.path === livePathOf(list)) {
      // The discard dialog already guarded this particular traversal.
      if (approvedClose.current) return;
      approvedClose.current = entry;
      history.go(entry.index - liveHistoryIndex);
    } else {
      // Direct links, deleted records and changed filters have no equivalent list to return to.
      applyCommittedRoute(current, list, true);
    }
  }

  function closeInspector(deleted: boolean) {
    guard(() => {
      focusRow.current = selectedRowLink() ?? document.querySelector<HTMLElement>(LIST_START);
      returnToList(deleted);
    }, page);
  }

  /** Another row opens on the same tab and at the same place, to look at one thing across several items. */
  const comparesWith = (targetPage: Page) => targetPage === page && Boolean(id) && id !== CREATE_ID && route.tab !== "Duplicate";

  const rowRoute = (targetPage: Page, rowId: string): LiveRoute => ({
    page: targetPage,
    id: rowId,
    tab: comparesWith(targetPage) ? route.tab : undefined,
    view: targetPage === page && rowId === id ? route.view : undefined,
    search,
    filters: targetPage === page ? filters : undefined,
    ...(TIME_SCOPED_PAGES.has(targetPage) && route.range ? { range: route.range } : {}),
  });

  const rowLink = (targetPage: Page) => (rowId: string) => {
    const next = rowRoute(targetPage, rowId);
    return link(livePathOf(next), (event) => {
      const keyboard = event.detail === 0;
      guardRoute(next, () => {
        focusInspector.current = keyboard;
        const place = comparesWith(targetPage) && rowId !== id ? (nextPlace.current?.place ?? readPanelPlace()) : undefined;
        nextPlace.current = place && { place, page: next.page, id: next.id, tab: next.tab };
        commitRoute(next);
      });
    });
  };


  useEffect(() => {
    const onPop = (event: PopStateEvent) => {
      if (!active) {
        const previousIndex = navigationIndex(event.state);
        // An unstamped entry sits behind the console's stamped entries; revert forward so Back cannot ping-pong.
        const nextIndex = previousIndex ?? liveHistoryIndex - 1;
        if (nextIndex !== liveHistoryIndex) {
          history.go(liveHistoryIndex - nextIndex);
        }
        return;
      }
      const approved = approvedClose.current;
      approvedClose.current = undefined;
      handleLivePopState(event, route, hasPendingRoot, approved, (next) => {
        onClearDiscard();
        onCloseMenus();
        setQueriesFollow(false);
        if (shouldResetManageMode(page, next.page)) onClearManageMode();
        let nextFallback = queriesFallbackSpan;
        if (
          next.page === "queries" &&
          next.filters?.from === undefined &&
          next.filters?.to === undefined
        ) {
          nextFallback = presetRange(DEFAULT_PRESET_HOURS, snapToSecond(Date.now()));
          setQueriesFallbackSpan(nextFallback);
        }
        syncRangeForRoute(route, next, nextFallback);
        latestRouteRef.current = next;
        setRoute(next);
        if (next.field) setRevealSeq((n) => n + 1);
      });
    };
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (hasDraft() || hasPendingRoot()) e.preventDefault();
    };
    window.addEventListener("popstate", onPop);
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => {
      window.removeEventListener("popstate", onPop);
      window.removeEventListener("beforeunload", onBeforeUnload);
    };
  }, [
    active,
    page,
    route,
    queriesFallbackSpan,
    hasPendingRoot,
    onClearDiscard,
    onClearManageMode,
    onCloseMenus,
    syncRangeForRoute,
  ]);

  return {
    route,
    revealSeq,
    range,
    queryWindow,
    queriesFallbackSpan,
    queriesFollowing,
    setQueriesFollowEnabled,
    pauseQueriesFollow,
    setQueriesRange,
    setRange,
    go,
    setTab,
    selectCopy,
    createRoutes,
    dismissInspector: () => closeInspector(false),
    rowLink,
    updateRoute,
    viewRoute,
    replaceDeviceTarget,
    shortId,
  };
}

function useRevealLiveSetting(
  active: boolean,
  route: LiveRoute,
  inspecting: boolean,
  revealSeq: number,
  panel: RefObject<HTMLElement | null>,
  notify: Notify,
) {
  const settledSeq = useRef(0);

  useEffect(() => {
    if (!active || !route.field || revealSeq === 0 || settledSeq.current === revealSeq) return;
    const seq = revealSeq;
    const target = resolveLiveSettingTarget(route.page, route.id, route.field);

    let cancelled = false;
    let observer: MutationObserver | null = null;
    let frame = 0;

    const cleanup = () => {
      if (frame) cancelAnimationFrame(frame);
      frame = 0;
      observer?.disconnect();
      observer = null;
    };

    const finish = (revealed: boolean) => {
      settledSeq.current = seq;
      cleanup();
      if (!revealed) notify("This setting is unavailable for the current configuration.", true);
    };

    const attempt = () => {
      if (cancelled || settledSeq.current === seq) return;
      const workspace = document.querySelector<HTMLElement>("main.workspace");
      const container = inspecting ? panel.current : workspace;
      const root = inspecting
        ? (panel.current?.querySelector<HTMLElement>(
            ".tab-body:not([inert]):not([hidden]), .panel-body:not(:has(.detail-tabs))",
          ) ?? panel.current)
        : (workspace?.querySelector<HTMLElement>(".system-settings, .admin-page") ?? null);

      if (target && root && revealSetting(root, target.field, target.fallback)) {
        finish(true);
        return;
      }

      const stillLoading =
        !container ||
        container.matches('[data-settings-loading="true"]') ||
        Boolean(container.querySelector('[data-settings-loading="true"]'));

      if (!stillLoading) {
        finish(false);
        return;
      }

      if (!observer) {
        const observeTarget = container ?? document.body;
        observer = new MutationObserver(() => {
          if (!frame) {
            frame = requestAnimationFrame(() => {
              frame = 0;
              attempt();
            });
          }
        });
        observer.observe(observeTarget, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ["data-settings-loading", "hidden", "inert", "disabled"],
        });
      }
    };

    frame = requestAnimationFrame(() => {
      frame = 0;
      attempt();
    });

    return () => {
      cancelled = true;
      cleanup();
    };
  }, [active, inspecting, notify, panel, revealSeq, route.field, route.id, route.page, route.tab]);
}

function ConnectionStatusBadge({ connection }: Readonly<{ connection: ConnectionState }>) {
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

/**
 * The navigation a LAN CA leave prompt holds, dropped while the sign-in screen shows so it neither
 * reopens nor runs after sign-in.
 */
function usePendingRootAction(active: boolean) {
  const [action, setAction] = useState<() => void>();
  if (!active && action) setAction(undefined);
  return [action, setAction] as const;
}

/** Asks before leaving LAN CA while the replacement root is unconfirmed; runs `action` only when the user leaves. */
function LeaveUnconfirmedRootDialog({
  action,
  onClose,
}: Readonly<{ action: (() => void) | undefined; onClose: () => void }>) {
  const active = useShellOverlay();
  return (
    <Dialog.Root
      open={active && action !== undefined}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="popup editor" finalFocus={active ? undefined : false}>
          <Dialog.Title>Leave without confirming the replacement root?</Dialog.Title>
          <Dialog.Description>
            Save the replacement LAN CA root and choose “I have the root file” before leaving. Under managed HTTPS,
            new requests may fail until this browser trusts the new root.
          </Dialog.Description>
          <div className="editor-footer">
            <Dialog.Close className="secondary action">Stay on LAN CA</Dialog.Close>
            <button
              type="button"
              className="primary action destructive"
              onClick={() => {
                onClose();
                action?.();
              }}
            >
              Leave without confirming
            </button>
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/** The pages whose records open in the panel at the right. */
const INSPECTED_PAGES: ReadonlySet<Page> = new Set<Page>(["queries", "alerts", "unifi", "networks", "clients", "profiles", "bundles", "feeds", "providers", "upstreams", "groups", "zones", "proxies", "lookups", "secrets", "stores", "queues", "plugins"]);

/** What the inspector shows until it is known which gateway an address means. */
function shortIdPanel(
  { matches, pending, tabs, failed }: ReturnType<typeof useShortId>,
  tab: string,
  setTab: SelectTab,
  go: Go,
  dismiss: () => void,
): ReactNode {
  if (matches.length > 1) return <ShortIdChoice matches={matches} go={go} dismiss={dismiss} />;
  if (pending) {
    return (
      <InspectorShell title="Details" dismiss={dismiss}>
        <Panels tab={tab} setTab={setTab} items={loadingPanels(tabs, tab, "Loading details…")} />
      </InspectorShell>
    );
  }
  if (!failed) return null;
  return (
    <InspectorShell title="Details" dismiss={dismiss}>
      <div className="tab-body">
        <ReadErrorNote title="Could not load this page" error={failed.error} inCard onRetry={failed.retry} />
      </div>
    </InspectorShell>
  );
}

function opensInspector({ page, id, notFound }: LiveRoute): boolean {
  if (notFound || !id || !INSPECTED_PAGES.has(page)) return false;
  return id !== CREATE_ID || !PANEL_PAGES[page];
}

function LiveAuthenticatedShell({
  active,
  skippedInitialPassword,
  accountMenu,
}: Readonly<{
  active: boolean;
  skippedInitialPassword: boolean;
  accountMenu?: ReactNode;
}>) {
  const {
    signedIn,
    sessionView,
    identity,
    connection,
    theme,
    themeChoice,
    setTheme,
    compactRows,
    setCompactRows,
    signOutPending,
    signOut,
    toast,
    toastWarning,
    notify,
    clearToast,
  } = useLiveSession();

  const unreachable = useCoreUnreachable();
  const [finder, setFinder] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const closeFinder = useCallback(() => setFinder(false), []);
  if (!active && (finder || mobileNav)) {
    if (finder) setFinder(false);
    if (mobileNav) setMobileNav(false);
  }
  const [manageMode, setManageMode] = useState<"labels" | "icons" | "hidden">();
  const [dismissedHttpWarning, setDismissedHttpWarning] = useState(false);
  const panel = useRef<HTMLElement>(null);
  const [dock, setDock] = useState<HTMLElement | null>(null);
  const [headingActions, setHeadingActions] = useState<HTMLElement | null>(null);
  const [headingTools, setHeadingTools] = useState<HTMLElement | null>(null);
  const [passwordHandle] = useState(() => Dialog.createHandle());
  const passwordOpener = useRef<HTMLButtonElement>(null);
  const changePassword = (from: HTMLButtonElement | null) => {
    passwordOpener.current = from;
    passwordHandle.open(null);
  };
  const pendingRootRef = useRef(false);
  const [pendingRootAction, setPendingRootAction] = usePendingRootAction(active);
  /** What had the focus when the question about a draft came. */
  const askedFrom = useRef<Element | null>(null);
  const { guard, clear: clearDiscard, dialog } = useDiscardPrompt(undefined, {
    finalFocus: () => {
      const now = document.activeElement;
      // The row or the panel that the focus went to already.
      if (now && now !== document.body && !now.closest(".discard-dialog")) return false;
      // The search is gone by now.
      return hasDraft() || askedFrom.current?.isConnected || openedResult();
    },
  });
  const clearManageMode = useCallback(() => setManageMode(undefined), []);
  const onPendingRootChange = useCallback((pending: boolean) => {
    pendingRootRef.current = pending;
    if (!pending) setPendingRootAction(undefined);
  }, [setPendingRootAction]);
  const hasPendingRoot = useCallback(() => pendingRootRef.current, []);
  const clearGuards = useCallback(() => {
    clearDiscard();
    setPendingRootAction(undefined);
  }, [clearDiscard, setPendingRootAction]);
  const guardNavigation = useCallback(
    (proceed: () => void, nextPage?: Page) => {
      askedFrom.current = document.activeElement;
      if (pendingRootRef.current && nextPage !== "ca") {
        setPendingRootAction(() => () => guard(proceed));
        return;
      }
      guard(proceed);
    },
    [guard, setPendingRootAction],
  );

  const {
    route,
    revealSeq,
    range,
    queryWindow,
    queriesFallbackSpan,
    queriesFollowing,
    setQueriesFollowEnabled,
    pauseQueriesFollow,
    setQueriesRange,
    setRange,
    go,
    setTab,
    selectCopy,
    dismissInspector,
    rowLink,
    updateRoute,
    viewRoute,
    replaceDeviceTarget,
    shortId,
    createRoutes,
  } = useLiveRouter(
    active,
    unreachable,
    guardNavigation,
    hasPendingRoot,
    clearGuards,
    clearManageMode,
    () => {
      setFinder(false);
      setMobileNav(false);
    },
  );

  const openCountsQuery = useAlertCounts("open", { enabled: signedIn });
  const activeAlerts = openCountsQuery.isLoadingError ? null : openCountsQuery.data?.total;
  const pendingEdgesQuery = usePendingEdges(30_000, signedIn);
  const pendingKeys = pendingEdgesQuery.data?.length ?? 0;
  const attentionQuery = useAttention({ enabled: signedIn, refetchInterval: 30_000 });
  const navCounts = useMemo<Partial<Record<Page, number>>>(() => {
    const attention = attentionQuery.data;
    if (!attention) return {};
    const configIssues = attention.waiting.config_errors + attention.waiting.config_warnings;
    const filesForReview = attention.counts.by_kind["feed_added"] ?? 0;
    return {
      ...(filesForReview > 0 ? { providers: filesForReview } : {}),
      ...(attention.waiting.edges_pending > 0 ? { unifi: attention.waiting.edges_pending } : {}),
      ...(attention.waiting.secrets_empty > 0 ? { secrets: attention.waiting.secrets_empty } : {}),
      ...(configIssues > 0 ? { settings: configIssues } : {}),
    };
  }, [attentionQuery.data]);

  const { page, id, notFound } = route;
  const tab = route.tab ?? "Overview";

  const inspecting = opensInspector(route);

  useEffect(() => {
    if (!active) return;
    document.title = notFound ? "Page not found · Picket" : `${pages[page]} · Picket`;
  }, [active, page, notFound]);

  useLiveShortcuts(active, inspecting, () => setFinder(true), dismissInspector);
  useRevealLiveSetting(active, route, inspecting, revealSeq, panel, notify);
  useLiveBackupTransferLifecycle(page);

  const userLabel = sessionView?.user
    ? sessionView.user.charAt(0).toUpperCase() + sessionView.user.slice(1)
    : "Admin";

  let inspectorContent = shortIdPanel(shortId, tab, setTab, go, dismissInspector);
  if (!inspectorContent && inspecting && id) {
    inspectorContent = (
      <ViewContext value={viewRoute}>
        <LiveInspectorContent
          page={page}
          id={id}
          tab={tab}
          copy={route.copy}
          filters={route.filters}
          setTab={setTab}
          selectCopy={selectCopy}
          range={range}
          onRangeChange={setRange}
          go={go}
          dismiss={dismissInspector}
        />
      </ViewContext>
    );
  }

  const inspector =
    inspecting && id ? (
      <aside className="inspector" tabIndex={-1} ref={panel} aria-label="Details">
        {unreachable && (
          <output className="inspector-notice">
            <UnreachableNote>These details may be out of date.</UnreachableNote>
          </output>
        )}
        <UnreachableShown.Provider value={unreachable}>
          {inspectorContent}
        </UnreachableShown.Provider>
      </aside>
    ) : null;

  return (
    <ConsoleShell
      page={page}
      go={go}
      activeAlerts={activeAlerts}
      pendingKeys={pendingKeys}
      navCounts={navCounts}
      version={identity?.version ?? ""}
      userLabel={userLabel}
      theme={theme}
      themeChoice={themeChoice}
      onThemeChange={(next) => void setTheme(next)}
      compact={compactRows}
      onCompactChange={(next) => void setCompactRows(next)}
      selected={inspecting}
      onOpenFinder={() => setFinder(true)}
      mobileNav={mobileNav}
      onMobileNavChange={setMobileNav}
      manageMode={manageMode}
      onManageModeChange={setManageMode}
      onLogOut={() => guardNavigation(() => void signOut())}
      logOutDisabled={signOutPending}
      onSubmitCapture={clearToast}
      inspectorRef={panel}
      toast={toast}
      toastWarning={toastWarning}
      banners={
        <LiveBanners
          page={page}
          go={go}
          onChangePassword={changePassword}
          skippedInitialPassword={skippedInitialPassword}
          dismissedHttpWarning={dismissedHttpWarning}
          onDismissHttpWarning={() => setDismissedHttpWarning(true)}
          unreachable={unreachable}
        />
      }
      sessionBanners={<LiveSessionBanners />}
      accountMenuExtras={
        <>
          <Menu.Item className="option" onClick={() => changePassword(document.querySelector<HTMLButtonElement>(".avatar"))}>
            <KeyRound size={16} />
            Change password
          </Menu.Item>
          {accountMenu}
        </>
      }
      topExtras={<ConnectionStatusBadge connection={connection} />}
      inspector={inspector}
      overlays={
        <>
          {dialog}
          <LeaveUnconfirmedRootDialog action={pendingRootAction} onClose={() => setPendingRootAction(undefined)} />
          {finder && <LiveFinder go={go} close={closeFinder} />}
          <PasswordPanel launcher={{ handle: passwordHandle, returnFocus: passwordOpener }} />
        </>
      }
    >
      <UnreachableShown.Provider value={unreachable}>
        {/* Diagnostics has its own controls in the heading. */}
        {(notFound || page !== "diagnostics") && (
          <div className="page-heading">
            <h1>{notFound ? "Page not found" : pages[page]}</h1>
            <div className="heading-actions" ref={setHeadingActions} />
            {!notFound && page === "queries" && (
              <>
                <Toggle label="Follow" value={queriesFollowing} onChange={setQueriesFollowEnabled} />
                <LiveTimePicker
                  source="query_logs"
                  range={queryWindow?.activeSpan ?? queriesFallbackSpan}
                  onChange={setQueriesRange}
                />
              </>
            )}
            {/* On a narrow screen they go to the next line together. */}
            <div className="heading-end">
              {!notFound && TIME_SCOPED_PAGES.has(page) && <LiveTimePicker range={range} onChange={setRange} />}
              <div className="heading-tools" ref={setHeadingTools} />
            </div>
          </div>
        )}
        <SaveDock value={dock}>
          {/* A panel opens into the console, which is there after the first render. */}
          <CreateRouteContext value={dock ? createRoutes : { ...createRoutes, kind: undefined }}>
            <ViewContext value={viewRoute}>
              <HeadingActions value={headingActions}>
                <HeadingTools value={headingTools}>
                  <LivePageContent
                    route={route}
                    range={range}
                    queriesFallbackSpan={queriesFallbackSpan}
                    queriesFollowing={queriesFollowing}
                    onPauseQueriesFollow={pauseQueriesFollow}
                    onRangeChange={setRange}
                    onPendingRootChange={onPendingRootChange}
                    go={go}
                    rowLink={rowLink}
                    updateRoute={updateRoute}
                    replaceDeviceTarget={replaceDeviceTarget}
                    onChangePassword={changePassword}
                  />
                </HeadingTools>
              </HeadingActions>
            </ViewContext>
          </CreateRouteContext>
        </SaveDock>
        <div className="save-dock" ref={setDock} />
      </UnreachableShown.Provider>
    </ConsoleShell>
  );
}

function BootstrapErrorFrame({
  title,
  error,
  onRetry,
  onSignOut,
  signOutPending,
}: Readonly<{
  title: string;
  error: unknown;
  onRetry: () => void;
  onSignOut?: () => void;
  signOutPending?: boolean;
}>) {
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

function renderBootstrapStep(
  hasError: boolean,
  error: unknown,
  errorTitle: string,
  loadingText: string,
  onRetry: () => void,
  onSignOut?: () => void,
  signOutPending?: boolean,
) {
  if (hasError) {
    return (
      <BootstrapErrorFrame
        title={errorTitle}
        error={error}
        onRetry={onRetry}
        onSignOut={onSignOut}
        signOutPending={signOutPending}
      />
    );
  }
  return <Startup message={loadingText} />;
}

function renderBootstrapFrame(ctx: ReturnType<typeof useLiveSession>) {
  const { signedIn, sessionQuery, account, accountQuery, identity, identityQuery, signOut, signOutPending } = ctx;
  const doSignOut = () => void signOut();
  if (!signedIn) {
    const forbidden = sessionQuery.error instanceof ApiError && sessionQuery.error.status === 403;
    return renderBootstrapStep(
      Boolean(sessionQuery.error),
      sessionQuery.error,
      forbidden ? "Access refused" : "Unable to reach Picket Core",
      "Checking your session with Picket Core…",
      () => void sessionQuery.refetch(),
      forbidden ? doSignOut : undefined,
      forbidden ? signOutPending : undefined,
    );
  }
  if (!account) {
    return renderBootstrapStep(
      accountQuery.isError,
      accountQuery.error,
      "Unable to load account",
      "Loading your account…",
      () => void accountQuery.refetch(),
      doSignOut,
      signOutPending,
    );
  }
  if (!identity) {
    return renderBootstrapStep(
      identityQuery.isError,
      identityQuery.error,
      "Unable to load Core identity",
      "Loading Core identity…",
      () => {
        void identityQuery.refetch();
        void accountQuery.refetch();
      },
      doSignOut,
      signOutPending,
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

function nextMountedAccountKey(
  mountedAccountKey: string | null,
  currentAccountKey: string | null,
  needsFirstRun: boolean,
  sessionState: string,
): string | null {
  if (currentAccountKey && !needsFirstRun) return currentAccountKey;
  if (sessionState === "signed_out") return null;
  return mountedAccountKey;
}

function LiveWorkspace({ accountMenu }: Readonly<{ accountMenu?: ReactNode }>) {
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
  const desiredMountedKey = nextMountedAccountKey(mountedAccountKey, currentAccountKey, needsFirstRun, sessionState);
  if (desiredMountedKey !== mountedAccountKey) {
    setMountedAccountKey(desiredMountedKey);
  }

  useEffect(() => {
    if (sessionState === "expired") {
      void qc.cancelQueries({ type: "inactive" });
      qc.removeQueries({ type: "inactive" });
    }
  }, [sessionState, qc]);

  const title = resolveWorkspaceTitle(sessionState, bootstrapped, needsFirstRun);
  useEffect(() => {
    if (title) document.title = title;
  }, [title]);

  const bootstrapFrame = sessionState === "ok" ? renderBootstrapFrame(ctx) : null;
  const overlay = resolveMountedOverlay(sessionState, bootstrapFrame, needsFirstRun, () =>
    setSkippedSessionId(currentSessionId),
  );

  if (sessionState === "signed_out") {
    return <SignInScreen />;
  }

  if (mountedAccountKey !== null) {
    const hidden = overlay !== null;
    return (
      <>
        <div hidden={hidden} inert={hidden || undefined}>
          <ShellOverlayContext.Provider value={!hidden}>
            <LiveAuthenticatedShell
              key={mountedAccountKey}
              active={!hidden}
              skippedInitialPassword={skippedInitialPassword}
              accountMenu={accountMenu}
            />
          </ShellOverlayContext.Provider>
        </div>
        {overlay}
      </>
    );
  }

  if (overlay) {
    return overlay;
  }

  return (
    <div hidden={false}>
      <ShellOverlayContext.Provider value>
        <LiveAuthenticatedShell
          key={currentAccountKey ?? "live"}
          active
          skippedInitialPassword={skippedInitialPassword}
          accountMenu={accountMenu}
        />
      </ShellOverlayContext.Provider>
    </div>
  );
}

export function LiveApp({
  queryClient,
  accountMenu,
}: Readonly<{
  queryClient?: QueryClient;
  /** More entries of the account menu: the demo's choice of sample data. */
  accountMenu?: ReactNode;
}>) {
  return (
    <LiveProvider queryClient={queryClient}>
      <LiveWorkspace accountMenu={accountMenu} />
      <SubdomainsReviewDialog />
    </LiveProvider>
  );
}
