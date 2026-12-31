import { EDGE_HOME } from "../demo/ids";
import { required } from "../src/lib/required";
import { hasDraft, useDiscardPrompt } from "./drafts";
import { canDuplicate } from "./layers";
import { RecordTitle } from "./title";
import type { Dependency } from "./shared";
import type { DetailProps } from "./inventory";
import { NewEdge } from "./edges";
import { DemoPluginUpload } from "./plugin-details";
import { NotFoundPage } from "../src/live/resources";
import { ViewContext } from "./view-state";
import { NewProfile, FeedSettings, NewBundle } from "./actions";
import {
  useCallback,
  useEffect,
  useEffectEvent,
  useLayoutEffect,
  useState,
  useRef,
  useMemo,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import { createRoot } from "react-dom/client";
import { Dialog } from "@base-ui/react/dialog";
import { ArrowLeft, Plus, X, Search } from "lucide-react";
import { DemoDataMenu, keepsRecord, saveDataSet, savedDataSet } from "./data-set";
import { catalogPages, type Area, isArea, newKind } from "./catalog";
import { CatalogEditor } from "./manage";
import { LanCA, Backup } from "./recovery";
import { BrowserIntegration } from "./browser";
import { IdsIntegration } from "./ids";
import { SystemStatus } from "./status";
import { fieldPath, settingIndex, revealSetting, type SettingHit } from "./setting-search";
import { SystemSettings, settingsSections } from "./settings";
import { handleFinderInputKey, pageMatchesFinder, showFirstResult } from "./finder-input";
import { isComposingKey } from "./keyboard";
import { icons } from "./icons";
import { Details } from "./details";
import { Collection, type ListFilters } from "./collections";
import { filterKinds, limit } from "./table";
import { Overview } from "./overview";
import { pages, lowerLabel, session, recent, preset, type TimeSpan, type Data, type Page, type List, type Go, type SelectTab } from "./model";
import {
  DIAG_EDGE_PREFIX,
  decodeSegment,
  diagEdgeRouteId,
  hasTable,
  link,
  navigationIndex,
  readView,
  routeModes,
  shouldResetManageMode,
  tabPaths,
  viewKeys,
  writeView,
  type ViewState,
  titles,
  type LinkProps,
} from "./routes";
import { ConsoleShell, overlayBlocksShortcut, SignedOutFrame, useApplyTheme, useBrowserDark, type Theme } from "./shell";
import { readQueryWindow, TimePicker, writeQueryWindow } from "./period";
import { DeviceLabel, ProfileLabel, FeedIcon, AlertIcon, Toggle } from "./shared";
import { Administration, Diagnostics } from "./administration";
import "./styles.css";

const activityPages = new Set<Page>(["overview", "clients", "unifi", "profiles", "queries", "lookups", "health", "plugins"]);
const modes = routeModes;
type Route = {
  page: Page;
  id?: string;
  search: string;
  filters?: ListFilters;
  listPage?: number;
  from?: string;
  field?: string;
  /** The copy of an alert's recorded evidence. */
  copy?: string;
  /** How far back the logs go. */
  logs?: string;
  tab?: string;
  overrides?: boolean;
  create?: boolean;
  view?: ViewState;
  notFound?: string;
};
const demoFilters = [...filterKinds, "quick", "decision", "exact", "provider", "served"] as const;
// Links from a chart or an inspector and filters chosen in Queries share one route state.
function queryScope(search: string, filters: ListFilters = {}) {
  if (search.startsWith("decisions:")) return { search: "", filters: { ...filters, decision: search.slice(10).split(",") } };
  if (search.startsWith("device:")) return { search: "", filters: { ...filters, device: [search.slice(7)] } };
  if (search.startsWith("profile:")) return { search: "", filters: { ...filters, profile: [search.slice(8)] } };
  if (search.startsWith("trial:")) return { search: "", filters: { ...filters, trial: [search.slice(6)] } };
  if (search.startsWith("name:")) return { search: "", filters: { ...filters, exact: [search.slice(5)] } };
  if (search.startsWith("lookup:")) return { search: "", filters: { ...filters, provider: [search.slice(7)] } };
  if (search.startsWith("served:")) return { search: "", filters: { ...filters, served: [search.slice(7)] } };
  return { search, filters };
}
function routeField(page: string, standalone: boolean, second?: string, third?: string, fourth?: string) {
  if (standalone) return second;
  if (page === "settings") return third;
  return third === "settings" ? fourth : undefined;
}

/** Diagnostics separates the values of a filter by commas, as the live console does. */
const joinsFilters = (page: string) => page === "diagnostics";

function readRouteFilters(page: string, params: URLSearchParams, view: readonly string[]) {
  const filters: ListFilters = {};
  for (const key of demoFilters) {
    if (!params.has(key) || view.includes(key)) continue;
    const values = params.getAll(key);
    filters[key] = joinsFilters(page) ? values.flatMap((value) => value.split(",")).filter(Boolean) : values;
  }
  return filters;
}

function writeRouteFilters(page: Page, params: URLSearchParams, filters: ListFilters | undefined, view: readonly string[]) {
  for (const [kind, selected] of Object.entries(filters ?? {})) {
    if (view.includes(kind) || !selected.length) continue;
    for (const value of joinsFilters(page) ? [selected.join(",")] : selected) params.append(kind, value);
  }
}

function readListPage(params: URLSearchParams) {
  const page = Number(params.get("page"));
  return Number.isInteger(page) && page > 1 ? page : undefined;
}

function readRoute(): Route {
  const [path = "", query] = window.location.hash.slice(1).split("?");
  const [first = "", second, third, fourth] = path.split("/");
  const page = first === "new" ? second ?? "" : first;
  const create = !!newKind(page) && (first === "new" || third === "duplicate");
  const standalone = page === "admin" || page === "ca";
  const field = routeField(page, standalone, second, third, fourth);
  const diagEdgeId = page === "diagnostics" && second === "edges" && third ? decodeSegment(third) : undefined;
  let routeId: string | undefined;
  if (!create && !standalone) {
    routeId = diagEdgeId ? diagEdgeRouteId(diagEdgeId) : second;
  }
  const params = new URLSearchParams(query);
  const search = params.get("q") || "";
  const tab = diagEdgeId || create ? undefined : modes.get(third ?? "");
  if (!Object.hasOwn(pages, page)) return { page: "overview", search, notFound: path };
  const view = viewKeys(page as Page, routeId, tab);
  const filters = readRouteFilters(page, params, view);
  return {
    page: page as Page,
    id: routeId,
    tab,
    view: readView(params, view),
    field,
    copy: page === "alerts" && third === "evidence" && fourth ? decodeSegment(fourth) : undefined,
    logs: page === "diagnostics" ? params.get("window") ?? undefined : undefined,
    overrides: params.has("overrides"),
    listPage: readListPage(params),
    search,
    filters,
    from: create && third === "duplicate" ? second : undefined,
    create,
  };
}
function routePathSegments(route: Route, mode?: string) {
  if (route.create) return route.from ? [route.page, route.from, "duplicate"] : ["new", route.page];
  if (route.page === "diagnostics" && route.id?.startsWith(DIAG_EDGE_PREFIX)) {
    return [route.page, "edges", encodeURIComponent(route.id.slice(DIAG_EDGE_PREFIX.length))];
  }
  const copy = route.tab === "Recorded evidence" && route.copy ? encodeURIComponent(route.copy) : undefined;
  return [route.page, route.id, mode, route.field ?? copy];
}
function pathOf(route: Route, period: TimeSpan, zoom?: TimeSpan) {
  if (route.notFound !== undefined) return "#" + route.notFound;
  const { filters, page, search, listPage, tab, overrides, create } = route;
  const params = new URLSearchParams();
  if (overrides) params.set("overrides", "1");
  if (search) params.set("q", search);
  if (route.logs) params.set("window", route.logs);
  const view = viewKeys(page, route.id, tab);
  writeRouteFilters(page, params, filters, view);
  writeView(params, view, route.view);
  if (listPage && listPage > 1) params.set("page", String(listPage));
  if (page === "queries" || (!create && (zoom || period.hours !== 24) && activityPages.has(page))) {
    writeQueryWindow(params, period, zoom);
  }
  const mode = tab && tabPaths.get(tab);
  const path = routePathSegments(route, mode);
  return "#" + path.filter(Boolean).join("/") + (params.size ? "?" + params.toString() : "");
}
type FinderResult = {
  page: Page;
  name: string;
  id?: string;
  search?: string;
  rule?: number;
  field?: string;
  setting?: SettingHit;
};

const FINDER_INVENTORY_PAGES = [
  "clients",
  "unifi",
  "networks",
  "profiles",
  "feeds",
  "bundles",
  "alerts",
  "plugins",
  ...(Object.keys(catalogPages) as Area[]),
] as const;

function finderItemFields(item: Data[(typeof FINDER_INVENTORY_PAGES)[number]][number]) {
  const fields = [item.name.replaceAll("[.]", "."), item.id];
  if ("dns_name" in item && item.dns_name) fields.push(item.dns_name);
  if ("mac" in item) fields.push(item.mac, ...(item.ips ?? []));
  if ("hostname" in item && item.hostname) fields.push(item.hostname);
  if ("subnets" in item) fields.push(...(item.subnets ?? []));
  if ("kind" in item && item.kind) fields.push(item.kind);
  return fields;
}

function exactFirstHits(items: FinderResult[], needle: string) {
  return items.toSorted((a, b) => Number(b.name.toLowerCase() === needle) - Number(a.name.toLowerCase() === needle));
}

function collectInventoryFinderGroups(
  data: Data,
  needle: string,
  uuid: string | undefined,
  term: string,
  exactUuid: FinderResult[],
  matchedGroups: FinderResult[][],
) {
  for (const page of FINDER_INVENTORY_PAGES) {
    const matches: FinderResult[] = [];
    for (const item of data[page]) {
      const fields = finderItemFields(item);
      if (uuid && item.id.toLowerCase().replaceAll("-", "") === uuid) {
        exactUuid.unshift({ page, id: item.id, name: item.name });
      } else if (fields.join(" ").toLowerCase().includes(needle)) {
        matches.push({ page, id: item.id, name: item.name });
      }
    }
    if (!matches.length) continue;
    const ordered = uuid ? matches : exactFirstHits(matches, needle);
    matchedGroups.push(
      !uuid && ordered.length > 5
        ? [...ordered.slice(0, 5), { page, name: "Show matches in " + pages[page], search: term.trim() }]
        : ordered,
    );
  }
}

function collectChosenTargetResults(chosen: SettingHit, object: string) {
  const query = object.trim().toLowerCase();
  const results: FinderResult[] = [];
  for (const item of chosen.targets ?? []) {
    if (item.name.toLowerCase().includes(query)) {
      results.push({ page: chosen.page, id: item.id, name: item.name, field: chosen.field });
    }
  }
  return results;
}

function collectUuidLookupResults(data: Data, uuid: string, exactUuid: FinderResult[]) {
  for (const { id, name, effectiveRules } of data.lookups) {
    const index = effectiveRules.findIndex((rule) => rule.id === uuid);
    if (index >= 0) exactUuid.unshift({ page: "lookups", id, name, rule: index + 1 });
  }
}

function buildQueryFinderGroup(data: Data, range: TimeSpan, needle: string, term: string) {
  const queryGroup: FinderResult[] = [
    {
      page: "queries",
      name: `Search Queries for “${term.trim()}”`,
      search: term.trim(),
    },
  ];
  const domains = new Set(recent(data.queries, range).map((q) => q.qname));
  for (const name of domains) {
    if (name.toLowerCase() !== needle && name.toLowerCase().includes(needle)) {
      queryGroup.push({ page: "queries", name, search: name });
      if (queryGroup.length >= 6) break;
    }
  }
  return queryGroup;
}

function collectSettingFinderHits(settings: SettingHit[], needle: string) {
  const words = needle.replaceAll("-", " ");
  const settingHits: FinderResult[] = [];
  for (const hit of settings) {
    if ([hit.name, hit.aliases].some((text) => text?.toLowerCase().replaceAll("-", " ").includes(words))) {
      settingHits.push({ ...hit, setting: hit.targets ? hit : undefined });
    }
  }
  return settingHits;
}

function collectFinderResults(params: {
  data: Data;
  settings: SettingHit[];
  range: TimeSpan;
  chosen?: SettingHit;
  object: string;
  term: string;
}) {
  const { data, settings, range, chosen, object, term } = params;
  if (chosen) return collectChosenTargetResults(chosen, object);
  const needle = term.trim().toLowerCase().replaceAll("[.]", ".");
  const pageHits: FinderResult[] = [];
  for (const [page, name] of Object.entries(pages)) {
    if (pageMatchesFinder(page, name, needle)) pageHits.push({ page: page as Page, name });
  }
  if (!needle) return pageHits;
  for (const { id, name } of settingsSections) {
    if (name.toLowerCase().includes(needle)) pageHits.push({ page: "settings", id, name });
  }
  const matchedGroups: FinderResult[][] = [];
  if (pageHits.length) matchedGroups.push(exactFirstHits(pageHits, needle));
  const compact = needle.replaceAll("-", "");
  const uuid = /^[a-f0-9]{32}$/.test(compact) ? compact : undefined;
  const exactUuid: FinderResult[] = [];
  collectInventoryFinderGroups(data, needle, uuid, term, exactUuid, matchedGroups);
  if (uuid) collectUuidLookupResults(data, uuid, exactUuid);
  const settingHits = collectSettingFinderHits(settings, needle);
  if (settingHits.length) matchedGroups.push(exactFirstHits(settingHits, needle));
  const orderedGroups = uuid
    ? matchedGroups
    : matchedGroups.toSorted((a, b) => Number(b[0]?.name.toLowerCase() === needle) - Number(a[0]?.name.toLowerCase() === needle));
  if (exactUuid.length) orderedGroups.unshift(exactUuid);
  // Keep Enter on a direct inventory hit while keeping every search group intact.
  const queryGroup = buildQueryFinderGroup(data, range, needle, term);
  orderedGroups.splice(orderedGroups.length ? 1 : 0, 0, queryGroup);
  return orderedGroups.flat();
}

function finderResultDetail(item: FinderResult, range: TimeSpan) {
  if (item.rule) return `Verdict rule ${item.rule}`;
  if (item.field) return pages[item.page];
  if (item.search && item.page === "queries") return range.hours ? `Last ${range.hours}h` : "Custom";
  if (item.id) return pages[item.page];
  return item.search ? "Filter" : "Page";
}

function finderResultIcon(
  page: Page,
  feed: Data["feeds"][number] | undefined,
  alert: Data["alerts"][number] | undefined,
) {
  if (feed) return <FeedIcon feed={feed} />;
  if (alert) return <AlertIcon severity={alert.severity} state={alert.state} size={16} />;
  const Icon = icons[page];
  return <Icon size={16} />;
}

function finderResultLabel(page: Page, id: string | undefined, name: string, data: Data) {
  if (page === "profiles" && id) return <ProfileLabel data={data} id={id} />;
  return <span>{page === "queries" ? data.display(name) : name}</span>;
}

function FinderResultRow({
  item,
  data,
  range,
  term,
  chosen,
  go,
  searchLink,
  selectSetting,
  onKeyDown,
}: Readonly<{
  item: FinderResult;
  data: Data;
  range: TimeSpan;
  term: string;
  chosen?: SettingHit;
  go: Go;
  searchLink: (page: Page, search: string) => LinkProps;
  selectSetting: (hit: SettingHit) => void;
  onKeyDown: (e: ReactKeyboardEvent<HTMLElement>) => void;
}>) {
  const { page, name, id, search, rule, field, setting } = item;
  const Icon = icons[page];
  if (setting) {
    return (
      <button type="button" onKeyDown={onKeyDown} onClick={() => selectSetting(setting)}>
        <Icon size={16} /><span>{name}</span><small>{pages[page]} ›</small>
      </button>
    );
  }
  const feed = page === "feeds" && id ? data.feeds.find((f) => f.id === id) : undefined;
  const alert = page === "alerts" && id ? data.alerts.find((a) => a.id === id) : undefined;
  const device = id && (page === "clients" || page === "unifi") ? data[page].find((d) => d.id === id) : undefined;
  const targetTab = rule || chosen ? "Settings" : undefined;
  const linkProps = search && !id
    ? searchLink(page, search)
    : go.link(page, id, search, targetTab, field && fieldPath(field));
  return (
    <a
      className={search && search === term.trim() ? "query-action" : undefined}
      href={linkProps.href}
      onClick={linkProps.onClick}
      onKeyDown={onKeyDown}
    >
      {device ? (
        <DeviceLabel device={device} />
      ) : (
        <>
          {finderResultIcon(page, feed, alert)}
          {finderResultLabel(page, id, name, data)}
        </>
      )}
      <small>{finderResultDetail(item, range)}</small>
    </a>
  );
}
/** Where the focus goes from an opened result: to the panel of a record, unless leaving a draft is being asked about. */
function finderDestination() {
  if (document.querySelector("[role=alertdialog]")) return false;
  return document.querySelector<HTMLElement>('.inspector [aria-label="Close details"]') ?? true;
}
function Finder({
  data,
  range,
  go,
  searchLink,
  close,
}: Readonly<{
  data: Data;
  range: TimeSpan;
  go: Go;
  searchLink: (page: Page, search: string) => LinkProps;
  close: () => void;
}>) {
  const input = useRef<HTMLInputElement>(null);
  const dismissed = useRef(false);
  const [term, setTerm] = useState("");
  const settings = useMemo(() => settingIndex(data), [data]);
  const [chosen, setChosen] = useState<SettingHit>();
  const [object, setObject] = useState("");
  const results = collectFinderResults({ data, settings, range, chosen, object, term });
  function selectSetting(hit?: SettingHit) {
    setChosen(hit);
    setObject("");
    input.current?.focus();
    if (input.current) showFirstResult(input.current);
  }
  function onMatchKeyDown(e: ReactKeyboardEvent<HTMLElement>) {
    if (isComposingKey(e.nativeEvent)) return;
    const t = e.currentTarget;
    if (e.key === "ArrowUp" || e.key === "ArrowDown") e.preventDefault();
    if (e.key === "ArrowDown") (t.nextElementSibling as HTMLElement | null)?.focus();
    if (e.key === "ArrowUp") {
      const prev = t.previousElementSibling;
      (prev?.matches("a,button") ? (prev as HTMLElement) : input.current)?.focus();
    }
  }
  return (
    <Dialog.Root
      open
      onOpenChange={(value) => {
        if (value) return;
        dismissed.current = true;
        close();
      }}
    >
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="finder popup" initialFocus={input} finalFocus={() => dismissed.current || finderDestination()}>
          <Dialog.Title className="sr">Search Picket</Dialog.Title>
          <div className="find-input">
            {chosen ? <button type="button" className="icon" aria-label="Back to search" onClick={() => selectSetting()}>
              <ArrowLeft size={18} />
            </button> : <Search size={19} />}
            <input
              ref={input}
              aria-label="Search everywhere"
              placeholder={chosen ? "Search " + lowerLabel(pages[chosen.page]) : "Search pages, settings, devices and queries"}
              value={chosen ? object : term}
              onChange={(e) => {
                (chosen ? setObject : setTerm)(e.target.value);
                showFirstResult(e.currentTarget);
              }}
              onKeyDown={handleFinderInputKey}
            />
            <Dialog.Close className="icon" aria-label="Close search">
              <X />
            </Dialog.Close>
          </div>
          <div className="matches">
            {chosen && <div className="setting-context">{chosen.name} · {pages[chosen.page]}</div>}
            {chosen && !results.length && <p>No matching records.</p>}
            {results.map((item) => (
              <FinderResultRow
                key={item.setting ? item.page + ":" + item.name : JSON.stringify([item.page, item.id, item.name, item.field, item.search])}
                item={item}
                data={data}
                range={range}
                term={term}
                chosen={chosen}
                go={go}
                searchLink={searchLink}
                selectSetting={selectSetting}
                onKeyDown={onMatchKeyDown}
              />
            ))}
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
function confirmLeavingRoot() {
  return window.confirm("Leave without downloading the replacement root? Devices still need it to trust the new certificates.");
}

// The offline console has one simulated account. Production preferences belong to the signed-in user.
const themeKey = "picket.demo.admin.theme";
function resolveConsoleTheme(signedOut: boolean, choice: Theme | null, dark: boolean): Theme {
  if (!signedOut && choice) return choice;
  return dark ? "dark" : "light";
}
function useConsoleTheme(signedOut: boolean) {
  const dark = useBrowserDark();
  const [choice, setChoice] = useState<Theme | null>(() => {
    try {
      const value = localStorage.getItem(themeKey);
      return value === "dark" || value === "light" ? value : null;
    } catch {
      return null;
    }
  });
  const theme = resolveConsoleTheme(signedOut, choice, dark);
  useApplyTheme(theme);
  function saveTheme(value: Theme | null) {
    setChoice(value);
    try {
      if (value) localStorage.setItem(themeKey, value);
      else localStorage.removeItem(themeKey);
    } catch {
      // Storage can be disabled for local files. Keep the choice for this session.
    }
  }
  return { theme, choice, saveTheme };
}

function SignedOutScreen({ onSignIn }: Readonly<{ onSignIn: () => void }>) {
  const buttonRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    buttonRef.current?.focus();
  }, []);
  return (
    <SignedOutFrame title="Logged out of Picket">
      <p>This is a local demo. No password is required.</p>
      <button ref={buttonRef} className="primary full" onClick={onSignIn}>
        Log back in as Admin
      </button>
    </SignedOutFrame>
  );
}

function initialConsoleRoute(data: Data): Route {
  if (window.location.hash) return readRoute();
  return {
    page: "clients",
    id: window.innerWidth >= 720 ? data.clients.find((d) => d.name === "Family tablet")?.id : undefined,
    search: "",
  };
}

function resolveInspectorHeading(found: Data[List][number] | undefined, list: List, inspectorTitle: string, data: Data) {
  if (!found || !("name" in found) || list === "alerts") return inspectorTitle;
  return list === "queries" ? data.display(found.name) : found.name;
}

function tryInspectorShiftTab(
  e: KeyboardEvent,
  target: HTMLElement,
  panel: HTMLElement | null,
  panelOpener: () => HTMLElement | null,
) {
  if (e.key !== "Tab" || !e.shiftKey || panel?.querySelector("button") !== target) return;
  const opener = panelOpener();
  if (opener && opener.getBoundingClientRect().left < panel.getBoundingClientRect().left) {
    e.preventDefault();
    opener.focus();
  }
}

function isFinderShortcut(e: KeyboardEvent, typing: boolean) {
  return ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") || (e.key === "/" && !typing);
}

function handleAppKeydown(
  e: KeyboardEvent,
  handlers: {
    panel: HTMLElement | null;
    panelOpener: () => HTMLElement | null;
    openFinder: () => void;
    guard: (fn: () => void) => void;
    selected: boolean;
    dismiss: () => void;
    found: boolean;
    cycle: (step: number) => void;
  },
) {
  const target = e.target as HTMLElement;
  if (e.defaultPrevented || isComposingKey(e) || overlayBlocksShortcut(target)) return;
  // The inspector overlays the table. Shift+Tab from its first control should
  // return to the selected row without visiting the pager underneath it.
  tryInspectorShiftTab(e, target, handlers.panel, handlers.panelOpener);
  const typing = target.matches("input,textarea");
  if (isFinderShortcut(e, typing)) {
    e.preventDefault();
    handlers.openFinder();
    return;
  }
  if (e.key === "Escape") {
    const form = target.closest<HTMLFormElement>("form[data-unsaved]");
    if (form) handlers.guard(() => form.reset());
    else if (handlers.selected) handlers.dismiss();
    return;
  }
  if (typing || target.closest("[role=tab],.inline-edit")) return;
  if (handlers.found && !handlers.panel?.querySelector(".inline-footer") && ["ArrowDown", "ArrowUp"].includes(e.key)) {
    e.preventDefault();
    handlers.cycle(e.key === "ArrowUp" ? -1 : 1);
  }
}

function WorkspacePageContent({
  page,
  id,
  search,
  filters,
  reset,
  searchRun,
  ctx,
  period,
  zoom,
  range,
  following,
  setFollow,
  setZoom,
  advancePeriod,
  rowRoute,
  selectRow,
  navigate,
  route,
  setIds,
}: Readonly<{
  page: Page;
  id?: string;
  search: string;
  filters?: ListFilters;
  reset: number;
  searchRun: number;
  ctx: Omit<DetailProps, "nameDraft">;
  period: TimeSpan;
  zoom?: TimeSpan;
  range: TimeSpan;
  following: boolean;
  setFollow: (next: boolean) => void;
  setZoom: (next?: TimeSpan) => void;
  advancePeriod: (next: TimeSpan) => void;
  rowRoute: (nextId: string) => Route;
  selectRow: (nextId: string) => void;
  navigate: (next: Route, replace?: boolean) => void;
  route: Route;
  setIds: (ids: string[]) => void;
}>) {
  const { data, demo, go } = ctx;
  if (route.notFound !== undefined) return <NotFoundPage path={"#" + route.notFound} go={go} />;
  // Only the pages with a list show it.
  const list = (
    <Collection
      key={searchRun}
      rowLink={(rowId) => link(pathOf(rowRoute(rowId), period, zoom), () => selectRow(rowId))}
      page={page as List}
      data={data}
      range={range}
      following={following}
      pause={() => setFollow(false)}
      onZoom={setZoom}
      zoomed={!!zoom}
      id={id}
      select={(rowId) => (rowId ? selectRow(rowId) : navigate({ page, search, filters, listPage: route.listPage }))}
      search={search}
      filters={filters}
      listPage={route.listPage}
      setListPage={(nextPage) => navigate({ ...route, listPage: nextPage && nextPage > 1 ? nextPage : undefined }, true)}
      updateScope={(nextSearch, nextFilters) => navigate({ ...route, search: nextSearch, filters: nextFilters, listPage: undefined }, true)}
      order={setIds}
    />
  );
  switch (page) {
    case "settings":
      return <SystemSettings key={reset} ctx={ctx} section={id} />;
    case "ca":
      return <LanCA key={reset} ctx={ctx} />;
    case "backup":
      return <Backup data={data} />;
    case "browser":
      return <BrowserIntegration data={data} />;
    case "admin":
      return <Administration key={reset} ctx={ctx} />;
    case "diagnostics":
      return (
        <Diagnostics
          key={[reset, id].join("-")}
          ctx={ctx}
          source={id}
          search={search}
          since={route.logs}
          filters={filters}
          page={route.listPage}
          // Another choice starts again at the first page.
          choose={(next) => navigate({ ...route, listPage: undefined, ...next }, true)}
          // Core's components are modules, a gateway's are its processes.
          openSource={(next) => navigate({ ...route, id: next, filters: { ...filters, component: [] }, listPage: undefined })}
        />
      );
    case "ids":
      return <IdsIntegration id={id} {...ctx} />;
    case "health":
      return <SystemStatus demo={demo} data={data} range={range} onRangeChange={advancePeriod} go={go} />;
    case "overview":
      return <Overview data={data} range={range} go={go} />;
    default:
      return list;
  }
}

function dismissDestination(route: Route, copyFromId?: string): Route {
  const { page, search, filters, listPage } = route;
  if (copyFromId) return { page, search, filters, listPage, id: copyFromId, tab: "Settings" };
  return { page, search, filters, listPage };
}

function PageHeading({
  page,
  data,
  createTitle,
  kind,
  createLink,
  following,
  id,
  search,
  filters,
  listPage,
  periodHours,
  range,
  showClock,
  notFound,
  navigate,
  applyPeriod,
  setWindow,
  setFollow,
}: Readonly<{
  page: Page;
  data: Data;
  createTitle: string;
  kind?: string;
  createLink: LinkProps;
  following: boolean;
  id?: string;
  search: string;
  filters?: ListFilters;
  listPage?: number;
  periodHours?: number;
  range: TimeSpan;
  showClock: boolean;
  notFound: boolean;
  navigate: (next: Route, replace?: boolean) => void;
  applyPeriod: (next: TimeSpan) => void;
  setWindow: (next: { period: TimeSpan; zoom?: TimeSpan }) => void;
  setFollow: (next: boolean) => void;
}>) {
  if (notFound) return <div className="page-heading"><h1>Page not found</h1></div>;
  // These pages have their own controls in the heading.
  if (page === "settings" || page === "diagnostics") return null;
  return (
    <div className="page-heading">
      <h1>{pages[page]}</h1>
      {hasTable(page) && page !== "queries" && <span className="counter">{data[page].length}</span>}
      {createTitle && (
        <a className="action secondary" aria-label={createTitle} title={createTitle} {...createLink}>
          <Plus /> <span>{page === "plugins" ? "Upload" : "New"}<span className="kind"> {kind}</span></span>
        </a>
      )}
      {page === "queries" && (
        <Toggle
          label="Follow"
          value={following}
          onChange={(on) => {
            if (on) {
              if (id || listPage) navigate({ page, search, filters }, !id);
              setWindow({ period: preset(periodHours ?? 24, Date.now()) });
            }
            setFollow(on);
          }}
        />
      )}
      {showClock && (
        <TimePicker
          range={range}
          apply={applyPeriod}
        />
      )}
    </div>
  );
}

function createTitleOf(page: Page, kind: string | undefined) {
  if (page === "plugins") return "Upload plugin";
  return kind ? "New " + kind : "";
}

function resolveRouteView(route: Route, data: Data) {
  const { page, id, create } = route;
  const tab = route.tab || "Overview";
  const list = page as List;
  const isList = hasTable(page);
  const found = isList && id ? data[page].find((d) => d.id === id) : undefined;
  const inspectorTitle = titles[list];
  const kind = newKind(page);
  const copyFrom =
    create && route.from && canDuplicate(page)
      ? data[page].find((p) => p.id === route.from && !("owner" in p && p.owner))
      : undefined;
  const createTitle = createTitleOf(page, kind);
  return {
    tab,
    list,
    isList,
    found,
    selected: !!found || !!create,
    inspectorTitle,
    kind,
    createTitle,
    copyFrom,
    draftTitle: copyFrom && kind ? "Duplicate " + kind : createTitle,
    heading: resolveInspectorHeading(found, list, inspectorTitle, data),
  };
}

function initialQueryWindow(page: Page) {
  return activityPages.has(page) ? readQueryWindow() : { period: preset(24) };
}

function inspectorKeyFor(page: Page, id: string | undefined, from: string | undefined, reset: number, data: Data) {
  const generation = page === "unifi" && data.edges.find((e) => e.gatewayId === id)?.connection?.controller.generation;
  return `${page}:${id}:${from}:${reset}:${generation}`;
}

/** Where the demo has samples of most upstreams from. */
const HEALTH_SOURCE = EDGE_HOME;

function App() {
  const [finder, setFinder] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const [searchRun, setSearchRun] = useState(0);
  const [signedOut, setSignedOut] = useState(false);
  const [dataSet, setDataSet] = useState(savedDataSet);
  const [demo, setDemo] = useState(() => session(dataSet));
  const [data, setData] = useState(() => demo.read());
  useEffect(() => {
    // A check pending in this snapshot may have finished before the effect runs.
    const next = demo.nextChange(data.readAt);
    if (next === undefined) return;
    const delay = next - Date.now();
    const timer = setTimeout(() => setData(demo.read()), delay > 0 ? delay + 50 : 0);
    return () => clearTimeout(timer);
  }, [demo, data]);
  const [route, setRoute] = useState<Route>(() => initialConsoleRoute(data));
  const routeRef = useRef(route);
  routeRef.current = route;
  const { page, id, search, create } = route;
  const { theme, choice, saveTheme } = useConsoleTheme(signedOut);
  const [manageMode, setManageMode] = useState<"labels" | "icons" | "hidden">();
  const [compact, setCompact] = useState(false);

  const [{ period, zoom }, setWindow] = useState<{ period: TimeSpan; zoom?: TimeSpan }>(() => initialQueryWindow(page));
  const setZoom = (nextZoom?: TimeSpan) => {
    setWindow({ period, zoom: nextZoom });
    if (routeRef.current.listPage) navigate({ ...routeRef.current, listPage: undefined }, true);
  };
  const applyPeriod = (next: TimeSpan) => {
    setFollow(false);
    setWindow({ period: next });
    if (routeRef.current.listPage) navigate({ ...routeRef.current, listPage: undefined }, true);
  };
  const advancePeriod = (next: TimeSpan) => {
    setWindow({ period: next });
  };
  const currentPath = pathOf(route, period, zoom);
  // A cancelled traversal must return to the existing entry. Pushing a new
  // one here would discard every entry ahead of the attempted destination.
  const historyIndex = useRef<number>(0);
  useLayoutEffect(() => {
    if (window.self !== window.top) return;
    historyIndex.current = navigationIndex(history.state) ?? 0;
    history.replaceState({ picketIndex: historyIndex.current }, "");
  }, []);
  useLayoutEffect(() => {
    if (activityPages.has(page) && window.self === window.top && location.hash !== currentPath)
      history.replaceState(history.state, "", currentPath);
  }, [page, currentPath]);
  const range = zoom ?? period;
  const [follow, setFollow] = useState(false);
  const following = follow && page === "queries" && !id && !signedOut && !zoom;
  useEffect(() => {
    if (!following) {
      if (follow) setFollow(false);
      return;
    }
    const timer = setInterval(() => {
      const end = demo.followQuery();
      setWindow(({ period: currentPeriod }) => ({ period: preset(currentPeriod.hours ?? 24, end) }));
      setData(demo.read());
    }, 3000);
    return () => clearInterval(timer);
  }, [demo, follow, following]);
  const {
    tab, list, found, selected, inspectorTitle, kind, createTitle, copyFrom, draftTitle, heading,
  } = resolveRouteView(route, data);
  const tabRoute = (nextTab: string, view?: ViewState) => ({ ...route, field: undefined, overrides: false, tab: nextTab === "Overview" ? undefined : nextTab, view: { ...route.view, ...view } });
  const setTab: SelectTab = Object.assign((nextTab: string, view?: ViewState) => navigate(tabRoute(nextTab, view), true), {
    link: (nextTab: string, view?: ViewState) => routeLink(tabRoute(nextTab, view), true),
  });
  const changeView = (patch: ViewState) => {
    const current = routeRef.current;
    navigate({ ...current, view: { ...current.view, ...patch } }, true);
  };
  const [reset, setReset] = useState(0);
  const [toast, setToast] = useState("");
  const [toastWarning, setToastWarning] = useState(false);
  const [listed, setListed] = useState<{ page: Page; ids: string[] }>();
  const setIds = useCallback((next: string[]) => setListed({ page: routeRef.current.page, ids: next }), []);
  const ids = listed?.page === page ? listed.ids : [];
  const panel = useRef<HTMLElement>(null);
  const active = data.alerts.filter((a) => a.state === "open").length;
  const index = ids.indexOf(id || "");
  const showClock = activityPages.has(page);

  const { guard, clear: clearDiscard, dialog } = useDiscardPrompt();
  const [dependency, setDependency] = useState<Dependency>();
  const pendingRoot = page === "ca" && demo.ca.needsDownload;
  function leavesEditor(next: Route) {
    return (
      page !== next.page || (page !== "settings" && (id !== next.id || !!create !== !!next.create || route.from !== next.from))
    );
  }
  function navigate(next: Route, replace = false, freshSearch = false) {
    const commit = () => commitRoute(next, replace, freshSearch);
    if (leavesEditor(next)) guard(commit);
    else commit();
  }
  // Evidence can predate the active window. Include its query in both the link
  // and the in-app view so the next search can find the same record.
  function queryWindow(next: Route) {
    if (page !== "queries" && next.page === "queries" && next.id) {
      const record = data.queries.find((q) => q.id === next.id);
      if (record && !recent([record], range).length) return { period: preset(72, Date.now() + 1) };
    }
    return { period, zoom };
  }
  function commitRoute(next: Route, replace: boolean, freshSearch: boolean) {
    if (pendingRoot && next.page !== "ca" && !confirmLeavingRoot()) return;
    // A record being created for a field of this editor goes with the editor.
    if (leavesEditor(next)) setDependency(undefined);
    if (freshSearch) setSearchRun((n) => n + 1);
    if (shouldResetManageMode(page, next.page)) setManageMode(undefined);
    let target = queryWindow(next);
    if (target.period !== period) {
      setWindow(target);
      notify("Showing the last 72 hours to include this query.");
    } else if (next.page === "health" && page !== "health" && period.hours !== undefined && !zoom) {
      target = { period: preset(period.hours, Date.now()) };
      setWindow(target);
    }
    routeRef.current = next;
    setRoute(next);

    // Embedded previews can have an opaque origin. They still support in-memory navigation.
    if (window.self !== window.top) return;
    if (!location.hash) history.replaceState(history.state, "", currentPath);
    const path = pathOf(next, target.period, target.zoom);
    if (path !== location.hash) {
      if (!replace) historyIndex.current++;
      history[replace ? "replaceState" : "pushState"]({ picketIndex: historyIndex.current }, "", path);
    }
  }
  function routeLink(next: Route, replace = false) {
    return link(pathOf(next, period, zoom), () => navigate(next, replace));
  }
  function destination([destPage, destId, destSearch = "", destTab, destField, destFilters]: Parameters<Go>): Route {
    const { profile, device, component, window: logs } = destFilters ?? {};
    const chosen = { ...(profile && { profile: [profile] }), ...(device && { device: [device] }), ...(component && { component: component.split(",") }) };
    const filters = Object.keys(chosen).length > 0 ? chosen : undefined;
    return { page: destPage, id: destId, tab: destTab, field: destField, logs, ...(destPage === "queries" ? queryScope(destSearch, filters) : { search: destSearch, filters }) };
  }
  function openDestination(next: Route) {
    const byName = next.page === "queries" && !next.id && !!next.filters?.exact?.length;
    navigate(next, false, finder || byName);
    if (finder) setFinder(false);
    if (mobileNav) setMobileNav(false);
  }
  const go: Go = Object.assign(
    (...args: Parameters<Go>) => openDestination(destination(args)),
    {
      link: (...args: Parameters<Go>) => {
        const next = destination(args);
        const target = queryWindow(next);
        return link(pathOf(next, target.period, target.zoom), () => openDestination(next));
      },
      list: () => navigate(dismissDestination(route), true),
    },
  );
  function notify(message: string, warning = false) {
    setToast(message);
    setToastWarning(warning);
  }
  function changed(label: string, failed = false) {
    setData(demo.read());
    notify(label, failed);
  }
  function panelOpener() {
    return document.querySelector<HTMLElement>(create ? ".page-heading .action" : ".workspace tr[aria-selected=true] a");
  }
  function dismiss() {
    const opener = panelOpener();
    guard(() => {
      commitRoute(dismissDestination(route, ctx.copyFrom?.id), true, false);
      requestAnimationFrame(() => opener?.focus({ preventScroll: true }));
    });
  }
  // Remount the editor for fresh record values, but keep the user's place in the inspector.
  function activeBody() {
    return panel.current?.querySelector<HTMLElement>(".tab-body:not([inert]):not([hidden]), .panel-body:not(:has(.detail-tabs))");
  }
  const position = useRef<{ top: number; section?: string; groups: boolean[] } | null>(null);
  function rowRoute(nextId: string): Route {
    const nextIndex = ids.indexOf(nextId);
    const nextPage = nextIndex >= 0 ? Math.floor(nextIndex / limit) + 1 : undefined;
    return {
      ...route,
      field: undefined,
      copy: undefined,
      view: nextId === id ? route.view : undefined,
      create: false,
      from: undefined,
      id: nextId,
      listPage: nextPage && nextPage > 1 ? nextPage : undefined,
      tab: found ? route.tab : undefined,
    };
  }
  function selectRow(nextId: string, replace = false) {
    if (nextId === id) return;
    const body = activeBody();
    if (body && found) {
      position.current = {
        top: body.scrollTop,
        section: body.dataset.panel,
        groups: Array.from(body.querySelectorAll<HTMLDetailsElement>(".edge-group"), (group) => group.open),
      };
    }
    navigate(rowRoute(nextId), replace);
  }
  useLayoutEffect(() => {
    const saved = position.current;
    position.current = null;
    const body = activeBody();
    if (!saved || !body || body.dataset.panel !== saved.section) return;
    body.querySelectorAll<HTMLDetailsElement>(".edge-group").forEach((group, i) => {
      group.open = saved.groups[i] ?? group.open;
    });
    body.scrollTop = saved.top;
  }, [id]);
  function cycle(step: number) {
    const next = ids[index + step];
    if (index >= 0 && next) selectRow(next, true);
  }
  useEffect(() => {
    function beforeUnload(event: BeforeUnloadEvent) {
      if (!pendingRoot && !hasDraft()) return;
      event.preventDefault();
    }
    function onPop(event: PopStateEvent) {
      // A manually entered hash creates an entry without application state.
      const previousIndex = navigationIndex(event.state);
      const nextIndex = previousIndex ?? historyIndex.current + 1;
      if (nextIndex === historyIndex.current) return;
      if (previousIndex === undefined) history.replaceState({ picketIndex: nextIndex }, "");
      const next = readRoute();
      const blocksRoot = pendingRoot && next.page !== "ca" && !confirmLeavingRoot();
      const blocksDraft =
        (leavesEditor(next) || document.querySelector(".dependency [data-unsaved]")) &&
        hasDraft() &&
        !window.confirm("Discard unsaved changes?");
      if (blocksRoot || blocksDraft) {
        history.go(historyIndex.current - nextIndex);
        return;
      }
      clearDiscard();
      historyIndex.current = nextIndex;
      if (activityPages.has(next.page) && !next.create) {
        setFollow(false);
        setWindow(readQueryWindow());
      }
      setDependency(undefined);
      // They cover the page, so its change would go unseen.
      setMobileNav(false);
      setFinder(false);
      if (shouldResetManageMode(routeRef.current.page, next.page)) setManageMode(undefined);
      routeRef.current = next;
      setRoute(next);
    }
    window.addEventListener("popstate", onPop);
    window.addEventListener("beforeunload", beforeUnload);
    return () => {
      window.removeEventListener("popstate", onPop);
      window.removeEventListener("beforeunload", beforeUnload);
    };
  });
  const initialLoad = useRef(true);
  useEffect(() => {
    const name = route.notFound === undefined ? pages[page] : "Page not found";
    document.title = (signedOut ? "Signed out" : name) + " · Picket";
    if (panel.current) {
      panel.current.scrollTop = 0;
      if (create) panel.current.querySelector("input")?.focus();
      // Leave the first Tab for Skip to content on direct detail links.
      else if (!initialLoad.current) {
        panel.current.querySelector<HTMLButtonElement>('[aria-label="Close details"]')?.focus({ preventScroll: true });
      }
    }
    initialLoad.current = false;
  }, [id, page, route.notFound, signedOut, create]);
  useEffect(() => {
    if (panel.current) {
      panel.current.scrollTop = 0;
      panel.current.querySelector(".tab-body:not([inert])")?.scrollTo(0, 0);
    }
  }, [tab]);
  // Read the latest settings when navigating. Refreshing data is not navigation.
  const revealLinkedSetting = useEffectEvent(() => {
    const hit = settingIndex(data).find((s) =>
      s.page === page && fieldPath(s.field) === route.field &&
      (s.targets ? s.targets.some((t) => t.id === id) : s.id === id),
    );
    const root = activeBody() ?? document.querySelector(".system-settings,.admin-page");
    if (!root || !hit || !revealSetting(root, hit.field, hit.focus)) {
      notify("This setting is unavailable for the current configuration.", true);
    }
  });
  useEffect(() => {
    if (!route.field || signedOut || route.overrides) return;
    const frame = requestAnimationFrame(() => revealLinkedSetting());
    return () => cancelAnimationFrame(frame);
  }, [page, id, tab, route.field, route.overrides, signedOut, searchRun]);
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(""), 3000);
    return () => clearTimeout(t);
  }, [toast]);
  useEffect(() => {
    if (signedOut) return;
    function key(e: KeyboardEvent) {
      handleAppKeydown(e, {
        panel: panel.current,
        panelOpener,
        openFinder: () => setFinder(true),
        guard,
        selected,
        dismiss,
        found: !!found,
        cycle,
      });
    }
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  });
  if (signedOut) return <SignedOutScreen onSignIn={() => setSignedOut(false)} />;

  const ctx: Omit<DetailProps, "nameDraft"> = {
    openTrial(profile: string) {
      setWindow({ period: preset(period.hours ?? 24, Date.now() + 1) });
      go("profiles", profile);
    },
    healthSource: [route.view?.source || HEALTH_SOURCE, (source) => changeView({ source: source === HEALTH_SOURCE ? "" : source })],
    createDependency: setDependency,
    copy: route.copy,
    selectCopy: (record) => navigate({ ...route, copy: record }, true),
    data,
    go,
    range,
    resetZoom: zoom ? () => setZoom() : undefined,
    tab,
    setTab,
    demo,
    changed,
    copyFrom,
    duplicate: (from: string) => routeLink({ page, create: true, search, filters: route.filters, listPage: route.listPage, from }),
    overridesOnly: !!route.overrides,
    toggleOverrides: () => navigate({ ...route, field: undefined, overrides: !route.overrides }, true),
  };
  const inspectorKey = inspectorKeyFor(page, id, route.from, reset, data);
  return (
    <ViewContext value={{ view: route.view, change: changeView }}>
      <ConsoleShell
        page={page}
        go={go}
        activeAlerts={active}
        version={data.version}
        userLabel="Admin"
        theme={theme}
        themeChoice={choice}
        onThemeChange={saveTheme}
        compact={compact}
        onCompactChange={setCompact}
        selected={selected}
        onOpenFinder={() => setFinder(true)}
        mobileNav={mobileNav}
        onMobileNavChange={setMobileNav}
        manageMode={manageMode}
        onManageModeChange={setManageMode}
        onLogOut={() => guard(() => setSignedOut(true))}
        onSubmitCapture={() => setToast("")}
        inspectorRef={panel}
        toast={toast}
        toastWarning={toastWarning}
        topExtras={
          <>
            <span className="demo" title="Offline sample data. Reload to reset edits.">
              Demo
            </span>
            <div className="separator" />
          </>
        }
        accountMenuExtras={
          <DemoDataMenu
            value={dataSet}
            load={(chosen, message) =>
              guard(() => {
                setFollow(false);
                saveDataSet(chosen);
                setDataSet(chosen);
                const next = session(chosen);
                const nextData = next.read();
                setDemo(next);
                setData(nextData);
                setReset((v) => v + 1);
                const overview = tabRoute("Overview");
                const kept = !id || !hasTable(page) || keepsRecord(page, id, data, nextData);
                navigate(kept ? overview : { ...overview, id: undefined, listPage: undefined }, true);
                notify(message);
              })
            }
          />
        }
        inspector={
          selected && (
            <aside className="inspector" tabIndex={-1} ref={panel} aria-label={create ? draftTitle : inspectorTitle}>
              <InspectorContent
                key={inspectorKey}
                page={list}
                id={id}
                createTitle={create ? draftTitle : ""}
                heading={heading}
                context={ctx}
                dismiss={dismiss}
                filteredOut={!!found && listed?.page === page && index < 0}
              />
            </aside>
          )
        }
        overlays={
          <>
            {dependency && <DependencyPanel request={dependency} context={ctx} close={() => setDependency(undefined)} />}
            {dialog}
            {finder && (
              <Finder
                data={data}
                range={range}
                go={go}
                searchLink={(destPage, destSearch) => {
                  // The search covers alerts of every status, and so does its list.
                  const next: Route = { page: destPage, search: destSearch, filters: destPage === "alerts" ? { quick: ["All"] } : undefined };
                  return link(pathOf(next, period, zoom), () => openDestination(next));
                }}
                close={() => setFinder(false)}
              />
            )}
          </>
        }
      >
        <PageHeading
          page={page}
          data={data}
          createTitle={createTitle}
          kind={kind}
          createLink={routeLink({ page, search, filters: route.filters, listPage: route.listPage, create: true })}
          following={following}
          id={id}
          search={search}
          filters={route.filters}
          listPage={route.listPage}
          periodHours={period.hours}
          range={range}
          showClock={showClock}
          notFound={route.notFound !== undefined}
          navigate={navigate}
          applyPeriod={applyPeriod}
          setWindow={setWindow}
          setFollow={setFollow}
        />
        <WorkspacePageContent
          page={page}
          id={id}
          search={search}
          filters={route.filters}
          reset={reset}
          searchRun={searchRun}
          ctx={ctx}
          period={period}
          zoom={zoom}
          range={range}
          following={following}
          setFollow={setFollow}
          setZoom={setZoom}
          advancePeriod={advancePeriod}
          rowRoute={rowRoute}
          selectRow={selectRow}
          navigate={navigate}
          route={route}
          setIds={setIds}
        />
      </ConsoleShell>
    </ViewContext>
  );
}
createRoot(required(document.getElementById("root"), "root element")).render(<App />);

function DependencyPanel({ request, context, close }: Readonly<{
  request: Dependency;
  context: Omit<DetailProps, "nameDraft">;
  close: () => void;
}>) {
  const [child, setChild] = useState<Dependency>();
  const panel = useRef<HTMLDivElement>(null);
  const title = "New " + required(newKind(request.page), "resource type");
  function dismiss() {
    if (!panel.current?.querySelector("[data-unsaved]") || window.confirm("Discard unsaved changes?")) close();
  }
  return (
    <Dialog.Root open disablePointerDismissal onOpenChange={(open) => { if (!open) dismiss(); }}>
      <Dialog.Portal container={document.querySelector<HTMLElement>(".console")}>
        <Dialog.Popup className="inspector dependency" ref={panel} aria-label={title} initialFocus={() => panel.current?.querySelector("input")} finalFocus={request.trigger}>
          <InspectorContent
            page={request.page}
            createTitle={title}
            context={{ ...context, createDependency: setChild, copyFrom: undefined, overridesOnly: false }}
            heading=""
            dismiss={dismiss}
            cancelNew={close}
            dependency={{ ...request, select: (id) => { request.select(id); close(); } }}
          />
        </Dialog.Popup>
      </Dialog.Portal>
      {child && <DependencyPanel request={child} context={context} close={() => setChild(undefined)} />}
    </Dialog.Root>
  );
}

function initialInspectorName(create: boolean, copyFrom: DetailProps["copyFrom"], heading: string) {
  if (!create) return heading;
  return copyFrom ? copyFrom.name + " copy" : "";
}

function InspectorHeading({
  page,
  id,
  create,
  createTitle,
  heading,
  ctx,
}: Readonly<{
  page: List;
  id?: string;
  create: boolean;
  createTitle: string;
  heading: string;
  ctx: DetailProps;
}>) {
  if (create) return <strong>{createTitle}</strong>;
  return (
    <RecordTitle page={page} id={required(id, "record ID")} saved={heading} ctx={ctx}>
      {page === "profiles" ? <ProfileLabel data={ctx.data} id={id} /> : heading}
    </RecordTitle>
  );
}

function InspectorBody({
  page,
  id,
  create,
  ctx,
  dependency,
  cancelNew,
  dismiss,
}: Readonly<{
  page: List;
  id?: string;
  create: boolean;
  ctx: DetailProps;
  dependency?: Dependency;
  cancelNew?: () => void;
  dismiss: () => void;
}>) {
  if (!create) return <Details page={page} id={required(id, "record ID")} ctx={ctx} />;
  if (page === "unifi") return <NewEdge ctx={ctx} cancel={dismiss} />;
  if (page === "feeds") return <FeedSettings ctx={ctx} cancelNew={dismiss} />;
  if (page === "plugins") return <DemoPluginUpload ctx={ctx} close={dismiss} />;
  if (page === "bundles") return <NewBundle ctx={ctx} cancel={dismiss} />;
  if (isArea(page)) return <CatalogEditor ctx={ctx} page={page} dependency={dependency} cancelNew={cancelNew ?? dismiss} />;
  return <NewProfile ctx={ctx} cancel={dismiss} />;
}

function InspectorContent({
  dependency,
  cancelNew,
  page,
  id,
  heading,
  createTitle,
  context,
  dismiss,
  filteredOut = false,
}: Readonly<{
  /** The record is not in the list beside it. */
  filteredOut?: boolean;
  cancelNew?: () => void;
  dependency?: Dependency;
  page: List;
  id?: string;
  heading: string;
  createTitle: string;
  context: Omit<DetailProps, "nameDraft">;
  dismiss: () => void;
}>) {
  const create = !!createTitle;
  const [nameDraft, setNameDraft] = useState(initialInspectorName(create, context.copyFrom, heading));
  const ctx: DetailProps = {
    ...context,
    nameDraft: [nameDraft, setNameDraft],
  };
  const isTabBody = create || (page === "upstreams" && ctx.data.upstreams.some((u) => u.id === id && u.owner));
  return (
    <>
      {" "}
      <div className="panel-head">
        <InspectorHeading page={page} id={id} create={create} createTitle={createTitle} heading={heading} ctx={ctx} />
        <button className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      {filteredOut && <output className="inspector-notice"><small className="amber">Outside the current filters</small></output>}
      <div className={isTabBody ? "tab-body" : "panel-body"}>
        <InspectorBody page={page} id={id} create={create} ctx={ctx} dependency={dependency} cancelNew={cancelNew} dismiss={dismiss} />
      </div>
    </>
  );
}
