import type { MouseEventHandler } from "react";
import { hrefOf, pageAddress } from "../src/lib/address";
import { DEFAULT_PRESET_HOURS, parseRangeSearchOptional, writeRangeSearch, type TimeSpan } from "./time-span";

export { queryTime, windowTime } from "./time-span";

export const catalogPages = {
  providers: "Feed providers",
  lookups: "Lookup providers",
  upstreams: "Upstreams",
  groups: "Upstream groups",
  zones: "Forward zones",
  stores: "Trust stores",
  proxies: "Proxies",
  secrets: "Secrets",
  queues: "SQS queues",
} as const;

export type Area = keyof typeof catalogPages;
export const isArea = (page: string): page is Area => Object.hasOwn(catalogPages, page);

export const creation = {
  unifi: "gateway",
  profiles: "profile",
  feeds: "feed",
  bundles: "bundle",
  providers: "feed provider",
  lookups: "lookup provider",
  upstreams: "upstream",
  groups: "upstream group",
  zones: "forward zone",
  stores: "trust store",
  proxies: "proxy",
  secrets: "secret",
  queues: "SQS queue",
  plugins: "plugin",
} as const;

export function newKind(page: string): string | undefined {
  return Object.hasOwn(creation, page) ? creation[page as keyof typeof creation] : undefined;
}

export const pages = {
  overview: "Overview",
  settings: "Settings",
  health: "System status",
  browser: "Browser integration",
  admin: "Administration",
  diagnostics: "Diagnostics",
  ids: "IDS integration",
  ca: "LAN CA",
  backup: "Backup and recovery",
  plugins: "Plugins",
  queries: "Queries",
  alerts: "Alerts",
  clients: "Client Devices",
  unifi: "UniFi Devices",
  networks: "Networks",
  profiles: "Profiles",
  feeds: "Feeds",
  bundles: "Bundles",
  ...catalogPages,
} as const;

export type Page = keyof typeof pages;
export type List = Exclude<
  Page,
  "admin" | "diagnostics" | "overview" | "settings" | "health" | "browser" | "ids" | "ca" | "backup"
>;

export const LIVE_FILTER_KEYS = [
  "state",
  "type",
  "severity",
  "area",
  "window",
  "process",
  "component",
  "from",
  "to",
  "parentFrom",
  "parentTo",
  "edge",
  "device",
  "exclude_device",
  "source_addr",
  "qname",
  "match",
  "decision",
  "network",
  "profile",
  "bundle",
  "would_block",
  "lookup_provider",
  "show",
  "category",
  "purpose",
  "feed",
  "connection",
  "temporary",
  "protocol",
  "origin",
  "strategy",
  "proxy",
  "group",
  "sort",
] as const;
export type LiveFilterKey = (typeof LIVE_FILTER_KEYS)[number];
export type LiveFilters = Partial<Record<LiveFilterKey, string>>;

/** Filters that only these pages know: they are neither read nor written on another. */
const FILTER_PAGES: Partial<Record<LiveFilterKey, readonly Page[]>> = {
  connection: ["clients"],
  temporary: ["clients"],
  feed: ["bundles"],
  protocol: ["upstreams", "proxies"],
  origin: ["upstreams", "secrets"],
  strategy: ["groups"],
  proxy: ["groups", "queues"],
  group: ["profiles", "zones"],
  // The lists that Core gives whole.
  sort: [
    "clients", "unifi", "networks", "profiles", "bundles", "feeds", "providers", "lookups", "upstreams", "groups",
    "zones", "stores", "proxies", "secrets", "queues", "plugins",
  ],
};

/**
 * What a page or a tab of the inspector shows besides the list's filters. Each address holds only what its own
 * page and tab know, and it goes when another record opens.
 */
const VIEW_KEYS = {
  overview: { Overview: ["decision"] },
  browser: { Overview: ["profile", "list"] },
  clients: { Activity: ["decision"] },
  unifi: { Activity: ["traffic", "decision"] },
  profiles: { Overview: ["decision"] },
  feeds: { Records: ["find", "kind"], History: ["update"] },
  providers: { Files: ["find", "status"] },
  lookups: { Overview: ["decision"] },
  bundles: { Feeds: ["order"], Duplicate: ["order"], Safety: ["finding"] },
  upstreams: { Overview: ["source"] },
  groups: { Overview: ["source"] },
} as const satisfies Partial<Record<Page, Record<string, readonly string[]>>>;
type TabKeys<T> = T extends unknown ? T[keyof T] : never;
export type ViewKey = Extract<TabKeys<(typeof VIEW_KEYS)[keyof typeof VIEW_KEYS]>, readonly unknown[]>[number];
export type ViewState = Partial<Record<ViewKey, string>>;

/** Pages without records show their view themselves, the others in the inspector. */
const PAGE_VIEWS = new Set<Page>(["overview", "browser"]);

/** What an address calls a key of the filters or the view, where that isn't its name in code. */
const ADDRESS_KEYS: Partial<Record<LiveFilterKey | ViewKey, string>> = {
  edge: "gateway",
  source: "gateway",
  parentFrom: "parent_from",
  parentTo: "parent_to",
};
const addressKey = (key: LiveFilterKey | ViewKey) => ADDRESS_KEYS[key] ?? key;

export function viewKeys(page: Page, id: string | undefined, tab = "Overview"): readonly ViewKey[] {
  if (!id && !PAGE_VIEWS.has(page)) return [];
  return (VIEW_KEYS as Partial<Record<Page, Partial<Record<string, readonly ViewKey[]>>>>)[page]?.[tab] ?? [];
}

export function readView(params: URLSearchParams, keys: readonly ViewKey[]): ViewState | undefined {
  const found = keys.flatMap((key) => {
    const value = params.get(addressKey(key));
    return value ? [[key, value]] : [];
  });
  return found.length > 0 ? (Object.fromEntries(found) as ViewState) : undefined;
}

export function writeView(params: URLSearchParams, keys: readonly ViewKey[], view: ViewState | undefined) {
  for (const key of keys) {
    const value = view?.[key];
    if (value) params.set(addressKey(key), value);
  }
}

export type LinkProps = { href: string; onClick: MouseEventHandler<HTMLAnchorElement> };
type Navigation<T extends unknown[]> = ((...args: T) => void) & { link: (...args: T) => LinkProps };
export type Go = Navigation<
  [
    page: Page,
    id?: string,
    search?: string,
    tab?:
      | "Settings"
      | "Files"
      | "Records"
      | "Feeds"
      | "History"
      | "Safety"
      | "Recorded evidence"
      | "Activity"
      | "Performance"
      | "Timeline",
    field?: string,
    filters?: LiveFilters,
  ]
> & {
  /** Leaves a record that was deleted for its list, as that was. Back doesn't open the record again. */
  list: () => void;
};
export type SelectTab = Navigation<[tab: string, view?: ViewState]>;
export type SelectCopy = Navigation<[recordId: string | null, replace?: boolean]>;

export const groups: [string, Page[]][] = [
  ["Workspace", ["overview", "queries", "alerts"]],
  ["Network", ["clients", "unifi", "networks"]],
  ["Protection", ["profiles", "feeds", "bundles"]],
];

export const sections: [string, Page[]][] = [
  ["Protection", ["providers", "lookups", "browser", "ids"]],
  ["DNS", ["upstreams", "groups", "zones", "stores", "ca"]],
  ["System", ["health", "diagnostics", "settings", "admin", "backup", "plugins", "proxies", "secrets", "queues"]],
];

export const phoneLinks: Page[] = ["overview", "queries", "alerts", "clients", "unifi"];
export const moreLinks = groups.flatMap(([, items]) => items).filter((p) => !phoneLinks.includes(p));

export const titles: Record<List, string> = {
  ...catalogPages,
  clients: "Client details",
  unifi: "Device details",
  networks: "Network details",
  queries: "Query details",
  alerts: "Alert details",
  profiles: "Profile details",
  feeds: "Feed details",
  bundles: "Bundle details",
  plugins: "Plugin details",
};

export function isManagement(page: Page): boolean {
  return sections.some(([, items]) => items.includes(page));
}

export function shouldResetManageMode(from: Page, to: Page): boolean {
  return from !== to && (!isManagement(from) || !isManagement(to));
}

export function hasTable(page: Page): page is List {
  return Object.hasOwn(titles, page);
}

export const routeModes = new Map<string, string>([
  ["settings", "Settings"],
  ["activity", "Activity"],
  ["performance", "Performance"],
  ["records", "Records"],
  ["feeds", "Feeds"],
  ["files", "Files"],
  ["timeline", "Timeline"],
  ["evidence", "Recorded evidence"],
  ["history", "History"],
  ["safety", "Safety"],
  ["assignments", "Assignments"],
  // The form for a copy of the record, over its settings.
  ["duplicate", "Duplicate"],
]);

export const tabPaths = new Map<string, string>([...routeModes].map(([path, label]) => [label, path]));

export const alertTone = { critical: "red", warning: "amber", info: "blue" } as const;
export const severityRank = { critical: 3, warning: 2, info: 1 } as const;

export const names: Record<string, string> = {
  allow: "Allowed",
  block: "Blocked",
  refused: "Refused",
  servfail: "Failed",
  rewrite: "Rewritten",
  reference: "Reference",
  lookup_scope: "Lookup scope",
  ids: "IDS",
  ignore: "Ignore",
};

export const countLabel = (n: number, singular: string) => `${n} ${singular}${n === 1 ? "" : "s"}`;
export const lowerLabel = (label: string) => label.replace(/\b[A-Z][a-z]+\b/g, (word) => word.toLowerCase());
export const bundlePurpose = (p?: string) => ({ allow: "Allow", block: "Block" })[p ?? "block"] || names[p ?? "block"] || (p ?? "block");
export const fmt = (n: number) => n.toLocaleString("en-US");

export function age(t?: string | number | null, at = Date.now()): string {
  if (!t) return "—";
  const ms = typeof t === "string" ? Date.parse(t) : t * 1000;
  const minutes = Math.floor(Math.abs(at - ms) / 60000);
  if (minutes < 1) return "Just now";
  let span = `${Math.floor(minutes / 1440)}d`;
  if (minutes < 60) span = `${minutes}m`;
  else if (minutes < 1440) span = `${Math.floor(minutes / 60)}h`;
  return ms > at ? `in ${span}` : `${span} ago`;
}

export function memory(b: number): string {
  if (b === 0) return "0 MB";
  if (b < 10000) return "<0.01 MB";
  return (b / 1e6).toFixed(2) + " MB";
}

// Let the browser handle new tabs, new windows and the link context menu.
export function link(href: string, activate: MouseEventHandler<HTMLAnchorElement>): LinkProps {
  return {
    href: hrefOf(href),
    onClick(event) {
      if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      activate(event);
    },
  };
}

export const TIME_SCOPED_PAGES = new Set<Page>(["overview", "health", "unifi", "clients", "profiles", "lookups", "plugins"]);

/** Pages with a search of their own, kept in the address. The global search finds the records of the others. */
export const SEARCH_PAGES: ReadonlySet<Page> = new Set<Page>(["queries", "alerts", "clients", "diagnostics"]);

/** Pages whose address says more than their short name in code. */
const PAGE_PATHS: Partial<Record<Page, string>> = {
  clients: "client-devices",
  unifi: "unifi-devices",
  providers: "feed-providers",
  lookups: "lookup-providers",
  browser: "browser-integration",
  ids: "ids-integration",
  groups: "upstream-groups",
  zones: "forward-zones",
  stores: "trust-stores",
  queues: "sqs-queues",
  ca: "lan-ca",
  health: "status",
  admin: "administration",
};
const pagePath = (page: Page) => PAGE_PATHS[page] ?? page;
const PAGE_BY_PATH = new Map((Object.keys(pages) as Page[]).map((page) => [pagePath(page), page]));

/** The id of a route that adds a record, at `/<list>/new`. No record can have it. */
export const CREATE_ID = "$new";

export type DiagSourceRef = { kind: "core"; id: "core" } | { kind: "edge"; id: string };

/** Route/picker prefix that distinguishes a gateway diagnostic source (even id `"core"`) from Core. */
export const DIAG_EDGE_PREFIX = "edge:";

export function diagEdgeRouteId(edgeId: string): string {
  return `${DIAG_EDGE_PREFIX}${edgeId}`;
}

export function diagSourceRouteId(ref: DiagSourceRef): string {
  return ref.kind === "core" ? "core" : diagEdgeRouteId(ref.id);
}

export function parseDiagSourceId(raw: string | undefined): DiagSourceRef {
  if (!raw || raw === "core") return { kind: "core", id: "core" };
  if (raw.startsWith(DIAG_EDGE_PREFIX)) {
    const id = raw.slice(DIAG_EDGE_PREFIX.length);
    return id ? { kind: "edge", id } : { kind: "core", id: "core" };
  }
  return { kind: "edge", id: raw };
}

export interface LiveRoute {
  page: Page;
  id?: string;
  /** Cross-inventory device lookup (`/devices/<id>`), resolved against Core's known devices. */
  deviceResolveId?: string;
  search: string;
  filters?: LiveFilters;
  tab?: string;
  field?: string;
  /** Undefined opens the first copy. Null is an explicit Close copy. */
  copy?: string | null;
  view?: ViewState;
  notFound?: string;
  range?: TimeSpan;
}

export function cleanLiveFilters(raw?: LiveFilters): LiveFilters | undefined {
  if (!raw) return undefined;
  const out: LiveFilters = {};
  for (const key of LIVE_FILTER_KEYS) {
    const value = raw[key];
    if (typeof value === "string" && value.length > 0) out[key] = value;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/** Pages whose address says what they show in its query, as they have no records of their own. */
const CHOICE_KEYS: Partial<Record<Page, LiveFilterKey>> = { diagnostics: "edge", ids: "bundle" };

/** What the address calls the keys that the page or its view uses itself. No filter is read from them. */
export function ownKeys(page: Page, view: readonly ViewKey[]): ReadonlySet<string> {
  const choice = CHOICE_KEYS[page];
  return new Set([...view, ...(choice ? [choice] : [])].map(addressKey));
}

function isRangeFilterKey(key: LiveFilterKey): boolean {
  return key === "window" || key === "from" || key === "to";
}

/** The filters that an address of the page can hold, except for those that the page or its view uses itself. */
function filterKeys(page: Page, view: readonly ViewKey[]): LiveFilterKey[] {
  const timeScoped = TIME_SCOPED_PAGES.has(page);
  const own = ownKeys(page, view);
  return LIVE_FILTER_KEYS.filter(
    (key) =>
      !(timeScoped && isRangeFilterKey(key)) &&
      (FILTER_PAGES[key]?.includes(page) ?? true) &&
      !own.has(addressKey(key)),
  );
}

function readLiveFilters(params: URLSearchParams, keys: readonly LiveFilterKey[]): LiveFilters | undefined {
  const filters: LiveFilters = {};
  for (const key of keys) {
    const value = params.get(addressKey(key));
    if (value) filters[key] = value;
  }
  return Object.keys(filters).length > 0 ? filters : undefined;
}

export function decodeSegment(segment: string | undefined): string | undefined {
  if (!segment) return undefined;
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function trimSlashes(value: string): string {
  let start = 0;
  while (start < value.length && value[start] === "/") start++;
  let end = value.length;
  while (end > start && value[end - 1] === "/") end--;
  return value.slice(start, end);
}

/** The pages whose records can be duplicated. */
const LIVE_DUPLICATE_PAGES: ReadonlySet<Page> = new Set<Page>(["profiles", "groups", "upstreams", "bundles", "lookups", "providers", "zones", "proxies"]);

export const LIVE_CREATE_PAGES: ReadonlySet<Page> = new Set<Page>([
  "unifi",
  "profiles",
  "zones",
  "secrets",
  "stores",
  "proxies",
  "queues",
  "bundles",
  "feeds",
  "providers",
  "lookups",
  "upstreams",
  "groups",
  "plugins",
]);

/** What opens over a list in a panel, at `/<list>/new` or `/<list>/import`. */
export type PanelKind = "New" | "Import";
export const PANEL_PAGES: Partial<Record<Page, readonly PanelKind[]>> = {
  bundles: ["New"],
  feeds: ["New", "Import"],
  providers: ["New"],
  lookups: ["New"],
  upstreams: ["New"],
  groups: ["New"],
  plugins: ["New"],
};
const LIVE_STANDALONE_FIELD_PAGES = new Set<Page>(["admin", "ca"]);

function routeQueryState(
  page: Page,
  params: URLSearchParams,
  id?: string,
  tab?: string,
): Pick<LiveRoute, "filters" | "range" | "view"> {
  const keys = viewKeys(page, id, tab);
  const filters = readLiveFilters(params, filterKeys(page, keys));
  const range = TIME_SCOPED_PAGES.has(page) ? parseRangeSearchOptional(params) : undefined;
  const view = readView(params, keys);
  return {
    ...(filters ? { filters } : {}),
    ...(range ? { range } : {}),
    ...(view ? { view } : {}),
  };
}

/** What an address says besides its search, filters and view. The console and its demo share it. */
export type RoutePath = { page: Page; id?: string; tab?: string; field?: string; copy?: string };

/** The panel that adds a record to the page's list. Core gives no new record the id `new`, nor a feed `import`. */
function panelAt(page: Page, name: string | undefined): PanelKind | undefined {
  if (!LIVE_CREATE_PAGES.has(page)) return undefined;
  return name === "new" ? "New" : PANEL_PAGES[page]?.find((kind) => kind.toLowerCase() === name);
}

/** What a page of `CHOICE_KEYS` shows, by its address. */
function readChoice(page: Page, key: LiveFilterKey, params: URLSearchParams): RoutePath {
  const chosen = params.get(addressKey(key)) || undefined;
  return { page, id: chosen && page === "diagnostics" ? diagEdgeRouteId(chosen) : chosen };
}

/** Undefined when no page has the address. */
export function readPath(pathname: string, params: URLSearchParams): RoutePath | undefined {
  const segments = trimSlashes(pathname).split("/").map(decodeSegment);
  const [first, second, third, fourth] = segments;
  const page = first ? PAGE_BY_PATH.get(first) : "overview";
  if (!page) return undefined;
  const choice = CHOICE_KEYS[page];
  if (choice) return second ? undefined : readChoice(page, choice, params);
  const panel = segments.length === 2 ? panelAt(page, second) : undefined;
  if (panel) return { page, id: CREATE_ID, tab: panel === "New" ? undefined : panel };
  if (LIVE_STANDALONE_FIELD_PAGES.has(page)) return { page, field: second };
  if (page === "settings") return { page, id: second, field: third };
  return recordPath(page, second, third, fourth);
}

function recordPath(page: Page, id?: string, mode?: string, detail?: string): RoutePath {
  return {
    page,
    id,
    tab: mode ? routeModes.get(mode) : undefined,
    field: mode === "settings" ? detail : undefined,
    copy: page === "alerts" && mode === "evidence" ? detail : undefined,
  };
}

/** The pages that 1.0.5 had at another path. `currentAddress` and `currentPath` read only its addresses. */
// until-floor: 1.0.6
const OLD_PATHS = new Map<string | undefined, string>([
  ["clients", "client-devices"],
  ["unifi", "unifi-devices"],
  ["ids", "ids-integration"],
  ["admin", "administration"],
  // This one stays: every browser extension opens it.
  ["browser", "browser-integration"],
]);

/** The path of an address of 1.0.5 today. It moves what is in the query now. */
function currentPath(segments: string[], params: URLSearchParams): string[] {
  const [first, second, third] = segments;
  if (first === "new") {
    const list = second === "gateway" ? "unifi-devices" : second;
    const page = list && PAGE_BY_PATH.get(list);
    const name = third ?? "new";
    return page && segments.length <= 3 && panelAt(page, name) ? [list, name] : segments;
  }
  if (first === "diagnostics" && second === "core") return [first];
  if (first === "diagnostics" && second === "gateways" && third) {
    params.set("gateway", decodeSegment(third) ?? third);
    return [first];
  }
  if (first === "ids" && second) {
    params.set("bundle", decodeSegment(second) ?? second);
    return ["ids-integration"];
  }
  const path = OLD_PATHS.get(first);
  return path ? [path, ...segments.slice(1)] : segments;
}

/** An address of 1.0.5 as it is today, and any other one as it is. */
export function currentAddress({ pathname, search }: Pick<Location, "pathname" | "search">): Pick<Location, "pathname" | "search"> {
  const params = new URLSearchParams(search);
  const old = trimSlashes(pathname).split("/");
  const path = currentPath(old, params);
  const oldKeys = Object.entries(ADDRESS_KEYS).filter(([key]) => params.has(key));
  for (const [key, name] of oldKeys) {
    if (!params.has(name)) params.set(name, params.get(key) ?? "");
    params.delete(key);
  }
  if (path === old && oldKeys.length === 0) return { pathname, search };
  return { pathname: "/" + path.join("/"), search: queryOf(params) };
}

export function readLiveRoute(loc: Pick<Location, "pathname" | "search"> = pageAddress()): LiveRoute {
  const address = currentAddress(loc);
  const rawPath = trimSlashes(address.pathname);
  const params = new URLSearchParams(address.search);
  const term = params.get("q") ?? "";

  const [first, device, ...rest] = rawPath.split("/");
  if (first === "devices" && device && rest.length === 0) {
    return {
      page: "clients",
      deviceResolveId: decodeSegment(device),
      search: term,
      ...routeQueryState("clients", params),
    };
  }

  const path = readPath(rawPath, params);
  if (!path || (path.tab === "Duplicate" && !LIVE_DUPLICATE_PAGES.has(path.page))) {
    const range = parseRangeSearchOptional(params);
    return { page: "overview", search: "", ...(range ? { range } : {}), notFound: "/" + rawPath };
  }
  const { page, id, tab, field, copy: pathCopy } = path;
  const search = SEARCH_PAGES.has(page) ? term : "";
  const closed = page === "alerts" && tab === "Recorded evidence" && params.get("copy") === "none";
  const copy = pathCopy ?? (closed ? null : undefined);
  return {
    page,
    id,
    tab,
    ...(field ? { field } : {}),
    ...(copy !== undefined ? { copy } : {}),
    search,
    ...routeQueryState(page, params, id, tab),
  };
}

/** A preset says enough for an address: its exact times stay with the browser's history entry. */
function addressFilters(page: Page, filters: LiveFilters | undefined): LiveFilters | undefined {
  if (page !== "queries" || !filters?.window || filters.parentFrom || filters.parentTo) return filters;
  const { from: _from, to: _to, window, ...rest } = filters;
  return window === `${DEFAULT_PRESET_HOURS}h` ? rest : { ...rest, window };
}

function liveQueryString({ page, id, tab, search, filters, range, view }: LiveRoute, closed: boolean): string {
  const params = new URLSearchParams();
  const keys = viewKeys(page, id, tab);
  writeChoice(params, page, id);
  if (search) params.set("q", search);
  if (closed) params.set("copy", "none");
  const shown = addressFilters(page, filters);
  for (const key of filterKeys(page, keys)) {
    const value = shown?.[key];
    if (value) params.set(addressKey(key), value);
  }
  writeView(params, keys, view);
  if (TIME_SCOPED_PAGES.has(page) && range) writeRangeSearch(params, range);
  return queryOf(params);
}

/** What an address leaves readable that needs no encoding there. */
const readable = (encoded: string) => encoded.replaceAll("%3A", ":").replaceAll("%2C", ",");

function queryOf(params: URLSearchParams): string {
  const query = readable(params.toString());
  return query ? "?" + query : "";
}

/** Writes what a page of `CHOICE_KEYS` shows. Diagnostics shows Core's log without a choice. */
export function writeChoice(params: URLSearchParams, page: Page, id: string | undefined) {
  const choice = CHOICE_KEYS[page];
  const chosen = page === "diagnostics" ? gatewayOf(id) : id;
  if (choice && chosen) params.set(addressKey(choice), chosen);
}

function gatewayOf(source: string | undefined): string | undefined {
  const { kind, id } = parseDiagSourceId(source);
  return kind === "edge" ? id : undefined;
}

/**
 * Clients, UniFi devices and networks are known by their gateway and an ID. The ID says enough in an
 * address: a UniFi ID, or a MAC address where UniFi gave none. The page that opens finds the gateway.
 */
function addressId(page: Page, id: string): string {
  if (page === "clients") return id.slice(id.indexOf("|") + 1);
  if (page === "unifi" && id.startsWith("dev:")) return id.slice(id.indexOf(":", "dev:".length) + 1);
  return page === "networks" ? id.slice(id.indexOf(":") + 1) : id;
}

function liveFourthSegment(
  page: Page,
  mode: string | undefined,
  field: string | undefined,
  copy: string | undefined,
): string | undefined {
  if (mode === "settings") return field;
  if (page === "alerts" && mode === "evidence") return copy;
  return undefined;
}

function pathSegments({ page, id, tab, field, copy }: RoutePath): (string | undefined)[] {
  const path = pagePath(page);
  if (CHOICE_KEYS[page]) return [path];
  if (id === CREATE_ID && LIVE_CREATE_PAGES.has(page)) return [path, tab?.toLowerCase() ?? "new"];
  if (LIVE_STANDALONE_FIELD_PAGES.has(page)) return [path, field];
  if (page === "settings") return [path, id, field];
  // `/<list>/new` adds a record. One of 1.0.5 can have that id, and a plugin can.
  const mode = tabPaths.get(tab ?? "") ?? (id === "new" ? "overview" : undefined);
  return [path, id, mode, liveFourthSegment(page, mode, field, copy)];
}

/** The path of a route, with its id as it is. */
export function writePath(route: RoutePath): string {
  const parts = pathSegments(route).filter((s): s is string => Boolean(s));
  return "/" + parts.map((segment) => readable(encodeURIComponent(segment))).join("/");
}

export function livePathOf(route: LiveRoute): string {
  const { page, id, deviceResolveId, tab, field, copy } = route;
  const closed = page === "alerts" && tab === "Recorded evidence" && copy === null;
  const query = liveQueryString(route, closed);
  if (deviceResolveId) {
    return `/devices/${encodeURIComponent(deviceResolveId)}` + query;
  }
  return writePath({ page, id: id && addressId(page, id), tab, field, copy: copy ?? undefined }) + query;
}

export function navigationIndex(state: unknown): number | undefined {
  if (state && typeof state === "object" && "picketIndex" in state && typeof state.picketIndex === "number") {
    return state.picketIndex;
  }
  return undefined;
}
