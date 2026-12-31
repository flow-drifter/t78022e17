import type { MouseEventHandler } from "react";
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
  "connection",
  "temporary",
  "sort",
] as const;
export type LiveFilterKey = (typeof LIVE_FILTER_KEYS)[number];
export type LiveFilters = Partial<Record<LiveFilterKey, string>>;

/** Filters that only these pages know: they are neither read nor written on another. */
const FILTER_PAGES: Partial<Record<LiveFilterKey, readonly Page[]>> = {
  connection: ["clients"],
  temporary: ["clients"],
  sort: ["clients", "networks"],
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
  bundles: { Safety: ["finding"] },
  upstreams: { Overview: ["source"] },
  groups: { Overview: ["source"] },
} as const satisfies Partial<Record<Page, Record<string, readonly string[]>>>;
type TabKeys<T> = T extends unknown ? T[keyof T] : never;
export type ViewKey = Extract<TabKeys<(typeof VIEW_KEYS)[keyof typeof VIEW_KEYS]>, readonly unknown[]>[number];
export type ViewState = Partial<Record<ViewKey, string>>;

/** Pages without records show their view themselves, the others in the inspector. */
const PAGE_VIEWS = new Set<Page>(["overview", "browser"]);

export function viewKeys(page: Page, id: string | undefined, tab = "Overview"): readonly ViewKey[] {
  if (!id && !PAGE_VIEWS.has(page)) return [];
  return (VIEW_KEYS as Partial<Record<Page, Partial<Record<string, readonly ViewKey[]>>>>)[page]?.[tab] ?? [];
}

export function readView(params: URLSearchParams, keys: readonly ViewKey[]): ViewState | undefined {
  const found = keys.flatMap((key) => {
    const value = params.get(key);
    return value ? [[key, value]] : [];
  });
  return found.length > 0 ? (Object.fromEntries(found) as ViewState) : undefined;
}

export function writeView(params: URLSearchParams, keys: readonly ViewKey[], view: ViewState | undefined) {
  for (const key of keys) {
    const value = view?.[key];
    if (value) params.set(key, value);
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
    href,
    onClick(event) {
      if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      activate(event);
    },
  };
}

export const TIME_SCOPED_PAGES = new Set<Page>(["overview", "health", "unifi", "clients", "profiles", "plugins"]);

/** Pages whose address says more than their short name in code. */
const PAGE_PATHS: Partial<Record<Page, string>> = {
  providers: "feed-providers",
  lookups: "lookup-providers",
  groups: "upstream-groups",
  zones: "forward-zones",
  stores: "trust-stores",
  queues: "sqs-queues",
  ca: "lan-ca",
  health: "status",
};
const pagePath = (page: Page) => PAGE_PATHS[page] ?? page;
const PAGE_BY_PATH = new Map((Object.keys(pages) as Page[]).map((page) => [pagePath(page), page]));

/** What `/new/<path>` creates. On UniFi Devices that is a gateway. */
const createPath = (page: Page) => (page === "unifi" ? "gateway" : pagePath(page));

/** Reserved route sentinel for `/new/<path>` creation routes (cannot collide with valid Core slugs). */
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

function isRangeFilterKey(key: LiveFilterKey): boolean {
  return key === "window" || key === "from" || key === "to";
}

/** The filters that an address of the page can hold, except for those that its view uses itself. */
function filterKeys(page: Page, view: readonly ViewKey[]): LiveFilterKey[] {
  const timeScoped = TIME_SCOPED_PAGES.has(page);
  return LIVE_FILTER_KEYS.filter(
    (key) =>
      !(timeScoped && isRangeFilterKey(key)) &&
      (FILTER_PAGES[key]?.includes(page) ?? true) &&
      !(view as readonly string[]).includes(key),
  );
}

function readLiveFilters(params: URLSearchParams, keys: readonly LiveFilterKey[]): LiveFilters | undefined {
  const filters: LiveFilters = {};
  for (const key of keys) {
    const value = params.get(key);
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

/** What opens over a list in a panel at `/new/<path>`, or `/new/<path>/<kind>` for anything but a new record. */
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

function liveRouteField(
  page: Page,
  second?: string,
  third?: string,
  fourth?: string,
): { id?: string; tab?: string; field?: string; copy?: string } {
  if (LIVE_STANDALONE_FIELD_PAGES.has(page)) {
    return { id: undefined, tab: undefined, field: second };
  }
  if (page === "settings") {
    return { id: second, tab: undefined, field: third };
  }
  if (page === "diagnostics" && second === "gateways" && third) {
    return { id: diagEdgeRouteId(third), tab: undefined, field: undefined };
  }
  return {
    id: second,
    tab: third ? routeModes.get(third) : undefined,
    field: third === "settings" ? fourth : undefined,
    copy: page === "alerts" && third === "evidence" ? fourth : undefined,
  };
}

/** The page and panel that `/new/<path>` or `/new/<path>/<kind>` opens. */
function createdAt(segments: readonly string[], path: string | undefined, kind: string | undefined) {
  const page = [...LIVE_CREATE_PAGES].find((p) => createPath(p) === path);
  if (!page || segments.length === 2) return page && { page, tab: undefined };
  const tab = PANEL_PAGES[page]?.find((k) => k !== "New" && k.toLowerCase() === kind);
  return tab && segments.length === 3 ? { page, tab } : undefined;
}

export function readLiveRoute(loc: Pick<Location, "pathname" | "search"> = window.location): LiveRoute {
  const rawPath = trimSlashes(loc.pathname);
  const rawQuery = loc.search.startsWith("?") ? loc.search.slice(1) : loc.search;
  const params = new URLSearchParams(rawQuery);
  const search = params.get("q") ?? "";
  if (!rawPath) {
    return { page: "overview", search, ...routeQueryState("overview", params) };
  }

  const segments = rawPath.split("/");
  const [firstRaw = "", secondRaw, thirdRaw, fourthRaw] = segments;
  const first = decodeSegment(firstRaw) ?? "";
  const second = decodeSegment(secondRaw);
  const third = decodeSegment(thirdRaw);
  const fourth = decodeSegment(fourthRaw);

  const created = first === "new" && createdAt(segments, second, third);
  if (created) return { ...created, id: CREATE_ID, search, ...routeQueryState(created.page, params) };

  if (segments.length === 2 && first === "devices" && second) {
    return {
      page: "clients",
      deviceResolveId: second,
      search,
      ...routeQueryState("clients", params),
    };
  }

  const page = PAGE_BY_PATH.get(first);
  if (!page) {
    const range = parseRangeSearchOptional(params);
    return { page: "overview", search, ...(range ? { range } : {}), notFound: "/" + rawPath };
  }
  const { id, tab, field, copy: pathCopy } = liveRouteField(page, second, third, fourth);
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
  if (search) params.set("q", search);
  if (closed) params.set("copy", "none");
  const shown = addressFilters(page, filters);
  for (const key of filterKeys(page, keys)) {
    const value = shown?.[key];
    if (value) params.set(key, value);
  }
  writeView(params, keys, view);
  if (TIME_SCOPED_PAGES.has(page) && range) writeRangeSearch(params, range);
  const qs = readable(params.toString());
  return qs ? "?" + qs : "";
}

/** What an address leaves readable that needs no encoding there. */
const readable = (encoded: string) => encoded.replaceAll("%3A", ":").replaceAll("%2C", ",");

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

function livePathSegments(
  page: Page,
  id: string | undefined,
  tab: string | undefined,
  field: string | undefined,
  copy: string | undefined,
): (string | undefined)[] {
  const path = pagePath(page);
  if (LIVE_STANDALONE_FIELD_PAGES.has(page)) return [path, field];
  if (page === "settings") return [path, id, field];
  if (page === "diagnostics" && id?.startsWith(DIAG_EDGE_PREFIX)) {
    return [path, "gateways", id.slice(DIAG_EDGE_PREFIX.length)];
  }
  const mode = tab ? tabPaths.get(tab) : undefined;
  return [path, id, mode, liveFourthSegment(page, mode, field, copy)];
}

export function livePathOf(route: LiveRoute): string {
  const { page, id, deviceResolveId, tab, field, copy } = route;
  const closed = page === "alerts" && tab === "Recorded evidence" && copy === null;
  const query = liveQueryString(route, closed);
  if (deviceResolveId) {
    return `/devices/${encodeURIComponent(deviceResolveId)}` + query;
  }
  if (id === CREATE_ID && LIVE_CREATE_PAGES.has(page)) {
    return `/new/${createPath(page)}${tab ? "/" + tab.toLowerCase() : ""}` + query;
  }
  const parts = livePathSegments(page, id, tab, field, copy ?? undefined)
    .filter((s): s is string => Boolean(s))
    .map((segment, i) => readable(encodeURIComponent(i === 1 && segment === id ? addressId(page, segment) : segment)));
  return "/" + parts.join("/") + query;
}

export function navigationIndex(state: unknown): number | undefined {
  if (state && typeof state === "object" && "picketIndex" in state && typeof state.picketIndex === "number") {
    return state.picketIndex;
  }
  return undefined;
}
