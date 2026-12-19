import type { MouseEventHandler } from "react";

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
  unifi: "edge",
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

export type LinkProps = { href: string; onClick: MouseEventHandler<HTMLAnchorElement> };
type Navigation<T extends unknown[]> = ((...args: T) => void) & { link: (...args: T) => LinkProps };
export type Go = Navigation<
  [page: Page, id?: string, search?: string, tab?: "Settings" | "Files" | "Coverage" | "Records" | "History" | "Recorded evidence", field?: string]
>;
export type SelectTab = Navigation<[tab: string]>;

export const groups: [string, Page[]][] = [
  ["Workspace", ["overview", "queries", "alerts"]],
  ["Network", ["clients", "unifi", "networks"]],
  ["Protection", ["profiles", "feeds", "bundles"]],
];

export const sections: [string, Page[]][] = [
  ["Protection", ["providers", "lookups", "browser", "ids"]],
  ["DNS", ["upstreams", "groups", "zones", "stores", "ca"]],
  ["System", ["health", "diagnostics", "settings", "admin", "backup", "proxies", "secrets", "queues"]],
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
};

export function isManagement(page: Page): boolean {
  return sections.some(([, items]) => items.includes(page));
}

export function hasTable(page: Page): page is List {
  return Object.hasOwn(titles, page);
}

export const routeModes = new Map<string, string>([
  ["settings", "Settings"],
  ["activity", "Activity"],
  ["performance", "Performance"],
  ["records", "Records"],
  ["coverage", "Coverage"],
  ["files", "Files"],
  ["timeline", "Timeline"],
  ["evidence", "Recorded evidence"],
  ["history", "History"],
  ["assignments", "Assignments"],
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
  const minutes = Math.max(0, Math.floor((at - ms) / 60000));
  if (minutes < 1) return "Just now";
  if (minutes < 60) return `${minutes}m ago`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)}h ago`;
  return `${Math.floor(minutes / 1440)}d ago`;
}

const stamp = new Intl.DateTimeFormat("en-GB", {
  day: "2-digit",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

export const queryTime = (t: number | string) => stamp.format(new Date(t)).replace(",", "");

const tick = new Intl.DateTimeFormat("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
export const windowTime = (t: number) => tick.format(t).replace(",", "");

export function memory(b: number): string {
  if (b === 0) return "0 MB";
  if (b < 10000) return "<0.01 MB";
  return (b / 1e6).toFixed(2) + " MB";
}

// Let the browser handle new tabs, new windows and the link context menu.
export function link(href: string, activate: () => void): LinkProps {
  return {
    href,
    onClick(event) {
      if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      activate();
    },
  };
}

export const LIVE_FILTER_KEYS = ["state", "severity", "area", "window", "process"] as const;
export type LiveFilterKey = (typeof LIVE_FILTER_KEYS)[number];
export type LiveFilters = Partial<Record<LiveFilterKey, string>>;

export interface LiveRoute {
  page: Page;
  id?: string;
  search: string;
  filters?: LiveFilters;
  tab?: string;
  notFound?: string;
}

function readLiveFilters(params: URLSearchParams): LiveFilters | undefined {
  const filters: LiveFilters = {};
  for (const key of LIVE_FILTER_KEYS) {
    const value = params.get(key);
    if (value) filters[key] = value;
  }
  return Object.keys(filters).length > 0 ? filters : undefined;
}

function decodeSegment(segment: string | undefined): string | undefined {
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

export function readLiveRoute(loc: Pick<Location, "pathname" | "search"> = window.location): LiveRoute {
  const rawPath = trimSlashes(loc.pathname);
  const rawQuery = loc.search.startsWith("?") ? loc.search.slice(1) : loc.search;
  const params = new URLSearchParams(rawQuery);
  const search = params.get("q") ?? "";
  const filters = readLiveFilters(params);
  if (!rawPath) return { page: "overview", search, filters };

  const [firstRaw = "", secondRaw, thirdRaw] = rawPath.split("/");
  const first = decodeSegment(firstRaw) ?? "";
  const second = decodeSegment(secondRaw);
  const third = decodeSegment(thirdRaw);

  if (!Object.hasOwn(pages, first)) {
    return { page: "overview", search, notFound: "/" + rawPath };
  }
  const page = first as Page;
  return {
    page,
    id: second,
    tab: third ? routeModes.get(third) : undefined,
    search,
    filters,
  };
}

export function livePathOf({ page, id, search, filters, tab }: LiveRoute): string {
  const mode = tab ? tabPaths.get(tab) : undefined;
  const parts = [page, id, mode].filter((s): s is string => Boolean(s)).map(encodeURIComponent);
  const params = new URLSearchParams();
  if (search) params.set("q", search);
  for (const key of LIVE_FILTER_KEYS) {
    const value = filters?.[key];
    if (value) params.set(key, value);
  }
  const qs = params.toString();
  return "/" + parts.join("/") + (qs ? "?" + qs : "");
}
