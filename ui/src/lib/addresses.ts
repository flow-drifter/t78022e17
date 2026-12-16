// The addresses the browser shows. Inside, the open tab of a page is search state (`tab`, and
// `step` for the part of Settings that is open), so a page and its draft stay as they are while
// its tab changes. In the address they are places: `/profiles/guests/settings/firewall`. The
// router translates each way (`createRouter`'s `rewrite`), so a `Link` names a tab as any other
// search and no link spells an address.
import { EDGE_TABS } from "@/features/edges/search";
import { BUNDLE_TABS, FEED_TABS, LOOKUP_TABS, PROVIDER_TABS } from "@/features/lists/search";
import { SETTINGS_TABS } from "@/features/settings/tabs";
import { parseStep } from "./step";

/** The pages with tabs, by the first word of their path: how many ids follow it, and the tabs. */
const PAGES: Record<string, { ids: number; tabs: readonly string[] } | undefined> = {
  profiles: { ids: 1, tabs: ["settings", "history"] },
  bundles: { ids: 1, tabs: BUNDLE_TABS },
  feeds: { ids: 1, tabs: [...FEED_TABS, "overview"] },
  "feed-providers": { ids: 1, tabs: PROVIDER_TABS },
  "lookup-providers": { ids: 1, tabs: LOOKUP_TABS },
  edges: { ids: 1, tabs: EDGE_TABS },
  "client-devices": { ids: 2, tabs: ["activity"] },
  // A gateway's page is its edge's.
  "unifi-devices": { ids: 2, tabs: EDGE_TABS },
  // An alert's id is a number, so no alert is at a tab's address.
  alerts: { ids: 0, tabs: ["lists", "health"] },
  settings: { ids: 0, tabs: SETTINGS_TABS.map((t) => t.id) },
};

/** The edges that wait for approval: `/edges/waiting` would be the edge with that id. */
const WAITING = "/waiting-edges";

const wordsOf = (pathname: string) => pathname.split("/").filter(Boolean);

/** The address's search with `tab` and `step` replaced; the rest stays as it is written. */
function withPlace(search: string, place: string[]): string {
  const rest = search.slice(1).split("&").filter((p) => p !== "" && !/^(tab|step)=/.test(p));
  const all = [...place, ...rest].join("&");
  return all && `?${all}`;
}

/** The address as the routes read it. */
export function addressIn({ url }: { url: URL }): URL | undefined {
  if (url.pathname === WAITING) {
    url.pathname = "/edges";
    url.search = withPlace(url.search, ["tab=waiting"]);
    return url;
  }
  const words = wordsOf(url.pathname);
  const page = PAGES[words[0] ?? ""];
  if (!page) return undefined;
  const [tab, step, ...more] = words.slice(1 + page.ids);
  if (tab === undefined || !page.tabs.includes(tab) || more.length > 0) return undefined;
  if (step !== undefined && (tab !== "settings" || parseStep(step) === undefined)) return undefined;
  url.pathname = `/${words.slice(0, 1 + page.ids).join("/")}`;
  url.search = withPlace(url.search, step === undefined ? [`tab=${tab}`] : [`tab=${tab}`, `step=${step}`]);
  return url;
}

/** The address as the browser shows it. */
export function addressOut({ url }: { url: URL }): URL | undefined {
  const tab = url.searchParams.get("tab");
  if (tab === null) return undefined;
  if (url.pathname === "/edges" && tab === "waiting") {
    url.pathname = WAITING;
    url.search = withPlace(url.search, []);
    return url;
  }
  const words = wordsOf(url.pathname);
  const page = PAGES[words[0] ?? ""];
  if (words.length !== 1 + (page?.ids ?? 0) || !page?.tabs.includes(tab)) return undefined;
  const step = tab === "settings" ? parseStep(url.searchParams.get("step")) : undefined;
  url.pathname = `/${[...words, tab, ...(step === undefined ? [] : [step])].join("/")}`;
  url.search = withPlace(url.search, []);
  return url;
}
