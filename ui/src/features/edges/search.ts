import { parseStep } from "@/lib/step";
import { parseInvestigationSearch, searchText, type InvestigationSearch } from "@/lib/time-range";

// The URL state of the edge pages, apart from the pages so the route file does not pull their
// code into the first chunk.

export const EDGE_TABS = ["overview", "access", "activity", "traffic", "settings", "unifi", "history", "advanced"] as const;
export type EdgeTab = (typeof EDGE_TABS)[number];

/** The old page's tabs, so its links and bookmarks land on the tab that now holds the content. */
const OLD_TAB: Record<string, EdgeTab> = { system: "traffic", listeners: "overview", events: "history", config: "advanced" };

/** An edge's page: its tab, and the time range of the Traffic tab. The edge is the page itself. */
export interface EdgeSearch extends Omit<InvestigationSearch, "edge"> {
  tab?: EdgeTab;
  /** The part of the Settings tab that is open (`patterns/steps.tsx`). */
  step?: string;
}

export function parseEdgeSearch(s: Record<string, unknown>): EdgeSearch {
  const { edge: _edge, ...range } = parseInvestigationSearch(s);
  const named = searchText(s.tab, 64);
  const tab = named ? (OLD_TAB[named] ?? ((EDGE_TABS as readonly string[]).includes(named) ? (named as EdgeTab) : undefined)) : undefined;
  return { ...range, step: parseStep(s.step), tab: tab === "overview" ? undefined : tab };
}

/** `/edges`: the edges, or the keys waiting for approval. */
export interface EdgesSearch {
  tab?: "waiting";
}

export function parseEdgesSearch(s: Record<string, unknown>): EdgesSearch {
  return { tab: s.tab === "waiting" || s.tab === "pending" ? "waiting" : undefined };
}

/** `/new/edge`: the waiting key to approve, as its `key_path` (the hash in URL-safe base64). */
export interface NewEdgeSearch {
  pending?: string;
}

export function parseNewEdgeSearch(s: Record<string, unknown>): NewEdgeSearch {
  return { pending: searchText(s.pending, 128) };
}

/** The key an edge's settings change is followed under (features/rollout/follow.ts). */
export const edgeFollowKey = (id: string) => `edge:${id}`;
