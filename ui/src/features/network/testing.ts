// A little state over core's captured answers, for the network features' tests: the edges and
// each edge's status, as a core that keeps what it is sent.
import fixtures from "@/test/fixtures/core.json";
import { atPath, differing, putPath } from "@/test/helpers";
import { edgeIntentView, edgeView } from "@/test/local-core";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import type { EdgeStatusView } from "@/api/types";

export type Rec = Record<string, unknown>;
const fx = fixtures as unknown as Record<string, unknown>;

export const page = (items: unknown[]) => ({ items, next_cursor: null });

/** The captured edge (`gw <img …>`, UniFi, never connected) and its status. */
export const EDGE_ID = "e-cacc845b";
/** Its gateway, whose page is the edge's. */
export const GATEWAY_ID = "gw-cacc845b";
export const EDGE: Rec = (fx["/edges"] as { items: Rec[] }).items[0] ?? {};
export const STATUS = fx[`/edges/${EDGE_ID}/status`] as Rec;
/** The configuration core names for the captured edge. */
export const CONFIG = "4e57178fce5a9920a6cf6b444ac7f623271697a92fe26aa47fa812c177d65552";

export const HELLO = {
  addr: "192.168.1.1:50000",
  arch: "aarch64",
  at: "2026-11-23T10:41:00Z",
  boot: "b1",
  edge_version: "0.1.0",
  firmware: "4.1.13",
  firmware_changed_at: null,
  kernel: "5.15",
  mem_total: 3_000_000_000,
  os: "UniFi OS",
  platform: "unifi",
  starts: 1,
  updates_enabled: true,
};

/** An edge's status: online with a hello, and the named versions applied, unless said otherwise. */
export function edgeStatus(over: Rec = {}, opts: { applied?: boolean; edge?: string; name?: string } = {}): EdgeStatusView {
  const applied = opts.applied ?? true;
  const named = (STATUS.named as Rec[]).map((n) => ({ ...n, active_at: applied ? "2026-11-23T10:41:05Z" : null }));
  return {
    ...STATUS,
    edge: opts.edge ?? EDGE_ID,
    name: opts.name ?? (STATUS.name as string),
    online: true,
    last_seen: "2026-11-23T10:41:30Z",
    hello: HELLO,
    session: { addr: "192.168.1.1:50000", since: "2026-11-23T10:41:00Z", boot: "b1" },
    named,
    ...over,
  } as unknown as EdgeStatusView;
}

/** `EdgeStatusView.release_state` (#184): what the edge runs, what core offers it, and what core says is next. */
export function releaseState(running: string | null, offered: string | null, next: EdgeStatusView["release_state"]["next"]): EdgeStatusView["release_state"] {
  let relation: EdgeStatusView["release_state"]["relation"] = next === "downgrade" ? "edge_newer" : "edge_older";
  if (next === "none") relation = running && offered ? "same" : "unknown";
  return { core_version: offered ?? "0.1.0", offered, running, relation, next };
}

/** A second edge, on Debian. */
export const EDGE_B = { ...EDGE, id: "e-b", gateway_id: "gw-b", name: "Office", platform: "debian", key: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", status: { edge: "e-b", online: true, conditions: [], last_seen: "2026-11-23T10:41:30Z" } };

export interface NetworkCore {
  edges: Rec[];
  statuses: Record<string, unknown>;
}

/** A core that keeps its edges; `statuses` by edge id (default: the captured one). */
export function networkCore(start: Partial<NetworkCore> = {}, extra: Route[] = []) {
  const state: NetworkCore = {
    edges: start.edges ?? [EDGE],
    statuses: start.statuses ?? { [EDGE_ID]: STATUS },
  };
  const id = (c: Call) => decodeURIComponent(c.path.split("/")[2] ?? "");
  // What each edge saved here stores (#71), with the entity it was saved as.
  const intents = new Map<string, { intent: Rec; entity: Rec }>();
  const resolvedOf = (edge: string) => {
    const e = state.edges.find((x) => x.id === edge);
    if (!e) return reply(404, { error: { code: "not_found", message: "no such edge" } });
    const { status: _status, gateway_id: _gateway, ...now } = e;
    const saved = intents.get(edge);
    if (!saved) return edgeView(e);
    let intent = saved.intent;
    for (const p of differing(saved.entity, now)) intent = putPath(intent, p, atPath(now, p));
    return { ...edgeIntentView(intent), effective: now };
  };
  const routes: Route[] = [
    ...extra,
    { method: "GET", path: "/edges", pure: true, body: () => page(state.edges) },
    { method: "GET", path: /^\/edges\/[^/]+\/status$/, body: (c: Call) => state.statuses[id(c)] ?? { ...STATUS, edge: id(c), name: (state.edges.find((e) => e.id === id(c))?.name as string | undefined) ?? id(c) } },
    { method: "GET", path: /^\/edges\/(?!pending$)[^/]+$/, body: (c: Call) => state.edges.find((x) => x.id === id(c)) },
    // Core's view of an edge (#71): its intent as saved here, with what was changed behind the
    // page's back (a test's change to `state.edges`) set there too.
    { method: "GET", path: /^\/edges\/(?!pending$)[^/]+\/resolved$/, pure: true, body: (c: Call) => resolvedOf(id(c)) },
    {
      method: "PUT",
      path: /^\/edges\/(?!pending$)[^/]+$/,
      body: (c: Call) => {
        // The body is the edge's intent (#71): kept, and the edge runs with what it resolves to,
        // its settings' objects whole (an edit of one cache field keeps the others).
        const edge = id(c);
        const before = state.edges.find((x) => x.id === edge);
        const runs = edgeIntentView({ ...(c.body as Rec), id: edge }).effective;
        const { status: _status, gateway_id: _gateway, ...entity } = { ...before, ...runs };
        intents.set(edge, { intent: { ...(c.body as Rec), id: edge }, entity });
        state.edges = state.edges.map((x) => (x.id === edge ? { ...x, ...entity } : x));
        return { id: edge, entity, warnings: [] };
      },
    },
    {
      method: "DELETE",
      path: /^\/edges\/(?!pending$)[^/]+$/,
      body: (c: Call) => {
        state.edges = state.edges.filter((x) => x.id !== id(c));
        return { id: id(c), entity: null, warnings: [] };
      },
    },
  ];
  return { ...mockApi(routes), state };
}
