// A little state over core's captured answers, for the network features' tests: the edges, the
// listeners and each edge's status, as a core that keeps what it is sent.
import fixtures from "@/test/fixtures/core.json";
import { atPath, differing, putPath } from "@/test/helpers";
import { edgeIntentView, edgeView } from "@/test/local-core";
import { bindConflict } from "@/test/listener-core";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import type { EdgeStatusView } from "@/api/types";

export type Rec = Record<string, unknown>;
const fx = fixtures as unknown as Record<string, unknown>;

export const page = (items: unknown[]) => ({ items, next_cursor: null });

/** The captured edge (`gw <img …>`, UniFi, never connected) and its status. */
export const EDGE_ID = "e-cacc845b";
export const EDGE: Rec = (fx["/edges"] as { items: Rec[] }).items[0] ?? {};
export const STATUS = fx[`/edges/${EDGE_ID}/status`] as Rec;
export const LISTENER: Rec = (fx["/listeners"] as { items: Rec[] }).items[0] ?? {};
/** The configuration core names for the captured edge. */
export const CONFIG = "4e57178fce5a9920a6cf6b444ac7f623271697a92fe26aa47fa812c177d65552";

export const HELLO = {
  addr: "192.168.1.1:50000",
  allowed_binds: ["*"],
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
export function edgeStatus(over: Rec = {}, opts: { applied?: boolean; binds?: string[] | null; edge?: string; name?: string } = {}): EdgeStatusView {
  const applied = opts.applied ?? true;
  const named = (STATUS.named as Rec[]).map((n) => ({ ...n, active_at: applied ? "2026-11-23T10:41:05Z" : null }));
  return {
    ...STATUS,
    edge: opts.edge ?? EDGE_ID,
    name: opts.name ?? (STATUS.name as string),
    online: true,
    last_seen: "2026-11-23T10:41:30Z",
    hello: opts.binds === null ? null : { ...HELLO, allowed_binds: opts.binds ?? ["*"] },
    session: { addr: "192.168.1.1:50000", since: "2026-11-23T10:41:00Z", boot: "b1" },
    named,
    ...over,
  } as unknown as EdgeStatusView;
}

/** `EdgeStatusView.release_state` (#184): what the edge runs, what core offers it, and what core says is next. */
export function releaseState(running: string | null, offered: string | null, next: EdgeStatusView["release_state"]["next"]): EdgeStatusView["release_state"] {
  const relation = next === "none" ? (running && offered ? "same" : "unknown") : next === "downgrade" ? "edge_newer" : next === "updates_disabled" ? "edge_older" : "edge_older";
  return { core_version: offered ?? "0.1.0", offered, running, relation, next };
}

interface Inventory {
  state?: string;
  truncated?: boolean;
  items?: { name: string; addresses?: string[] }[];
}

/** What a draft needs that a current report does not list. */
function absentFrom(inv: Inventory, bind: string, interfaces: string[]): { code: string; detail: string }[] {
  const items = inv.items ?? [];
  const absent = interfaces.filter((name) => !items.some((i) => i.name === name)).map((detail) => ({ code: "interface_missing", detail }));
  const ip = /^\[?([^\]]+)\]?:\d+$/.exec(bind)?.[1] ?? "";
  const needsAddress = ip !== "" && !/^(0\.0\.0\.0|[0:]+|127\.\d+\.\d+\.\d+|::1)$/.test(ip);
  const held = items.some((i) => (i.addresses ?? []).some((a) => a.split("/")[0] === ip));
  return needsAddress && !held ? [...absent, { code: "address_missing", detail: ip }] : absent;
}

/**
 * Core's check of a listener draft on one edge (edges/interfaces.rs `check_listener`), from the
 * edge's status as a test holds it: the bind against the hello's `allowed_binds`, and, only with
 * a current inventory (`interfaces.state: "ok"`), the names and the address against it. A report
 * that is cut short proves nothing missing. `taken`: the id of another listener whose
 * address overlaps it on the edge (`bindConflict`).
 */
export function listenerFit(draft: { bind?: string; interfaces?: string[] }, status: Rec | undefined, taken?: string) {
  const hello = status?.hello as { allowed_binds?: string[] } | null | undefined;
  const inv = (status?.interfaces as Inventory | undefined) ?? { state: "never", items: [] };
  const bind = draft.bind ?? "";
  const problems: { code: string; detail: string }[] = [];
  if (hello && !(hello.allowed_binds ?? []).some((b) => b === "*" || b === bind)) problems.push({ code: "bind_not_permitted", detail: bind });
  const absent = inv.state === "ok" ? absentFrom(inv, bind, draft.interfaces ?? []) : [];
  if (!inv.truncated) problems.push(...absent);
  if (taken !== undefined) problems.push({ code: "bind_conflict", detail: taken });
  const known = inv.state === "ok" && absent.length === 0 ? "ok" : "unknown";
  return { state: problems.length > 0 ? "problem" : known, inventory: inv.state ?? "never", problems };
}

/** A second edge, on Debian. */
export const EDGE_B = { ...EDGE, id: "e-b", name: "Office", platform: "debian", key: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", listeners: [], status: { edge: "e-b", online: true, conditions: [], last_seen: "2026-11-23T10:41:30Z" } };

export interface NetworkCore {
  edges: Rec[];
  listeners: Rec[];
  statuses: Record<string, unknown>;
}

/** A core that keeps its edges and listeners; `statuses` by edge id (default: the captured one). */
export function networkCore(start: Partial<NetworkCore> = {}, extra: Route[] = []) {
  const state: NetworkCore = {
    edges: start.edges ?? [EDGE],
    listeners: start.listeners ?? [LISTENER],
    statuses: start.statuses ?? { [EDGE_ID]: STATUS },
  };
  const id = (c: Call) => decodeURIComponent(c.path.split("/")[2] ?? "");
  // What each edge saved here stores (#71), with the entity it was saved as.
  const intents = new Map<string, { intent: Rec; entity: Rec }>();
  const resolvedOf = (edge: string) => {
    const e = state.edges.find((x) => x.id === edge);
    if (!e) return reply(404, { error: { code: "not_found", message: "no such edge" } });
    const { status: _status, listeners: _listeners, ...now } = e;
    const saved = intents.get(edge);
    if (!saved) return edgeView(e);
    let intent = saved.intent;
    for (const p of differing(saved.entity, now)) intent = putPath(intent, p, atPath(now, p));
    return { ...edgeIntentView(intent), effective: now };
  };
  const withListeners = (e: Rec) => ({ ...e, listeners: state.listeners.filter((l) => ((l.edges as string[] | undefined) ?? []).includes(e.id as string)).map((l) => l.id) });
  const routes: Route[] = [
    ...extra,
    {
      method: "POST",
      path: "/listener-checks",
      body: (c: Call) => {
        const draft = c.body as { id?: string; bind?: string; interfaces?: string[]; edges?: string[] };
        const ids = [...new Set(draft.edges?.length ? draft.edges : state.edges.map((e) => e.id as string))].sort();
        return { edges: ids.map((edge) => ({ edge, name: (state.edges.find((e) => e.id === edge)?.name as string | undefined) ?? null, ...listenerFit(draft, state.statuses[edge] as Rec | undefined, bindConflict(state.listeners as { id?: string; bind?: string; edges?: string[] }[], draft, edge)?.id) })) };
      },
    },
    {
      method: "POST",
      path: /^\/edges\/[^/]+\/interface-checks$/,
      body: (c: Call) => {
        const inv = (state.statuses[id(c)] as EdgeStatusView | undefined)?.interfaces;
        const names = Object.fromEntries((c.body as { names: string[] }).names.map((name) => {
          if (inv?.state !== "ok") return [name, "unknown"];
          if (inv.items.some((i) => i.name === name)) return [name, "ok"];
          return [name, inv.truncated ? "unknown" : "problem"];
        }));
        return { inventory: inv?.state ?? "never", names };
      },
    },
    { method: "GET", path: "/listeners", pure: true, body: () => page(state.listeners) },
    { method: "GET", path: /^\/listeners\/[^/]+$/, body: (c: Call) => state.listeners.find((x) => x.id === id(c)) },
    {
      method: "PUT",
      path: /^\/listeners\/[^/]+$/,
      body: (c: Call) => {
        state.listeners = state.listeners.map((x) => (x.id === id(c) ? (c.body as Rec) : x));
        return { id: id(c), entity: c.body, warnings: [] };
      },
    },
    {
      method: "POST",
      path: "/listeners",
      body: (c: Call) => {
        state.listeners = [...state.listeners, c.body as Rec];
        return { id: (c.body as Rec).id, entity: c.body, warnings: [] };
      },
    },
    {
      method: "DELETE",
      path: /^\/listeners\/[^/]+$/,
      body: (c: Call) => {
        state.listeners = state.listeners.filter((x) => x.id !== id(c));
        return { id: id(c), entity: null, warnings: [] };
      },
    },
    { method: "GET", path: "/edges", pure: true, body: () => page(state.edges.map(withListeners)) },
    { method: "GET", path: /^\/edges\/[^/]+\/status$/, body: (c: Call) => state.statuses[id(c)] ?? { ...STATUS, edge: id(c), name: (state.edges.find((e) => e.id === id(c))?.name as string | undefined) ?? id(c), listeners: [] } },
    { method: "GET", path: /^\/edges\/(?!pending$)[^/]+$/, body: (c: Call) => { const e = state.edges.find((x) => x.id === id(c)); return e ? withListeners(e) : undefined; } },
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
        const { status: _status, listeners: _listeners, ...entity } = { ...before, ...runs };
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
        // Core drops a deleted edge from every listener's edges (config/store.rs).
        state.listeners = state.listeners.map((l) => ({ ...l, edges: ((l.edges as string[] | undefined) ?? []).filter((e) => e !== id(c)) }));
        return { id: id(c), entity: null, warnings: [] };
      },
    },
  ];
  return { ...mockApi(routes), state };
}
