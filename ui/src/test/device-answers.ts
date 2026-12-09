// What core says of a device's protection (API-NEEDS A-4), for answers captured before core said
// it, for the mock's `/devices/{key}`, `/devices/{key}/protection` and `/profiles/{id}/reach`, and for the demo:
// worked out from the clients and the default profile served, the way core does (an entry by
// MAC, else by range, else the default). A test that states its own answer keeps it. The matcher
// is passed in: the demo (tsconfig.node.json, no path aliases or JSX) brings a simpler one.
import type { ClientDef, SeenDevice } from "../api/types";

/** How a client entry is found for a device. */
export type EntryFor = (d: Pick<SeenDevice, "key" | "mac" | "addresses">, clients: ClientDef[]) => { entry: ClientDef; matchedBy: "mac" | "source_range" } | null;

export function deviceAnswers(entryFor: EntryFor) {
  type Lookup = (p: string) => unknown;

  function config(lookup: Lookup): { clients: ClientDef[]; def: string | null } {
    const clients = (lookup("/clients") as { items?: ClientDef[] } | undefined)?.items ?? [];
    const def = (lookup("/settings") as { settings?: { default_profile?: string | null } } | undefined)?.settings?.default_profile ?? null;
    return { clients, def };
  }

  function configuredFor(d: Pick<SeenDevice, "key" | "mac" | "addresses">, lookup: Lookup): SeenDevice["configured"] {
    const { clients, def } = config(lookup);
    const found = entryFor(d, clients);
    const reason = found?.matchedBy === "mac" ? "client_mac" : "client_range";
    if (found?.entry.profile) return { profile: found.entry.profile, reason, client: found.entry.name ?? null };
    return def ? { profile: def, reason: "default", client: found?.entry.name ?? null } : { profile: null, reason: "none", client: found?.entry.name ?? null };
  }

  /** A `/devices` answer whose rows carry `configured` and `blocked`. */
  function withConfigured(path: string, body: unknown, lookup: Lookup): unknown {
    if (path !== "/devices" || body === null || typeof body !== "object") return body;
    const b = body as { items?: (Omit<SeenDevice, "configured" | "blocked"> & { configured?: SeenDevice["configured"]; blocked?: number })[] };
    if (!Array.isArray(b.items) || b.items.every((d) => d.configured !== undefined)) return body;
    return { ...b, items: b.items.map((d) => (d.configured !== undefined ? d : { ...d, blocked: d.blocked ?? 0, configured: configuredFor(d, lookup) })) };
  }

  const devicesOf = (lookup: Lookup) => (withConfigured("/devices", lookup("/devices"), lookup) as { items?: SeenDevice[] } | undefined)?.items ?? [];

  /** `GET /devices/{key}`: the served list's device, null for one it doesn't have (core's 404), undefined for another path. */
  function deviceAnswer(path: string, lookup: Lookup): SeenDevice | null | undefined {
    const m = /^\/devices\/([^/]+)$/.exec(path);
    if (!m) return undefined;
    return devicesOf(lookup).find((x) => x.key === decodeURIComponent(m[1]!)) ?? null;
  }

  /** `GET /devices/{key}/protection`: the configured answer, and the device's records as one row by the same way. */
  function protectionAnswer(path: string, lookup: Lookup): unknown {
    const m = /^\/devices\/([^/]+)\/protection$/.exec(path);
    if (!m) return undefined;
    const key = decodeURIComponent(m[1]!);
    const d = devicesOf(lookup).find((x) => x.key === key);
    const configured = d?.configured ?? configuredFor({ key, mac: null, addresses: /^[0-9.:a-f]+$/i.test(key) && !key.includes("-") ? [key] : [] }, lookup);
    const to = new Date().toISOString();
    const from = new Date(Date.now() - 86_400_000).toISOString();
    return {
      device: key,
      client: configured.client ?? null,
      configured,
      observed: d && d.queries > 0 ? [{ profile: configured.profile ?? null, selected: configured.reason === "none" ? null : configured.reason, edge: d.edge ?? "", listener: "plain-53", queries: d.queries, last_seen: d.last_seen ?? to }] : [],
      complete: true,
      range: { from, to, step_s: 86_400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
    };
  }

  /** `GET /profiles/{id}/reach`: the devices the served list gives the profile, by core's way for a plain request (no endpoint). */
  function reachAnswer(path: string, lookup: Lookup): unknown {
    const m = /^\/profiles\/([^/]+)\/reach$/.exec(path);
    if (!m) return undefined;
    const id = decodeURIComponent(m[1]!);
    const mine = devicesOf(lookup).filter((d) => d.configured.profile === id && d.queries > 0);
    const by_reason: Record<string, number> = {};
    for (const d of mine) by_reason[d.configured.reason] = (by_reason[d.configured.reason] ?? 0) + 1;
    const { clients, def } = config(lookup);
    const to = new Date().toISOString();
    return {
      profile: id,
      devices: mine.map((d) => ({ device: d.key, selected: d.configured.reason, queries: d.queries, last_seen: d.last_seen ?? to })),
      by_reason,
      devices_total: mine.length,
      complete: true,
      clients: clients.filter((c) => c.profile === id).map((c) => c.name ?? ""),
      is_default: def === id,
      range: { from: new Date(Date.now() - 86_400_000).toISOString(), to, step_s: 86_400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
    };
  }
  return { configuredFor, withConfigured, deviceAnswer, protectionAnswer, reachAnswer };
}
