// What core says of a device's protection (API-NEEDS A-4), for answers captured before core said
// it, for the mock's `/devices/{key}/protection` and `/profiles/{id}/reach`, and for the demo:
// worked out from the clients and the default profile served, the way core does (an entry by
// MAC, else by range, else the default). A test that states its own answer keeps it. The matcher
// is passed in: the demo (tsconfig.node.json, no path aliases or JSX) brings a simpler one.
import type { ClientDef, NetworkDef, ProfileDef, SeenDevice } from "../api/types";
import { normalizeMac, normalizeMacKey, parseIpExact } from "../lib/net";

/** How a client entry is found for a device. */
export type EntryFor = (d: Pick<SeenDevice, "key" | "mac" | "addresses">, clients: ClientDef[]) => { entry: ClientDef; matchedBy: "mac" | "source_range" } | null;

/** Optional full core-style configured matcher (with fallthrough and admission). */
export type ConfiguredMatcher = (
  d: Pick<SeenDevice, "key" | "mac" | "addresses">,
  clients: ClientDef[],
  defaultProfile: string | null,
  ctx: { profiles?: ProfileDef[]; networks?: NetworkDef[] },
) => SeenDevice["configured"];

type AnswerLookup = (p: string) => unknown;

function readAnswerConfig(lookup: AnswerLookup): {
  clients: ClientDef[];
  def: string | null;
  profiles?: ProfileDef[];
  networks?: NetworkDef[];
} {
  const clients = (lookup("/clients") as { items?: ClientDef[] } | undefined)?.items ?? [];
  const def = (lookup("/settings") as { settings?: { default_profile?: string | null } } | undefined)?.settings?.default_profile ?? null;
  const profiles = (lookup("/profiles") as { items?: ProfileDef[] } | undefined)?.items;
  const networks = (lookup("/networks") as { items?: NetworkDef[] } | undefined)?.items;
  return { clients, def, profiles, networks };
}

function resolveConfiguredForDevice(
  d: Pick<SeenDevice, "key" | "mac" | "addresses">,
  lookup: AnswerLookup,
  entryFor: EntryFor,
  matchConfigured?: ConfiguredMatcher,
): SeenDevice["configured"] {
  const { clients, def, profiles, networks } = readAnswerConfig(lookup);
  if (matchConfigured) return matchConfigured(d, clients, def, { profiles, networks });
  const found = entryFor(d, clients);
  const reason = found?.matchedBy === "mac" ? "client_mac" : "client_range";
  if (found?.entry.profile) return { profile: found.entry.profile, reason, client: found.entry.name ?? null };
  return def ? { profile: def, reason: "default", client: null } : { profile: null, reason: "none", client: null };
}

function resolveIdentityClientName(key: string, clients: readonly ClientDef[]): string | null {
  const byName = clients.find((c) => c.name === key);
  if (byName?.name) return byName.name;
  const keyMac = normalizeMacKey(key);
  const firstNamedMac = byName?.macs?.[0];
  const identityMac = keyMac ?? (firstNamedMac ? normalizeMac(firstNamedMac) : null);
  if (!identityMac) return null;
  const byMac = clients.find((c) => (c.macs ?? []).some((m) => normalizeMac(m) === identityMac));
  return byMac?.name ?? null;
}

function buildObservedProtectionRows(d: SeenDevice | undefined, configured: SeenDevice["configured"], to: string) {
  if (!d || d.queries <= 0) return [];
  const selected = configured.reason === "none" ? null : configured.reason;
  return [{ profile: configured.profile ?? null, selected, edge: d.edge ?? "", listener: "plain-53", queries: d.queries, last_seen: d.last_seen ?? to }];
}

export function deviceAnswers(entryFor: EntryFor, matchConfigured?: ConfiguredMatcher) {
  function configuredFor(d: Pick<SeenDevice, "key" | "mac" | "addresses">, lookup: AnswerLookup): SeenDevice["configured"] {
    return resolveConfiguredForDevice(d, lookup, entryFor, matchConfigured);
  }

  /** A `/devices` answer whose rows carry `configured` and `blocked`. */
  function withConfigured(path: string, body: unknown, lookup: AnswerLookup): unknown {
    if (path !== "/devices" || body === null || typeof body !== "object") return body;
    const b = body as { items?: (Omit<SeenDevice, "configured" | "blocked"> & { configured?: SeenDevice["configured"]; blocked?: number })[] };
    if (!Array.isArray(b.items) || b.items.every((d) => d.configured !== undefined)) return body;
    return { ...b, items: b.items.map((d) => (d.configured !== undefined ? d : { ...d, blocked: d.blocked ?? 0, configured: configuredFor(d, lookup) })) };
  }

  /** `GET /devices/{key}/protection`: the configured answer, and the device's records as one row by the same way. */
  function protectionAnswer(path: string, lookup: AnswerLookup): unknown {
    const m = /^\/devices\/([^/]+)\/protection$/.exec(path);
    if (!m?.[1]) return undefined;
    const key = decodeURIComponent(m[1]);
    const list = (withConfigured("/devices", lookup("/devices"), lookup) as { items?: SeenDevice[] } | undefined)?.items ?? [];
    const d = list.find((x) => x.key === key);
    const { clients } = readAnswerConfig(lookup);
    const byName = clients.find((c) => c.name === key);
    const firstNamedMac = byName?.macs?.[0];
    const normalizedNamedMac = firstNamedMac ? normalizeMac(firstNamedMac) : null;
    const subject = d ?? { key, mac: normalizedNamedMac, addresses: parseIpExact(key) ? [key] : [] };
    const configured = d?.configured ?? configuredFor(subject, lookup);
    const to = new Date().toISOString();
    const from = new Date(Date.now() - 86_400_000).toISOString();
    const evalMac = normalizeMacKey(key) ?? (subject.mac ? normalizeMac(subject.mac) : null);
    const evalIp = parseIpExact(key) ? key : (subject.addresses[0] ?? null);
    return {
      device: key,
      client: resolveIdentityClientName(key, clients),
      ...(evalMac ? { last_mac: evalMac } : {}),
      ...(evalIp ? { last_ip: evalIp } : {}),
      configured,
      observed: buildObservedProtectionRows(d, configured, to),
      complete: true,
      range: { from, to, step_s: 86_400, retained_from: null, clipped: false, complete: true, incomplete_reason: null },
    };
  }

  /** `GET /profiles/{id}/reach`: the devices the served list gives the profile, by core's way for a plain request (no endpoint). */
  function reachAnswer(path: string, lookup: AnswerLookup): unknown {
    const m = /^\/profiles\/([^/]+)\/reach$/.exec(path);
    if (!m?.[1]) return undefined;
    const id = decodeURIComponent(m[1]);
    const list = (withConfigured("/devices", lookup("/devices"), lookup) as { items?: SeenDevice[] } | undefined)?.items ?? [];
    const mine = list.filter((d) => d.configured.profile === id && d.queries > 0);
    const by_reason: Record<string, number> = {};
    for (const d of mine) by_reason[d.configured.reason] = (by_reason[d.configured.reason] ?? 0) + 1;
    const { clients, def } = readAnswerConfig(lookup);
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
  return { configuredFor, withConfigured, protectionAnswer, reachAnswer };
}
