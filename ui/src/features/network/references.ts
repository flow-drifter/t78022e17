import type { Consumer, Consumers } from "@/components/patterns/impact";
import type { EdgeView, ForwardZoneDef, ListenerDef, LookupProviderDef, ProfileDef, Settings, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { canonicalIp, isUnspecified, splitBind } from "./addresses";
import { addressOnly, type EdgeInterface } from "./inventory";

// What uses a Network object, worked out from the configuration the UI already reads, until core
// serves references itself (API-NEEDS A-6). Core refuses a delete that would leave one of these
// pointing at nothing (config/store.rs: the model must still validate), so a page shows them where
// the object is and says "can't delete while used" instead of asking and then failing.

type Query<T> = { data: T | undefined; error: unknown };

/** Whether every list is read ("known"), one is not and failed ("unknown"), or one is still being read. */
export function readState(queries: Query<unknown>[]): Consumers["state"] {
  if (queries.every((q) => q.data !== undefined)) return "known";
  return queries.some((q) => q.data === undefined && q.error) ? "unknown" : "loading";
}

/** The consumers once every list they are worked out from is read; loading or unknown until then. */
export function consumersFrom(queries: Query<unknown>[], make: () => Consumer[]): Consumers {
  const state = readState(queries);
  if (state === "known") return { state, items: make() };
  return state === "unknown" ? { state, why: "part of the configuration could not be read" } : { state };
}

const groupLabel = (g: UpstreamGroupDef) => g.name || g.id || "";
const profileLabel = (p: ProfileDef) => p.name || p.id || "";

/** The upstream groups that list an upstream. A group needs at least one upstream, so its last one cannot go either. */
export function upstreamUsers(id: string, groups: UpstreamGroupDef[]): Consumer[] {
  return groups
    .filter((g) => (g.upstreams ?? []).includes(id))
    .map((g) => ({
      kind: "Upstream group",
      label: groupLabel(g),
      to: "/upstream-groups/$groupId" as const,
      params: { groupId: g.id ?? "" },
      effect: (g.upstreams ?? []).length === 1 ? "lists only this upstream" : "lists it",
    }));
}

/** The shared upstream group a `dns` lookup provider's servers come from (`config.servers: {"group": …}`, #11), if they do. */
export function lookupGroupOf(p: Pick<LookupProviderDef, "config">): string | null {
  const servers = (p.config as { servers?: unknown } | null | undefined)?.servers;
  if (servers === null || typeof servers !== "object" || Array.isArray(servers)) return null;
  const g = (servers as { group?: unknown }).group;
  return typeof g === "string" ? g : null;
}

/** The group core's own resolver names (`resolver: {"group": …}`), if it names one. */
export function resolverGroupOf(settings: Settings | undefined): string | null {
  const r = settings?.resolver;
  return r && typeof r === "object" ? r.group : null;
}

/** What else names an upstream group (#11, #72): core's resolver, the cross-check, the DNSSEC audit and `dns` lookup providers. Read with the profiles and forward zones. */
export interface GroupNamers {
  settings?: Settings;
  lookupProviders?: LookupProviderDef[];
}

/**
 * What names an upstream group: the profiles that resolve through it, the forward zones that send
 * their names to it, core's own resolver, the cross-check, the DNSSEC audit, and the `dns` lookup
 * providers whose verdict queries go to its members. Core refuses to delete a group any of these
 * names.
 */
export function groupUsers(id: string, profiles: ProfileDef[], zones: ForwardZoneDef[], more: GroupNamers = {}): Consumer[] {
  const cc = more.settings?.crosscheck;
  const audit = more.settings?.dnssec;
  return [
    ...profiles
      .filter((p) => p.upstream_group === id)
      .map((p) => ({ kind: "Profile", label: profileLabel(p), to: "/profiles/$profileId" as const, params: { profileId: p.id ?? "" }, effect: "resolves through it" })),
    ...zones
      .filter((z) => z.group === id)
      .map((z) => ({ kind: "Forward zone", label: z.zone || z.id || "", to: "/forward-zones/$zoneId" as const, params: { zoneId: z.id ?? "" }, effect: "sends its names to it" })),
    ...(resolverGroupOf(more.settings) === id ? [{ kind: "Setting", label: "Core's resolver", to: "/settings" as const, search: { tab: "feeds" }, effect: "looks up the servers of feeds and lookup providers through it" }] : []),
    ...(cc?.group === id ? [{ kind: "Setting", label: "Cross-check", to: "/settings" as const, search: { tab: "dnssec" }, effect: cc.enabled ? "asks it for a second opinion on answers" : "names it (the cross-check is off)" }] : []),
    ...(audit?.group === id
      ? [{ kind: "Setting", label: "DNSSEC audit", to: "/settings" as const, search: { tab: "dnssec" }, effect: audit.audit?.enabled === false ? "names it (the audit is off)" : "asks it for the keys that sign audited answers" }]
      : []),
    ...(more.lookupProviders ?? [])
      .filter((p) => lookupGroupOf(p) === id)
      .map((p) => ({ kind: "Lookup provider", label: p.name || p.id || "", to: "/lookup-providers/$providerId" as const, params: { providerId: p.id ?? "" }, effect: "sends its verdict queries to it" })),
  ];
}

/** The most members a group core's resolver, the cross-check, the DNSSEC audit or a `dns` lookup provider takes: each is tried in turn before a name fails (decision record 0220). */
export const MAX_ASKED_MEMBERS = 8;

/** How many members a group has, in words. */
const members = (n: number) => `${n} ${n === 1 ? "upstream" : "upstreams"}`;

/**
 * Why core's resolver, the cross-check or the DNSSEC audit cannot use a group, or null: they take
 * 1 to 8 members, all DNS over TLS or DNS over HTTPS (config/validate.rs `core_group_rules`).
 */
export function encryptedGroupProblem(ids: string[], upstreams: UpstreamDef[]): string | null {
  if (ids.length === 0) return "it has no upstreams";
  const kind = groupTransport(ids, upstreams);
  if (kind === "plain" || kind === "mixed") return "it holds plain DNS upstreams; only DNS over TLS and DNS over HTTPS are taken";
  if (kind === "unknown") return "it lists an upstream that does not exist";
  if (ids.length > MAX_ASKED_MEMBERS) return `it has ${members(ids.length)}; at most ${MAX_ASKED_MEMBERS} are taken`;
  return null;
}

/**
 * Why a profile or a forward zone cannot resolve through a group, or null: any group core takes,
 * plain or encrypted, of any size. Core refuses a group with no upstreams, one that mixes plain
 * and encrypted upstreams, or one that lists an upstream that does not exist (config/validate.rs
 * `group_rules`).
 */
export function forwardingGroupProblem(ids: string[], upstreams: UpstreamDef[]): string | null {
  if (ids.length === 0) return "it has no upstreams";
  const kind = groupTransport(ids, upstreams);
  if (kind === "mixed") return "it mixes plain and encrypted upstreams";
  if (kind === "unknown") return "it lists an upstream that does not exist";
  return null;
}

/**
 * Why a `dns` lookup provider cannot ask a group, or null: 1 to 8 members, all plain or all
 * encrypted (core's `lookup_group`). A plain group is taken, with the plain-DNS warning.
 */
export function lookupGroupProblem(ids: string[], upstreams: UpstreamDef[]): string | null {
  const problem = forwardingGroupProblem(ids, upstreams);
  if (problem) return problem;
  if (ids.length > MAX_ASKED_MEMBERS) return `it has ${members(ids.length)}; at most ${MAX_ASKED_MEMBERS} are taken`;
  return null;
}

/**
 * The upstreams that forward devices' queries, each with the groups it does so through: the
 * members of every profile's group and of the groups its forward zones use (decision record 0220,
 * "Cross-check independence"). Upstreams that only sit in the registry don't count.
 */
export function forwardingUpstreams(profiles: ProfileDef[], zones: ForwardZoneDef[], groups: UpstreamGroupDef[]): Map<string, string[]> {
  const byId = new Map(groups.map((g) => [g.id ?? "", g]));
  const zoneById = new Map(zones.map((z) => [z.id ?? "", z]));
  const used = new Set<string>();
  for (const p of profiles) {
    if (p.upstream_group) used.add(p.upstream_group);
    for (const z of p.forward_zones ?? []) {
      const g = zoneById.get(z)?.group;
      if (g) used.add(g);
    }
  }
  const out = new Map<string, string[]>();
  for (const g of used) for (const u of byId.get(g)?.upstreams ?? []) out.set(u, [...(out.get(u) ?? []), g]);
  return out;
}

/**
 * Why core would refuse a group for the cross-check on independence, member by member: one that
 * forwards queries itself, or shares an operator or an IP address with an upstream that does
 * (config/validate.rs `crosscheck_independence`). The registrable TLS domain, which core checks
 * too, needs the public suffix list and is left to core.
 */
export function crosscheckConflicts(ids: string[], upstreams: UpstreamDef[], forwarding: Map<string, string[]>): string[] {
  const by = new Map(upstreams.map((u) => [u.id ?? "", u]));
  const out: string[] = [];
  for (const id of ids) {
    const c = by.get(id);
    if (!c) continue;
    // One that forwards queries itself is said so, alone: comparing it with its own group's other
    // upstreams would only repeat that.
    const own = forwarding.get(id);
    if (own) {
      out.push(`${c.name || id} also forwards your devices' queries (group ${own.join(", ")})`);
      continue;
    }
    for (const [fid, via] of forwarding) {
      const f = by.get(fid);
      if (f) out.push(...pairConflicts({ ...c, id }, { ...f, id: fid }, via.join(", ")));
    }
  }
  return [...new Set(out)];
}

const sameOperator = (a: UpstreamDef, b: UpstreamDef) => {
  const op = (a.operator ?? "").trim().toLowerCase();
  return op !== "" && (b.operator ?? "").trim().toLowerCase() === op;
};

const sameIp = (a: UpstreamDef, b: UpstreamDef) => {
  const ip = canonicalIp(a.ip ?? "");
  return ip !== null && ip === canonicalIp(b.ip ?? "");
};

/** Why cross-check upstream `c` is not independent of forwarding upstream `f` (through `groups`), in words. */
function pairConflicts(c: UpstreamDef & { id: string }, f: UpstreamDef & { id: string }, groups: string): string[] {
  const name = c.name || c.id;
  const out: string[] = [];
  if (sameOperator(c, f)) out.push(`${name} is run by ${c.operator}, who also runs ${f.name || f.id} (group ${groups})`);
  if (sameIp(f, c)) out.push(`${name} has the IP address of ${f.name || f.id} (group ${groups})`);
  return out;
}

/** The profiles that list a forward zone. A zone no profile lists routes nothing. */
export function zoneUsers(id: string, profiles: ProfileDef[]): Consumer[] {
  return profiles
    .filter((p) => (p.forward_zones ?? []).includes(id))
    .map((p) => ({ kind: "Profile", label: profileLabel(p), to: "/profiles/$profileId" as const, params: { profileId: p.id ?? "" }, effect: "routes this zone's names through it" }));
}

/**
 * What depends on a listener existing: each UniFi edge whose port-53 redirect needs a plain-DNS
 * listener on the edge that accepts the redirected networks, when this is the only one that does.
 */
export function listenerUsers(l: ListenerDef, listeners: ListenerDef[], edges: EdgeView[]): Consumer[] {
  const out: Consumer[] = [];
  for (const e of edges) {
    const nets = e.unifi?.redirect?.interfaces ?? [];
    if (nets.length === 0) continue;
    const covers = (x: ListenerDef) => x.proto === "dns" && (x.edges ?? []).includes(e.id ?? "") && nets.every((n) => (x.interfaces ?? []).includes(n));
    if (covers(l) && !listeners.some((x) => x.id !== l.id && covers(x))) {
      out.push({ kind: "Edge", label: e.name || e.id || "", to: "/edges/$edgeId" as const, params: { edgeId: e.id ?? "" }, effect: "its port-53 redirect sends queries to this listener" });
    }
  }
  return out;
}

/** What the destination firewall does on a network it covers, by its mode (`FwMode`). */
const FIREWALL_EFFECT: Record<string, string> = {
  enforce: "lets devices on it connect only to addresses a DNS answer gave them",
  monitor: "watches connections on it without blocking any",
  off: "names it, with the firewall turned off on it",
};

/**
 * What an edge's own settings use an interface for: the networks its destination firewall covers
 * (`firewall.interfaces`) and the ones its port-53 redirect check covers
 * (`unifi.redirect.interfaces`). Configuration only: whether the edge reports an interface of that
 * name is checked separately by core.
 */
export function edgeInterfaceUses(name: string, edge: Pick<EdgeView, "firewall" | "unifi">): Consumer[] {
  const out: Consumer[] = [];
  const fw = (edge.firewall?.interfaces ?? []).find((i) => (i.name ?? "") === name);
  if (fw) out.push({ kind: "Setting", label: "Destination firewall", effect: FIREWALL_EFFECT[fw.mode ?? "monitor"] });
  if ((edge.unifi?.redirect?.interfaces ?? []).includes(name)) out.push({ kind: "Setting", label: "Port-53 redirect check", effect: "expects the gateway to send its port-53 traffic to this edge" });
  return out;
}

/** The interface names an edge's own settings use, each once. */
export function edgeInterfaceNames(edge: Pick<EdgeView, "firewall" | "unifi">): string[] {
  return [...new Set([...(edge.firewall?.interfaces ?? []).map((i) => i.name ?? ""), ...(edge.unifi?.redirect?.interfaces ?? [])])].filter((n) => n !== "").sort((a, b) => a.localeCompare(b));
}

/**
 * Listeners assigned to this edge can use an interface by name, by its bind IP, or both.
 * Use host addresses from the report, including IPv6 written differently in a listener.
 */
export function interfaceUses(it: EdgeInterface, edge: Pick<EdgeView, "id" | "firewall" | "unifi">, listeners: ListenerDef[]): Consumer[] {
  const addresses = new Set(it.addresses.map((a) => canonicalIp(addressOnly(a))));
  const uses: Consumer[] = [];
  for (const l of listeners) {
    if (!(l.edges ?? []).includes(edge.id ?? "")) continue;
    const named = (l.interfaces ?? []).includes(it.name);
    const bindIp = canonicalIp(splitBind(l.bind ?? "")?.ip ?? "");
    const bound = bindIp !== null && !isUnspecified(bindIp) && addresses.has(bindIp);
    if (!named && !bound) continue;
    const effects = [];
    if (bound) effects.push(`listens on ${l.bind}`);
    if (named) effects.push("accepts queries from it");
    uses.push({ kind: "Listener", label: l.name || l.id || "", to: "/listeners/$listenerId", params: { listenerId: l.id ?? "" }, effect: effects.join(" and ") });
  }
  return [...uses, ...edgeInterfaceUses(it.name, edge)];
}

const PLAIN = new Set(["udp", "tcp"]);

/** Whether an upstream is reached without encryption (plain DNS over UDP or TCP). */
export const isPlainUpstream = (u: Pick<UpstreamDef, "protocol"> | undefined) => PLAIN.has(u?.protocol ?? "");

/**
 * How a group's upstreams are reached. Core refuses a group that mixes the two (a plain group
 * passes the device's DNSSEC request through, an encrypted one sets its own). `unknown`: a member
 * names no upstream that exists.
 */
export function groupTransport(members: string[], upstreams: UpstreamDef[]): "encrypted" | "plain" | "mixed" | "unknown" | "empty" {
  if (members.length === 0) return "empty";
  const by = new Map(upstreams.map((u) => [u.id ?? "", u]));
  const kinds = new Set(members.map((m) => (by.has(m) ? (isPlainUpstream(by.get(m)) ? "plain" : "encrypted") : "unknown")));
  if (kinds.has("plain") && kinds.has("encrypted")) return "mixed";
  if (kinds.has("unknown")) return "unknown";
  return kinds.has("plain") ? "plain" : "encrypted";
}
