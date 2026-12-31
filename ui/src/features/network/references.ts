import type { ForwardZoneDef, LookupProviderDef, ProfileDef, Settings, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { canonicalIp } from "./addresses";

// What uses a Network object, worked out from the configuration the UI already reads, until core
// serves references itself (API-NEEDS A-6). Core refuses a delete that would leave one of these
// pointing at nothing (config/store.rs: the model must still validate), so a page shows them where
// the object is and says "can't delete while used" instead of asking and then failing.

export type Consumer = { kind: string; label: string; to: string; params?: Record<string, string>; search?: Record<string, string>; effect: string };
const profileLabel = (p: ProfileDef) => p.name || p.id || "";

/** The shared upstream group a `dns` lookup provider's servers come from (`config.servers: {"group": …}`, #11), if they do. */
export function lookupGroupOf(p: Pick<LookupProviderDef, "module" | "config">): string | null {
  if (p.module !== "dns") return null;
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
  const kinds = new Set(
    members.map((m) => {
      const upstream = by.get(m);
      if (!upstream) return "unknown";
      return isPlainUpstream(upstream) ? "plain" : "encrypted";
    }),
  );
  if (kinds.has("plain") && kinds.has("encrypted")) return "mixed";
  if (kinds.has("unknown")) return "unknown";
  return kinds.has("plain") ? "plain" : "encrypted";
}
