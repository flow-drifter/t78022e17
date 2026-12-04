import type { Consumer, Consumers } from "@/components/patterns/impact";
import type { EdgeView, ForwardZoneDef, ListenerDef, ProfileDef, Settings, UpstreamDef, UpstreamGroupDef } from "@/api/types";
import { canonicalIp, isUnspecified, splitBind } from "./addresses";
import { addressOnly, type EdgeInterface } from "./inventory";

// What uses a Network object, worked out from the configuration the UI already reads, until core
// serves references itself (API-NEEDS A-6). Core refuses a delete that would leave one of these
// pointing at nothing (config/store.rs: the model must still validate), so a page shows them where
// the object is and says "can't delete while used" instead of asking and then failing.

type Query<T> = { data: T | undefined; error: unknown };

/** The consumers once every list they are worked out from is read; loading or unknown until then. */
export function consumersFrom(queries: Query<unknown>[], make: () => Consumer[]): Consumers {
  if (queries.some((q) => q.data === undefined)) {
    return queries.some((q) => q.data === undefined && q.error) ? { state: "unknown", why: "part of the configuration could not be read" } : { state: "loading" };
  }
  return { state: "known", items: make() };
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

/** The profiles that resolve through an upstream group, and the forward zones that send their names to it. */
export function groupUsers(id: string, profiles: ProfileDef[], zones: ForwardZoneDef[]): Consumer[] {
  return [
    ...profiles
      .filter((p) => p.upstream_group === id)
      .map((p) => ({ kind: "Profile", label: profileLabel(p), to: "/profiles/$profileId" as const, params: { profileId: p.id ?? "" }, effect: "resolves through it" })),
    ...zones
      .filter((z) => z.group === id)
      .map((z) => ({ kind: "Forward zone", label: z.zone || z.id || "", to: "/forward-zones/$zoneId" as const, params: { zoneId: z.id ?? "" }, effect: "sends its names to it" })),
  ];
}

/** The profiles that list a forward zone. A zone no profile lists routes nothing. */
export function zoneUsers(id: string, profiles: ProfileDef[]): Consumer[] {
  return profiles
    .filter((p) => (p.forward_zones ?? []).includes(id))
    .map((p) => ({ kind: "Profile", label: profileLabel(p), to: "/profiles/$profileId" as const, params: { profileId: p.id ?? "" }, effect: "routes this zone's names through it" }));
}

/**
 * What depends on a listener existing: the DNSSEC audit when it is told to fetch through this
 * listener, and each UniFi edge whose port-53 redirect needs a plain-DNS listener on the edge
 * that accepts the redirected networks, when this is the only one that does.
 */
export function listenerUsers(l: ListenerDef, listeners: ListenerDef[], edges: EdgeView[], settings: Settings | undefined): Consumer[] {
  const out: Consumer[] = [];
  if (settings?.dnssec?.listener && settings.dnssec.listener === l.id) {
    out.push({ kind: "Setting", label: "DNSSEC audit", to: "/settings" as const, effect: "fetches signature chains through this listener" });
  }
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
