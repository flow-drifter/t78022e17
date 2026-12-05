// Networks (decision record 0220, "Networks"): named sets of address ranges and MAC addresses that
// a profile's admitted sources, an edge's firewall lists and Settings' allow lists refer to. The
// built-in ones (`everyone`, `private`, `this-machine`) come from core with `system: true`.
// Consumers store references only; core expands them where they apply.
import type { Consumer } from "@/components/patterns/impact";
import { isAddressOrRange, normalizeMac } from "@/components/patterns/inputs";
import type { ClientDef, EdgeView, NetworkDef, NetworkRef, ProfileDef, Settings, SourceRef } from "@/api/types";

/** Every address: the default of a profile's admitted sources and of two allow lists. */
export const EVERYONE = "everyone";
/** The most entries one network holds (core's `networks::MAX_ENTRIES`). */
export const MAX_ENTRIES = 256;

export type ClientRef = { client: string };

export const isClientRef = (r: SourceRef): r is ClientRef => "client" in r;
/** The network a reference names, or null for a client entry. */
export const networkOf = (r: SourceRef): string | null => ("network" in r ? r.network : null);
/** A reference's identity, for keys and comparisons. */
export const refKey = (r: SourceRef) => (isClientRef(r) ? `client:${r.client}` : `network:${r.network}`);
export const sameRef = (a: SourceRef, b: SourceRef) => refKey(a) === refKey(b);

/** What a network entry is: an address range (or a single address), a MAC address, or neither. */
export function entryKind(entry: string): "range" | "mac" | null {
  if (isAddressOrRange(entry)) return "range";
  return /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i.test(entry.trim()) ? "mac" : null;
}

/** An entry as core stores it: a MAC address in lowercase `aa:bb:…` form, anything else trimmed. */
export const normalizeEntry = (entry: string) => (entryKind(entry) === "mac" ? (normalizeMac(entry) ?? entry.trim()) : entry.trim());

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** A network's entries in a few words: its first ranges, then how many more and how many MAC addresses. */
export function entrySummary(entries: readonly string[], shown = 2): string {
  const ranges = entries.filter((e) => entryKind(e) !== "mac");
  const macs = entries.length - ranges.length;
  const parts = ranges.slice(0, shown);
  if (ranges.length > shown) parts.push(plural(ranges.length - shown, "more range"));
  if (macs > 0) parts.push(plural(macs, "MAC address", "MAC addresses"));
  return parts.join(", ") || "no entries";
}

/** A client entry in a few words, as the picker lists it. */
export function clientSummary(c: ClientDef): string {
  const ips = (c.source_ips ?? []).length;
  const macs = (c.macs ?? []).length;
  const what = [ips > 0 && plural(ips, "address", "addresses"), macs > 0 && plural(macs, "MAC")].filter(Boolean).join(", ");
  return `Client entry · ${what || "names no device"}`;
}

/** The networks in the order pickers list them: the built-in ones first, then the admin's by name. */
export function orderNetworks(networks: readonly NetworkDef[]): NetworkDef[] {
  return [...networks].sort((a, b) => Number(!!b.system) - Number(!!a.system) || (a.system ? 0 : a.name.localeCompare(b.name)));
}

/** How a reference reads: the network's name, the client entry's name, or the id with "(not found)" once the lists are read. */
export function refLabel(r: SourceRef, networks: readonly NetworkDef[] | undefined, clients?: readonly ClientDef[]): string {
  if (isClientRef(r)) return clients && !clients.some((c) => c.name === r.client) ? `${r.client} (not found)` : r.client;
  const n = networks?.find((x) => x.id === r.network);
  if (n) return n.name;
  return networks ? `${r.network} (not found)` : r.network;
}

/**
 * A list of references as core expands it for an edge (config/networks.rs `expand_sources`): each
 * network's entries and each client entry's name, in order, each once. References to nothing add
 * nothing.
 */
export function expandSources(refs: readonly SourceRef[], networks: readonly NetworkDef[], clients: readonly Pick<ClientDef, "name">[]): string[] {
  const out: string[] = [];
  const add = (s: string) => {
    if (!out.includes(s)) out.push(s);
  };
  for (const r of refs) {
    if (isClientRef(r)) {
      if (clients.some((c) => c.name === r.client)) add(r.client);
    } else for (const e of networks.find((n) => n.id === r.network)?.entries ?? []) add(e);
  }
  return out;
}

/** The networks named whose MAC addresses an address-only consumer (the firewall, the web port) leaves out. */
export function networksWithMacs(refs: readonly NetworkRef[], networks: readonly NetworkDef[]): NetworkDef[] {
  return refs.map((r) => networks.find((n) => n.id === r.network)).filter((n): n is NetworkDef => !!n && n.entries.some((e) => entryKind(e) === "mac"));
}

/** The settings that name networks, with how they read. */
export const SETTING_LISTS = [
  { key: "web.allow_networks", label: "Who may open this page" },
  { key: "lists.allow_networks", label: "Who may download lists" },
  { key: "metrics.allow_networks", label: "Who may read the metrics export" },
] as const;

const settingList = (s: Settings | undefined, key: string): NetworkRef[] => {
  const [section, field] = key.split(".") as [keyof Settings, string];
  const v = (s?.[section] as Record<string, unknown> | undefined)?.[field];
  return Array.isArray(v) ? (v as NetworkRef[]) : [];
};

/**
 * What names a network (core's `refs`: roles `admits`, `always_reachable`, `firewall_exempt`,
 * `allow_list`): profiles that admit it, edges whose firewall names it, and the settings' allow
 * lists. Core refuses to delete a network any of these names.
 */
export function networkUsers(id: string, profiles: readonly ProfileDef[], edges: readonly Pick<EdgeView, "id" | "name" | "firewall">[], settings: Settings | undefined): Consumer[] {
  const out: Consumer[] = [];
  for (const p of profiles) {
    if ((p.admitted_sources ?? []).some((r) => networkOf(r) === id)) out.push({ kind: "Profile", label: p.name || p.id || "", to: "/profiles/$profileId", params: { profileId: p.id ?? "" }, effect: "admits it" });
  }
  for (const e of edges) {
    const fw = e.firewall;
    const reach = (fw?.always_reachable ?? []).some((r) => r.network === id);
    const exempt = (fw?.exempt_sources ?? []).some((r) => r.network === id);
    if (!reach && !exempt) continue;
    const effect = [reach && "its firewall always lets devices reach it", exempt && "its firewall does not check its devices"].filter(Boolean).join("; ");
    out.push({ kind: "Edge", label: e.name || e.id || "", to: "/edges/$edgeId", params: { edgeId: e.id ?? "" }, search: { tab: "settings" }, effect });
  }
  for (const l of SETTING_LISTS) {
    if (settingList(settings, l.key).some((r) => r.network === id)) out.push({ kind: "Setting", label: l.label, to: "/settings", search: { tab: "web" }, effect: "allows it" });
  }
  return out;
}

/** Whether a list of networks reads as its default "Everyone". */
export function isEveryone(refs: readonly SourceRef[]): boolean {
  const [only] = refs;
  return refs.length === 1 && only !== undefined && networkOf(only) === EVERYONE;
}
