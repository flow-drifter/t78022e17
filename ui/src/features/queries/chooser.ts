// Which profile the client list gives a record's source, the way the edge chooses
// (apps/picket-edge/src/dns/profiles.rs `Chooser::choose`): the client entry that lists the
// device's MAC, if its profile admits the device; then the entries whose source ranges hold the
// address, the most specific range first; then the default profile. A profile that does not
// exist, or does not admit the device (`admitted_sources`, its networks' entries and client
// entries as core expands them for the edge), is passed over at each step.
//
// A record holds the source address and the name the edge logged for the device: the name of the
// client entry that named it (the MAC entry before a range entry), else its MAC, else nothing. It
// does not hold the MAC of a device an entry named. So the MAC entry is found by that name.
import { normalizeMac } from "@/components/patterns/inputs";
import type { ClientDef, NetworkDef, ProfileDef, SourceRef } from "@/api/types";
import { inRange } from "@/features/devices/protection";
import { EVERYONE, expandSources } from "@/features/networks/model";

export type PassedOver = { entry: string; why: "no_profile" | "profile_missing" | "not_admitted"; profile?: string };

export interface ProfileChoice {
  /** The profile chosen; null when no step gives one (the edge refuses the query). */
  profileId: string | null;
  through: { kind: "mac_entry"; entry: string } | { kind: "range_entry"; entry: string; range: string } | { kind: "default" } | { kind: "none" };
  /** Entries that name the source and were tried before, with why each gave no profile. */
  passedOver: PassedOver[];
  /** The default profile, when it was tried and passed over. */
  defaultPassedOver?: "profile_missing" | "not_admitted";
  /**
   * Set when the choice stops at a profile that admits by MAC and the record cannot say whether
   * the device's MAC is among those admitted (an entry with several MACs, some admitted).
   */
  dependsOnMac?: { profile: string; entry: string };
}

/** The length of a range's prefix: an address alone is the whole address. */
function prefixLength(range: string): number {
  const [net = "", len] = range.trim().split("/");
  return len !== undefined ? Number(len) : net.includes(":") ? 128 : 32;
}

/** The most specific of an entry's ranges that holds the address. */
function holding(entry: Pick<ClientDef, "source_ips">, address: string): string | null {
  const ranges = (entry.source_ips ?? []).filter((r) => inRange(address, r));
  return ranges.length ? ranges.reduce((best, r) => (prefixLength(r) > prefixLength(best) ? r : best)) : null;
}

const DEFAULT_SOURCES: SourceRef[] = [{ network: EVERYONE }];

export function chooseProfile(
  source: { /** The record's `device`: a client entry's name, a MAC, or nothing. */ device: string | null | undefined; /** The record's source address. */ address: string },
  clients: ClientDef[],
  profiles: ProfileDef[],
  defaultProfile: string | null | undefined,
  /** The networks a profile's admitted sources name: they are expanded as core expands them for the edge. */
  networks: NetworkDef[],
): ProfileChoice {
  const { address } = source;
  const loggedMac = source.device ? normalizeMac(source.device) : null;
  const named = source.device && !loggedMac ? clients.find((c) => c.name === source.device) : undefined;
  // The entry that lists the device's MAC: by the MAC the edge logged, or the entry the edge named
  // the device by when that entry lists MACs and none of its ranges holds the address.
  const macEntry = loggedMac ? clients.find((c) => (c.macs ?? []).some((m) => normalizeMac(m) === loggedMac)) : named && (named.macs ?? []).length > 0 && holding(named, address) === null ? named : undefined;
  // The device's MAC: known when the edge logged it, or when the entry that named it lists one.
  const macs = loggedMac ? [loggedMac] : (macEntry?.macs ?? []).map((m) => normalizeMac(m)).filter((m): m is string => !!m);

  /** Whether a profile admits the device: an address range, a MAC, or a client entry's MACs and ranges. */
  const admits = (p: ProfileDef): boolean | "depends_on_mac" => {
    let depends = false;
    for (const s of expandSources(p.admitted_sources ?? DEFAULT_SOURCES, networks, clients)) {
      if (inRange(address, s)) return true;
      const mac = normalizeMac(s);
      const admitted = mac ? [mac] : (clients.find((c) => c.name === s)?.macs ?? []).map((m) => normalizeMac(m)).filter((m): m is string => !!m);
      if (!mac) {
        const member = clients.find((c) => c.name === s);
        if (member && holding(member, address) !== null) return true;
      }
      const hits = macs.filter((m) => admitted.includes(m)).length;
      if (hits > 0 && hits === macs.length) return true;
      if (hits > 0) depends = true;
    }
    return depends ? "depends_on_mac" : false;
  };

  const passedOver: PassedOver[] = [];
  const tryEntry = (entry: ClientDef): { profile: string } | { dependsOnMac: string } | null => {
    if (!entry.profile) {
      passedOver.push({ entry: entry.name ?? "", why: "no_profile" });
      return null;
    }
    const p = profiles.find((x) => x.id === entry.profile);
    if (!p) {
      passedOver.push({ entry: entry.name ?? "", why: "profile_missing", profile: entry.profile });
      return null;
    }
    const a = admits(p);
    if (a === true) return { profile: entry.profile };
    if (a === "depends_on_mac") return { dependsOnMac: entry.profile };
    passedOver.push({ entry: entry.name ?? "", why: "not_admitted", profile: entry.profile });
    return null;
  };

  if (macEntry) {
    const t = tryEntry(macEntry);
    if (t && "profile" in t) return { profileId: t.profile, through: { kind: "mac_entry", entry: macEntry.name ?? "" }, passedOver };
    if (t) return { profileId: null, through: { kind: "none" }, passedOver, dependsOnMac: { profile: t.dependsOnMac, entry: macEntry.name ?? "" } };
  }
  // The entries whose ranges hold the address: the most specific range first, then the list's order.
  const byRange = clients
    .map((entry, index) => ({ entry, index, range: holding(entry, address) }))
    .filter((x): x is { entry: ClientDef; index: number; range: string } => x.range !== null && x.entry !== macEntry)
    .sort((a, b) => prefixLength(b.range) - prefixLength(a.range) || a.index - b.index);
  for (const { entry, range } of byRange) {
    const t = tryEntry(entry);
    if (t && "profile" in t) return { profileId: t.profile, through: { kind: "range_entry", entry: entry.name ?? "", range }, passedOver };
    if (t) return { profileId: null, through: { kind: "none" }, passedOver, dependsOnMac: { profile: t.dependsOnMac, entry: entry.name ?? "" } };
  }
  if (defaultProfile) {
    const p = profiles.find((x) => x.id === defaultProfile);
    const a = p ? admits(p) : false;
    if (p && a === true) return { profileId: defaultProfile, through: { kind: "default" }, passedOver };
    if (p && a === "depends_on_mac") return { profileId: null, through: { kind: "none" }, passedOver, dependsOnMac: { profile: defaultProfile, entry: macEntry?.name ?? "" } };
    return { profileId: null, through: { kind: "none" }, passedOver, defaultPassedOver: p ? "not_admitted" : "profile_missing" };
  }
  return { profileId: null, through: { kind: "none" }, passedOver };
}
