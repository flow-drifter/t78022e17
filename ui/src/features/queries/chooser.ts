// Which profile the client list gives a record's source, the way the edge chooses
// (apps/picket-edge/src/dns/profiles.rs `Chooser::choose`): the client entry that lists the
// device's MAC, if its profile admits the device; then the entries whose source ranges hold the
// address, the most specific range first; then the default profile. A profile that does not
// exist, or does not admit the device (`admitted_sources`, its networks' entries and client
// entries as core expands them for the edge), is passed over at each step.
//
// A record holds the source address and the name the edge logged for the device: the name of the
// client entry that named it (the MAC entry before a range entry), else its MAC, else nothing. It
// does not hold the MAC of a device an entry named. So the MAC entry is found by that name and
// checked against the winning owned canonical prefix at the source address, preserving uncertainty
// whenever the logged identity could have matched by MAC or by source range.
import { normalizeMac, normalizeMacKey } from "@/components/patterns/inputs";
import type { ClientDef, NetworkDef, ProfileDef } from "@/api/types";
import { parseIp, parseIpExact } from "@/lib/net";
import { CompiledAdmissions, compileClients, evaluateAt, rangeMatchesForIp } from "@/features/devices/selection";

export type PassedOver = { entry: string; why: "no_profile" | "profile_missing" | "not_admitted"; profile?: string };

export interface ProfileChoice {
  /** The profile chosen; null when no step gives one (the edge refuses the query). */
  profileId: string | null;
  through:
    | { kind: "mac_entry"; entry: string }
    | { kind: "range_entry"; entry: string; range: string }
    | { kind: "mac_or_range_entry"; entry: string; range: string }
    | { kind: "default" }
    | { kind: "none" };
  /** Entries that name the source and were tried before, with why each gave no profile. */
  passedOver: PassedOver[];
  /** The default profile, when it was tried and passed over. */
  defaultPassedOver?: "profile_missing" | "not_admitted";
  /**
   * Set when the choice stops at a profile that admits by MAC and the record cannot say whether
   * the device's MAC is among those admitted (multi-MAC entry with partial admission, an entry
   * that owns both MACs and the winning source range, a range-named query compatible with an
   * unconfigured source MAC admitted through a network, or a historically logged removed/moved
   * client name whose hidden MAC may now belong to another configured MAC client).
   */
  dependsOnMac?: { profile: string; entry: string; reason?: "partial_macs" | "mac_or_range" | "unconfigured_mac" | "hidden_mac" };
}

export function chooseProfile(
  source: { /** The record's `device`: a client entry's name, a MAC, or nothing. */ device: string | null | undefined; /** The record's source address. */ address: string },
  clients: ClientDef[],
  profiles: ProfileDef[],
  defaultProfile: string | null | undefined,
  /** The networks a profile's admitted sources name: they are expanded as core expands them for the edge. */
  networks: NetworkDef[],
): ProfileChoice {
  const { address } = source;
  const compiled = compileClients(clients);
  const admissions = new CompiledAdmissions(compiled, { profiles, networks });
  const parsedIp = parseIp(address);
  // Entries whose owned canonical ranges hold the address: most specific first, first owner on ties.
  const byRangeAll = parsedIp ? rangeMatchesForIp(compiled, parsedIp) : [];
  const winningRange = byRangeAll[0];
  const loggedMac = source.device ? normalizeMacKey(source.device) : null;
  const namedIdx = source.device && !loggedMac ? clients.findIndex((c) => c.name === source.device) : -1;
  const named = namedIdx >= 0 ? clients[namedIdx] : undefined;

  // MACs owned by `named` (first owner wins duplicate MACs, matching edge Clients::build).
  const ownedNamedMacs: string[] = [];
  if (named) {
    const seen = new Set<string>();
    for (const raw of named.macs ?? []) {
      const norm = normalizeMac(raw);
      if (norm && compiled.macOwner.get(norm) === namedIdx && !seen.has(norm)) {
        seen.add(norm);
        ownedNamedMacs.push(norm);
      }
    }
  }

  // Determine MAC match vs winning-prefix ambiguity:
  // - Logged MAC: definitely matched by that MAC's first owner.
  // - Named client owning MAC(s) when another entry owns the winning prefix (or none holds the IP):
  //   only MAC precedence could have named the query as `named` at this address.
  // - Named client owning BOTH MAC(s) and the winning prefix at this address:
  //   could have matched by MAC or by its winning source range without a MAC (ambiguous).
  const macOrRangeAmbiguous = loggedMac === null && named !== undefined && ownedNamedMacs.length > 0 && winningRange?.index === namedIdx;
  const macIdx =
    loggedMac !== null
      ? compiled.macOwner.get(loggedMac)
      : named !== undefined && ownedNamedMacs.length > 0 && winningRange?.index !== namedIdx
        ? namedIdx
        : undefined;
  const macEntry = macIdx !== undefined ? clients[macIdx] : undefined;
  // On the edge (`Clients::log_name`), a query carrying any MAC that matched no client logs its MAC
  // rather than `null` or a source IP, so a record with `device: null` or an address-only IP key had
  // no MAC. Any non-MAC, non-IP client name in `source.device` hid any MAC behind that client name at
  // query time — even if that range entry has since been moved or removed — so preserve MAC
  // uncertainty unless a definite configured MAC entry was inferred.
  const isLoggedIp = Boolean(source.device) && loggedMac === null && named === undefined && parseIpExact(source.device ?? "") !== null;
  const hasClientName = Boolean(source.device) && loggedMac === null && !isLoggedIp;
  // A historically logged client name that no longer exists (or whose range moved away and owns no
  // MACs) hid the device's MAC at query time, so that MAC may now match another configured client.
  const historicalClientName =
    hasClientName && (named === undefined || (ownedNamedMacs.length === 0 && winningRange?.index !== namedIdx));
  const allowUnconfiguredMac = hasClientName && macIdx === undefined;
  const candidateMacs =
    loggedMac !== null
      ? [loggedMac]
      : macIdx !== undefined || macOrRangeAmbiguous
        ? ownedNamedMacs
        : [];
  const dependsEntryName = (macOrRangeAmbiguous ? named.name : macEntry?.name) ?? (hasClientName ? (source.device ?? "") : "");

  const passedOver: PassedOver[] = [];
  const tryEntry = (
    entry: ClientDef,
  ): { profile: string } | { dependsOnMac: string; reason: "partial_macs" | "mac_or_range" | "unconfigured_mac" } | null => {
    if (!entry.profile) {
      passedOver.push({ entry: entry.name ?? "", why: "no_profile" });
      return null;
    }
    if (admissions.isMissing(entry.profile)) {
      passedOver.push({ entry: entry.name ?? "", why: "profile_missing", profile: entry.profile });
      return null;
    }
    const a = admissions.checkCandidateMacs(entry.profile, candidateMacs, parsedIp, {
      macPresenceUncertain: macOrRangeAmbiguous,
      allowUnconfiguredMac,
    });
    if (a.status === "admitted") return { profile: entry.profile };
    if (a.status === "depends_on_mac") return { dependsOnMac: entry.profile, reason: a.reason };
    passedOver.push({ entry: entry.name ?? "", why: "not_admitted", profile: entry.profile });
    return null;
  };

  const finish = (choice: ProfileChoice): ProfileChoice => {
    // When a record was historically logged under a removed or moved range-named client, the client
    // name hid any MAC at query time. Check whether any MAC currently configured on another client
    // would produce a different effective profile at this address via shared `evaluateAt`.
    if (historicalClientName && !choice.dependsOnMac && compiled.macOwner.size > 0) {
      for (const configuredMac of compiled.macOwner.keys()) {
        const out = evaluateAt(compiled, admissions, configuredMac, parsedIp, defaultProfile ?? null);
        if (out.source === "unknown") continue;
        if (out.profileId !== choice.profileId) {
          return {
            profileId: null,
            through: { kind: "none" },
            passedOver: choice.passedOver,
            dependsOnMac: {
              profile: out.profileId ?? choice.profileId ?? "",
              entry: out.profileClient?.entry.name ?? "",
              reason: "hidden_mac",
            },
          };
        }
      }
    }
    return choice;
  };

  if (macEntry) {
    const t = tryEntry(macEntry);
    if (t && "profile" in t) return { profileId: t.profile, through: { kind: "mac_entry", entry: macEntry.name ?? "" }, passedOver };
    if (t) return { profileId: null, through: { kind: "none" }, passedOver, dependsOnMac: { profile: t.dependsOnMac, entry: macEntry.name ?? "", reason: t.reason } };
  }

  const byRange = macIdx !== undefined ? byRangeAll.filter((x) => x.index !== macIdx) : byRangeAll;
  for (const { index, range } of byRange) {
    const entry = clients[index];
    if (!entry) continue;
    const t = tryEntry(entry);
    if (t && "profile" in t) {
      return finish({
        profileId: t.profile,
        through:
          macOrRangeAmbiguous && index === namedIdx
            ? { kind: "mac_or_range_entry", entry: entry.name ?? "", range }
            : { kind: "range_entry", entry: entry.name ?? "", range },
        passedOver,
      });
    }
    if (t) {
      return {
        profileId: null,
        through: { kind: "none" },
        passedOver,
        dependsOnMac: { profile: t.dependsOnMac, entry: dependsEntryName || (entry.name ?? ""), reason: t.reason },
      };
    }
  }

  if (defaultProfile) {
    if (admissions.isMissing(defaultProfile)) {
      return finish({ profileId: null, through: { kind: "none" }, passedOver, defaultPassedOver: "profile_missing" });
    }
    const a = admissions.checkCandidateMacs(defaultProfile, candidateMacs, parsedIp, {
      macPresenceUncertain: macOrRangeAmbiguous,
      allowUnconfiguredMac,
    });
    if (a.status === "admitted") return finish({ profileId: defaultProfile, through: { kind: "default" }, passedOver });
    if (a.status === "depends_on_mac") {
      return { profileId: null, through: { kind: "none" }, passedOver, dependsOnMac: { profile: defaultProfile, entry: dependsEntryName, reason: a.reason } };
    }
    return finish({ profileId: null, through: { kind: "none" }, passedOver, defaultPassedOver: "not_admitted" });
  }
  return finish({ profileId: null, through: { kind: "none" }, passedOver });
}
