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
import { parseIp, parseIpExact, rangeContains, v4PiecesContainPoint, v6PiecesContainPoint } from "@/lib/net";
import { CompiledAdmissions, compileClients, rangeMatchesForIp, ruleHasMac } from "@/features/devices/selection";

export type PassedOver = {
  entry: string;
  why: "no_profile" | "profile_missing" | "not_admitted";
  profile?: string;
  /** True when this pass-over only holds on a subset of feasible MAC paths (admitted, bypassed earlier, or MAC-entry-only). */
  conditionalOnMac?: boolean;
  /** Why this pass-over is conditional on the missing MAC. */
  conditionalReason?: "mac_admits" | "bypassed_by_mac" | "mac_entry_only";
};

export type SingleThrough =
  | { kind: "mac_entry"; entry: string }
  | { kind: "range_entry"; entry: string; range: string }
  | { kind: "mac_or_range_entry"; entry: string; range: string }
  | { kind: "default" }
  | { kind: "none" };

export interface ProfileChoice {
  /** The profile chosen; null when no step gives one (the edge refuses the query). */
  profileId: string | null;
  through:
    | SingleThrough
    | { kind: "mac_or_shadowed_range_entry"; macThrough: SingleThrough; rangeThrough: SingleThrough };
  /** Entries that unconditionally name the source and were tried before on every compatible path. */
  passedOver: PassedOver[];
  /** Distinct per-path passed-over entries when a MAC+range client has a shadowed range and paths differ. */
  pathPassedOver?: { mac: PassedOver[]; range: PassedOver[] };
  /** The default profile, when it was tried and passed over. */
  defaultPassedOver?: "profile_missing" | "not_admitted";
  /**
   * Set when the choice stops at a profile that admits by MAC and the record cannot say whether
   * the device's MAC is among those admitted (multi-MAC entry with partial admission, an entry
   * that owns both MACs and the winning source range, a MAC+range entry whose range is now
   * shadowed by a more specific range such as a newer /25, a range-named query compatible with an
   * unconfigured source MAC admitted through a network, or a historically logged removed/moved
   * client name whose hidden MAC may now belong to another configured MAC client).
   */
  dependsOnMac?: {
    profile: string;
    entry: string;
    /** For `hidden_mac`: the configured MAC client entry whose MAC could match, distinct from `entry` on fallthrough. */
    macClient?: string;
    reason?: "partial_macs" | "mac_or_range" | "mac_or_shadowed_range" | "unconfigured_mac" | "hidden_mac";
    /** For `mac_or_shadowed_range`: the profile a range-only match now yields (or null if refused). */
    altProfile?: string | null;
    /** For `mac_or_shadowed_range`: the range client entry now preferred over `entry`, if any. */
    altEntry?: string;
  };
  /**
   * Set when a hidden MAC from this historical query could now be listed on another client entry
   * whose MAC match (or MAC-based admission) would yield a different profile today.
   */
  possibleMacOverride?: { profile: string; entry: string; macClient: string };
  /**
   * Distinct-profile configured MAC alternatives (preserving MAC owner `macClient` vs profile
   * supplier `entry`) across all eligible configured MAC clients other than the matched entry.
   */
  possibleMacOverrides?: { profile: string; entry: string; macClient: string }[];
  /**
   * Set when a configured MAC path yields the same effective profile as `profileId` through a
   * different supplier than `through` (e.g. a configured MAC owner vs the default profile).
   */
  alternateMacAttribution?: { entry: string; macClient: string };
  /**
   * Set when a client name inferred as a MAC-only entry today could have historically matched this
   * record by a source range without that MAC (e.g. a former range client later edited to a MAC),
   * recording what replaying the MAC-less source address yields today when it differs.
   */
  possibleRangeFallback?: {
    profile: string | null;
    through: SingleThrough;
    passedOver: PassedOver[];
    defaultPassedOver?: "profile_missing" | "not_admitted";
    dependsOnMac?: { profile: string; entry: string; reason: "unconfigured_mac" };
    /** All profile IDs reachable on the MAC-less / unconfigured-MAC range path. */
    reachableProfiles?: string[];
  };
  /** Complete set of concrete profile IDs reachable across all feasible paths for this record. */
  feasibleProfiles?: string[];
  /** True when an admission check on a feasible path returned `unknown`, preventing a definite difference claim. */
  hasUnknownFeasibleProfile?: boolean;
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

  // Determine MAC match vs range ambiguity:
  // - Logged MAC: definitely matched by that MAC's first owner.
  // - Named client owning MAC(s) AND listing a source range that covers `parsedIp`:
  //   - When it still owns the winning prefix: could have matched by MAC or by its range (`macOrRangeAmbiguous`).
  //   - When another entry now owns a more specific (or earlier identical) prefix at `parsedIp` (e.g. a newly
  //     preferred /25 over a former /24 owner): it could still have named the historical query by range, so evaluate
  //     both the MAC path and the range path and preserve uncertainty whenever they disagree (`macOrShadowedRange`).
  // - Named client owning MAC(s) with no source range covering `parsedIp`: matched by MAC (`macIdx = namedIdx`).
  const namedRanges = named ? (compiled.membersByName.get(named.name ?? "")?.ranges ?? []) : [];
  const namedCoversIp =
    loggedMac === null &&
    named !== undefined &&
    parsedIp !== null &&
    (byRangeAll.some((x) => x.index === namedIdx) || namedRanges.some((r) => rangeContains(r, parsedIp)));
  const macOrRangeAmbiguous = loggedMac === null && named !== undefined && ownedNamedMacs.length > 0 && winningRange?.index === namedIdx;
  const macOrShadowedRange =
    loggedMac === null && named !== undefined && ownedNamedMacs.length > 0 && namedCoversIp && winningRange?.index !== namedIdx;
  const macIdx =
    loggedMac !== null
      ? compiled.macOwner.get(loggedMac)
      : named !== undefined && ownedNamedMacs.length > 0 && !namedCoversIp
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

  const sameSingleThrough = (a: SingleThrough, b: SingleThrough): boolean => {
    if (a.kind !== b.kind) return false;
    if (a.kind === "mac_entry" && b.kind === "mac_entry") return a.entry === b.entry;
    if (a.kind === "range_entry" && b.kind === "range_entry") return a.entry === b.entry && a.range === b.range;
    if (a.kind === "mac_or_range_entry" && b.kind === "mac_or_range_entry") return a.entry === b.entry && a.range === b.range;
    return true;
  };

  // Reuse `byRangeAll` and compiled interval/MAC admission lookup once for `parsedIp` instead of
  // calling `evaluateAt` per configured MAC (eliminating O(M * R) range scans at 4096-entry limits).
  const analyzeHiddenConfiguredMacs = (
    choiceProfileId: string | null,
    choiceThrough: ProfileChoice["through"],
    skipOwnerIdx: number | undefined,
    choicePassedOver: readonly PassedOver[],
  ): {
    conflict: { profile: string; entry: string; macClient: string; ownerIdx: number; stopPos: number } | null;
    possibleMacOverrides: { profile: string; entry: string; macClient: string }[];
    allConfiguredMacProfiles: string[];
    alternateMacAttribution: { entry: string; macClient: string } | undefined;
    annotatedPassedOver: PassedOver[];
    unconditionalPassedOver: PassedOver[];
    annotatePassedOver: (list: readonly PassedOver[]) => PassedOver[];
  } => {
    const ipAdmittedCache = new Map<string, boolean>();
    const profileAdmitsIp = (profileId: string): boolean => {
      const cached = ipAdmittedCache.get(profileId);
      if (cached !== undefined) return cached;
      const rule = admissions.getRuleInfo(profileId);
      const ok =
        rule !== null &&
        rule.kind !== "none" &&
        (rule.kind === "all" ||
          (parsedIp !== null &&
            (parsedIp.family === 4
              ? v4PiecesContainPoint(rule.v4Pieces, parsedIp.value)
              : v6PiecesContainPoint(rule.v6Pieces, parsedIp.value))));
      ipAdmittedCache.set(profileId, ok);
      return ok;
    };

    let ipWinnerPos = byRangeAll.length;
    let ipFallbackProfile: string | null = null;
    let ipFallbackEntry = "";
    for (let k = 0; k < byRangeAll.length; k++) {
      const match = byRangeAll[k];
      const c = match ? compiled.clients[match.index] : undefined;
      if (c?.profile && profileAdmitsIp(c.profile)) {
        ipWinnerPos = k;
        ipFallbackProfile = c.profile;
        ipFallbackEntry = c.name ?? "";
        break;
      }
    }
    if (ipFallbackProfile === null && defaultProfile && profileAdmitsIp(defaultProfile)) {
      ipFallbackProfile = defaultProfile;
    }

    const macFallthroughWinner = new Map<string, { profile: string; entry: string; pos: number }>();
    for (let k = 0; k < ipWinnerPos; k++) {
      const match = byRangeAll[k];
      const c = match ? compiled.clients[match.index] : undefined;
      if (!c?.profile) continue;
      const rule = admissions.getRuleInfo(c.profile);
      if (!rule || rule.macPieces.length === 0) continue;
      for (const piece of rule.macPieces) {
        for (const m of piece) {
          if (compiled.macOwner.has(m) && !macFallthroughWinner.has(m)) {
            macFallthroughWinner.set(m, { profile: c.profile, entry: c.name ?? "", pos: k });
          }
        }
      }
    }
    if (ipWinnerPos === byRangeAll.length && ipFallbackProfile === null && defaultProfile) {
      const rule = admissions.getRuleInfo(defaultProfile);
      if (rule && rule.macPieces.length > 0) {
        for (const piece of rule.macPieces) {
          for (const m of piece) {
            if (compiled.macOwner.has(m) && !macFallthroughWinner.has(m)) {
              macFallthroughWinner.set(m, { profile: defaultProfile, entry: "", pos: byRangeAll.length });
            }
          }
        }
      }
    }

    const isDifferentSameProfileSupplier = (supplierKind: "mac" | "range" | "default", supplierEntry: string): boolean => {
      if (choiceProfileId === null) return false;
      if (choiceThrough.kind === "mac_or_shadowed_range_entry") return false;
      if (supplierKind === "mac") {
        return !(choiceThrough.kind === "mac_entry" && choiceThrough.entry === supplierEntry);
      }
      if (supplierKind === "range") {
        return !(
          (choiceThrough.kind === "range_entry" || choiceThrough.kind === "mac_or_range_entry") &&
          choiceThrough.entry === supplierEntry
        );
      }
      return choiceThrough.kind !== "default";
    };

    let conflict: { profile: string; entry: string; macClient: string; ownerIdx: number; stopPos: number } | null = null;
    const overridesByProfile = new Map<string, { profile: string; entry: string; macClient: string }>();
    const allConfiguredMacProfileSet = new Set<string>();
    let alternateMacAttribution: { entry: string; macClient: string } | undefined;
    let minStopPos = Number.POSITIVE_INFINITY;
    const admittedRangeEntries = new Set<string>();

    const recordOverride = (profile: string, entry: string, macClient: string, ownerIdx: number, stopPos: number) => {
      if (!conflict) {
        conflict = { profile, entry, macClient, ownerIdx, stopPos };
      }
      if (!overridesByProfile.has(profile)) {
        overridesByProfile.set(profile, { profile, entry, macClient });
      }
    };

    for (const [configuredMac, ownerIdx] of compiled.macOwner) {
      if (skipOwnerIdx !== undefined && ownerIdx === skipOwnerIdx) continue;
      const owner = compiled.clients[ownerIdx];
      if (owner?.profile) {
        const rule = admissions.getRuleInfo(owner.profile);
        if (rule !== null && rule.kind !== "none") {
          const admitted = rule.kind === "all" || ruleHasMac(rule, configuredMac) || (parsedIp !== null && profileAdmitsIp(owner.profile));
          if (admitted) {
            minStopPos = -1;
            allConfiguredMacProfileSet.add(owner.profile);
            const ownerName = owner.name ?? "";
            if (owner.profile !== choiceProfileId) {
              recordOverride(owner.profile, ownerName, ownerName, ownerIdx, -1);
            } else if (!alternateMacAttribution && isDifferentSameProfileSupplier("mac", ownerName)) {
              alternateMacAttribution = { entry: ownerName, macClient: ownerName };
            }
            continue;
          }
          if (parsedIp === null && (rule.v4Pieces.length > 0 || rule.v6Pieces.length > 0)) continue;
        }
      }
      const ft = macFallthroughWinner.get(configuredMac);
      if (ft) {
        if (ft.pos < minStopPos) minStopPos = ft.pos;
        if (ft.entry) admittedRangeEntries.add(ft.entry);
        allConfiguredMacProfileSet.add(ft.profile);
        const ownerName = owner?.name ?? "";
        if (ft.profile !== choiceProfileId) {
          recordOverride(ft.profile, ft.entry, ownerName, ownerIdx, ft.pos);
        } else if (
          !alternateMacAttribution &&
          isDifferentSameProfileSupplier(ft.entry ? "range" : "default", ft.entry)
        ) {
          alternateMacAttribution = { entry: ft.entry, macClient: ownerName };
        }
        continue;
      }
      if (parsedIp === null && defaultProfile) {
        const defRule = admissions.getRuleInfo(defaultProfile);
        if (defRule && defRule.kind === "rules" && (defRule.v4Pieces.length > 0 || defRule.v6Pieces.length > 0)) {
          continue;
        }
      }
      if (ipFallbackProfile !== null) {
        allConfiguredMacProfileSet.add(ipFallbackProfile);
        const ownerName = owner?.name ?? "";
        if (ipFallbackProfile !== choiceProfileId) {
          recordOverride(ipFallbackProfile, ipFallbackEntry, ownerName, ownerIdx, ipWinnerPos);
        } else if (
          !alternateMacAttribution &&
          isDifferentSameProfileSupplier(ipFallbackEntry ? "range" : "default", ipFallbackEntry)
        ) {
          alternateMacAttribution = { entry: ipFallbackEntry, macClient: ownerName };
        }
      }
    }

    const profileAdmitsEligibleConfiguredMac = (profileId: string): boolean => {
      const rule = admissions.getRuleInfo(profileId);
      if (!rule || rule.macPieces.length === 0) return false;
      if (rule.macUpperBound <= compiled.macOwner.size) {
        for (const piece of rule.macPieces) {
          for (const m of piece) {
            const ownerIdx = compiled.macOwner.get(m);
            if (ownerIdx !== undefined && (skipOwnerIdx === undefined || ownerIdx !== skipOwnerIdx)) {
              return true;
            }
          }
        }
        return false;
      }
      for (const [m, ownerIdx] of compiled.macOwner) {
        if (skipOwnerIdx !== undefined && ownerIdx === skipOwnerIdx) continue;
        if (ruleHasMac(rule, m)) return true;
      }
      return false;
    };

    const annotatePassedOver = (list: readonly PassedOver[]): PassedOver[] => {
      let rangeCursor = 0;
      return list.map((p) => {
        let pos: number | undefined;
        for (let k = rangeCursor; k < byRangeAll.length; k++) {
          const match = byRangeAll[k];
          const c = match ? compiled.clients[match.index] : undefined;
          if (c && (c.name ?? "") === p.entry) {
            pos = k;
            rangeCursor = k + 1;
            break;
          }
        }
        if (p.why === "not_admitted" && p.profile && (admittedRangeEntries.has(p.entry) || profileAdmitsEligibleConfiguredMac(p.profile))) {
          return { ...p, conditionalOnMac: true, conditionalReason: "mac_admits" };
        }
        if (pos !== undefined && pos > minStopPos) {
          return { ...p, conditionalOnMac: true, conditionalReason: "bypassed_by_mac" };
        }
        return p;
      });
    };
    const annotatedPassedOver = annotatePassedOver(choicePassedOver);
    const unconditionalPassedOver = annotatedPassedOver.filter((p) => !p.conditionalOnMac);
    return {
      conflict,
      possibleMacOverrides: [...overridesByProfile.values()],
      allConfiguredMacProfiles: [...allConfiguredMacProfileSet],
      alternateMacAttribution,
      annotatedPassedOver,
      unconditionalPassedOver,
      annotatePassedOver,
    };
  };

  // Computes the exact set of profile IDs reachable on the MAC-less / unconfigured-MAC range path
  // (walking past `unconfigured_mac` entries to later range entries and default, while subtracting
  // unconfigured MAC sets already intercepted by earlier entries).
  const collectRangeReachableProfiles = (): { profiles: string[]; hasUnknown: boolean } => {
    const out = new Set<string>();
    let hasUnknown = false;
    const coveredUnconfPieces = new Set<ReadonlySet<string>>();
    const hasUncoveredUnconf = (profileId: string): boolean => {
      const rule = admissions.getRuleInfo(profileId);
      if (!rule) return false;
      const pieces = admissions.getUnconfiguredMacPieces(rule);
      if (pieces.length === 0) return false;
      if (coveredUnconfPieces.size === 0) {
        for (const p of pieces) coveredUnconfPieces.add(p);
        return true;
      }
      const prevPieces = [...coveredUnconfPieces];
      let uncovered = false;
      for (const piece of pieces) {
        if (coveredUnconfPieces.has(piece)) continue;
        for (const m of piece) {
          if (prevPieces.every((s) => !s.has(m))) {
            uncovered = true;
            break;
          }
        }
        if (uncovered) break;
      }
      for (const p of pieces) coveredUnconfPieces.add(p);
      return uncovered;
    };

    for (const { index } of byRangeAll) {
      const entry = clients[index];
      if (!entry?.profile || admissions.isMissing(entry.profile)) continue;
      const a = admissions.checkCandidateMacs(entry.profile, [], parsedIp, {
        macPresenceUncertain: false,
        allowUnconfiguredMac: true,
      });
      if (a.status === "admitted") {
        out.add(entry.profile);
        return { profiles: [...out], hasUnknown };
      }
      if (a.status === "depends_on_mac" && a.reason === "unconfigured_mac") {
        if (hasUncoveredUnconf(entry.profile)) out.add(entry.profile);
        continue;
      }
      if (a.status === "unknown") hasUnknown = true;
    }
    if (defaultProfile && !admissions.isMissing(defaultProfile)) {
      const a = admissions.checkCandidateMacs(defaultProfile, [], parsedIp, {
        macPresenceUncertain: false,
        allowUnconfiguredMac: true,
      });
      if (a.status === "admitted") {
        out.add(defaultProfile);
      } else if (a.status === "depends_on_mac" && a.reason === "unconfigured_mac") {
        if (hasUncoveredUnconf(defaultProfile)) out.add(defaultProfile);
      } else if (a.status === "unknown") {
        hasUnknown = true;
      }
    }
    return { profiles: [...out], hasUnknown };
  };

  const collectOwnedNamedMacProfiles = (): { profiles: string[]; hasUnknown: boolean } => {
    if (!named || ownedNamedMacs.length === 0) return { profiles: [], hasUnknown: false };
    const out = new Set<string>();
    let hasUnknown = false;
    const rangesAfterMac = byRangeAll.filter((x) => x.index !== namedIdx);
    for (const m of ownedNamedMacs) {
      let resolved = false;
      if (named.profile && !admissions.isMissing(named.profile)) {
        const res = admissions.check(named.profile, m, parsedIp);
        if (res.status === "admitted") {
          out.add(named.profile);
          resolved = true;
        } else if (res.status === "unknown") {
          hasUnknown = true;
          resolved = true;
        }
      }
      if (resolved) continue;
      for (const { index } of rangesAfterMac) {
        const entry = clients[index];
        if (!entry?.profile || admissions.isMissing(entry.profile)) continue;
        const res = admissions.check(entry.profile, m, parsedIp);
        if (res.status === "admitted") {
          out.add(entry.profile);
          resolved = true;
          break;
        }
        if (res.status === "unknown") {
          hasUnknown = true;
          resolved = true;
          break;
        }
      }
      if (resolved) continue;
      if (defaultProfile && !admissions.isMissing(defaultProfile)) {
        const res = admissions.check(defaultProfile, m, parsedIp);
        if (res.status === "admitted") out.add(defaultProfile);
        else if (res.status === "unknown") hasUnknown = true;
      }
    }
    return { profiles: [...out], hasUnknown };
  };

  const mergeFeasible = (
    ...groups: readonly (readonly string[] | undefined)[]
  ): string[] => {
    const set = new Set<string>();
    for (const g of groups) {
      if (!g) continue;
      for (const p of g) {
        if (p) set.add(p);
      }
    }
    return [...set];
  };

  const buildMacConflictPassedOver = (ownerIdx: number, stopPos: number): PassedOver[] => {
    if (stopPos < 0) return [];
    const out: PassedOver[] = [];
    const pushEntry = (c: ClientDef) => {
      if (!c.profile) {
        out.push({ entry: c.name ?? "", why: "no_profile" });
      } else if (admissions.isMissing(c.profile)) {
        out.push({ entry: c.name ?? "", why: "profile_missing", profile: c.profile });
      } else {
        out.push({ entry: c.name ?? "", why: "not_admitted", profile: c.profile });
      }
    };
    const owner = compiled.clients[ownerIdx];
    if (owner) pushEntry(owner);
    const limit = Math.min(stopPos, byRangeAll.length);
    for (let k = 0; k < limit; k++) {
      const match = byRangeAll[k];
      if (!match || match.index === ownerIdx) continue;
      const c = compiled.clients[match.index];
      if (c) pushEntry(c);
    }
    return out;
  };

  const finish = (choice: ProfileChoice): ProfileChoice => {
    // Explicit MAC or address-only records have a single concrete path (fast path).
    if (!hasClientName) {
      return {
        ...choice,
        feasibleProfiles: choice.profileId ? [choice.profileId] : [],
      };
    }
    if (macIdx !== undefined) {
      return choice;
    }
    const rangeReach = collectRangeReachableProfiles();
    const ownMacReach = macOrRangeAmbiguous ? collectOwnedNamedMacProfiles() : { profiles: [], hasUnknown: false };
    const hasUnknownFeasible = rangeReach.hasUnknown || ownMacReach.hasUnknown;

    if (compiled.macOwner.size === 0) {
      return {
        ...choice,
        feasibleProfiles: mergeFeasible(
          choice.profileId ? [choice.profileId] : undefined,
          ownMacReach.profiles,
          rangeReach.profiles,
        ),
        ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
      };
    }
    const skipOwnerIdx = historicalClientName ? undefined : namedIdx >= 0 ? namedIdx : undefined;
    const {
      conflict,
      possibleMacOverrides,
      allConfiguredMacProfiles,
      alternateMacAttribution,
      annotatedPassedOver,
      unconditionalPassedOver,
    } = analyzeHiddenConfiguredMacs(
      choice.profileId,
      choice.through,
      skipOwnerIdx,
      choice.passedOver,
    );
    const feasibleProfiles = mergeFeasible(
      choice.profileId ? [choice.profileId] : undefined,
      ownMacReach.profiles,
      rangeReach.profiles,
      allConfiguredMacProfiles,
    );
    if (choice.dependsOnMac) {
      return {
        ...choice,
        passedOver: annotatedPassedOver,
        ...(possibleMacOverrides.length > 0
          ? { possibleMacOverride: possibleMacOverrides[0], possibleMacOverrides }
          : {}),
        feasibleProfiles,
        ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
      };
    }
    if (historicalClientName) {
      // Historically logged under a removed or moved range-named client: any configured MAC whose
      // effective profile differs means the current outcome depends on the hidden MAC. Preserve
      // both MAC-owner and profile-supplier identities and suppress conditional/bypassed pass-overs.
      if (conflict) {
        const macPathPassed = buildMacConflictPassedOver(conflict.ownerIdx, conflict.stopPos);
        const hasPathDiff = unconditionalPassedOver.length !== annotatedPassedOver.length || macPathPassed.length > 0;
        return {
          profileId: null,
          through: { kind: "none" },
          passedOver: unconditionalPassedOver,
          ...(hasPathDiff ? { pathPassedOver: { mac: macPathPassed, range: annotatedPassedOver } } : {}),
          ...(possibleMacOverrides.length > 0 ? { possibleMacOverrides } : {}),
          feasibleProfiles,
          ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
          dependsOnMac: {
            profile: conflict.profile,
            entry: conflict.entry,
            macClient: conflict.macClient,
            reason: "hidden_mac",
          },
        };
      }
      return {
        ...choice,
        passedOver: annotatedPassedOver,
        ...(alternateMacAttribution ? { alternateMacAttribution } : {}),
        feasibleProfiles,
        ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
      };
    }
    // The named client still owns the winning source range at this address, yet a MAC hidden behind
    // that range at query time may now be listed on a different client entry assigning another profile.
    if (conflict) {
      return {
        ...choice,
        passedOver: annotatedPassedOver,
        possibleMacOverride: { profile: conflict.profile, entry: conflict.entry, macClient: conflict.macClient },
        possibleMacOverrides,
        feasibleProfiles,
        ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
      };
    }
    return {
      ...choice,
      passedOver: annotatedPassedOver,
      ...(alternateMacAttribution ? { alternateMacAttribution } : {}),
      feasibleProfiles,
      ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
    };
  };

  // Replays a purely range-based (MAC-less) lookup for `parsedIp` when a client name inferred as a
  // MAC-only entry today may have historically matched this record by a source range before being edited.
  const evalMacLessRangePath = (entryNameForUncertain: string): NonNullable<ProfileChoice["possibleRangeFallback"]> => {
    const rangePassed: PassedOver[] = [];
    for (const { index, range } of byRangeAll) {
      const entry = clients[index];
      if (!entry) continue;
      if (!entry.profile) {
        rangePassed.push({ entry: entry.name ?? "", why: "no_profile" });
        continue;
      }
      if (admissions.isMissing(entry.profile)) {
        rangePassed.push({ entry: entry.name ?? "", why: "profile_missing", profile: entry.profile });
        continue;
      }
      const a = admissions.checkCandidateMacs(entry.profile, [], parsedIp, {
        macPresenceUncertain: false,
        allowUnconfiguredMac: true,
      });
      if (a.status === "admitted") {
        return { profile: entry.profile, through: { kind: "range_entry", entry: entry.name ?? "", range }, passedOver: rangePassed };
      }
      if (a.status === "depends_on_mac" && a.reason === "unconfigured_mac") {
        return {
          profile: null,
          through: { kind: "none" },
          passedOver: rangePassed,
          dependsOnMac: { profile: entry.profile, entry: entryNameForUncertain, reason: "unconfigured_mac" },
        };
      }
      rangePassed.push({ entry: entry.name ?? "", why: "not_admitted", profile: entry.profile });
    }
    if (defaultProfile) {
      if (admissions.isMissing(defaultProfile)) {
        return { profile: null, through: { kind: "none" }, passedOver: rangePassed, defaultPassedOver: "profile_missing" };
      }
      const a = admissions.checkCandidateMacs(defaultProfile, [], parsedIp, {
        macPresenceUncertain: false,
        allowUnconfiguredMac: true,
      });
      if (a.status === "admitted") {
        return { profile: defaultProfile, through: { kind: "default" }, passedOver: rangePassed };
      }
      if (a.status === "depends_on_mac" && a.reason === "unconfigured_mac") {
        return {
          profile: null,
          through: { kind: "none" },
          passedOver: rangePassed,
          dependsOnMac: { profile: defaultProfile, entry: entryNameForUncertain, reason: "unconfigured_mac" },
        };
      }
      return { profile: null, through: { kind: "none" }, passedOver: rangePassed, defaultPassedOver: "not_admitted" };
    }
    return { profile: null, through: { kind: "none" }, passedOver: rangePassed };
  };

  const samePassedOver = (a: PassedOver, b: PassedOver): boolean =>
    a.entry === b.entry && a.why === b.why && a.profile === b.profile;
  const samePassedList = (a: readonly PassedOver[], b: readonly PassedOver[]): boolean =>
    a.length === b.length && a.every((x, i) => b[i] !== undefined && samePassedOver(x, b[i]));

  let macEntryWasPassedOver = false;

  const attachHistoricalRangeFallback = (choice: ProfileChoice): ProfileChoice => {
    // Concrete explicit-MAC records (`loggedMac !== null`) definitely carried that MAC: fast path.
    if (loggedMac !== null) {
      return {
        ...choice,
        feasibleProfiles: choice.profileId ? [choice.profileId] : [],
      };
    }
    if (!macEntry || choice.through.kind === "mac_or_shadowed_range_entry") {
      return choice;
    }
    const rawFallback = evalMacLessRangePath(macEntry.name ?? "");
    const rangeReach = collectRangeReachableProfiles();
    const ownMacReach = choice.dependsOnMac ? collectOwnedNamedMacProfiles() : { profiles: choice.profileId ? [choice.profileId] : [], hasUnknown: false };
    const hasUnknownFeasible = rangeReach.hasUnknown || ownMacReach.hasUnknown;
    const hasOtherConfiguredMacOwners = compiled.macOwner.size > ownedNamedMacs.length;

    let annotatedChoicePassed: PassedOver[] = choice.passedOver.map((p, idx) =>
      idx === 0 && macEntryWasPassedOver
        ? { ...p, conditionalOnMac: true, conditionalReason: "mac_entry_only" as const }
        : p,
    );
    let annotatedFallback: NonNullable<ProfileChoice["possibleRangeFallback"]> = {
      ...rawFallback,
      reachableProfiles: rangeReach.profiles,
    };
    let macConflict: { profile: string; entry: string; macClient: string } | null = null;
    let macOverrides: { profile: string; entry: string; macClient: string }[] = [];
    let allConfiguredMacProfiles: string[] = [];
    let altMacAttr: { entry: string; macClient: string } | undefined;

    if (hasOtherConfiguredMacOwners) {
      const hidden = analyzeHiddenConfiguredMacs(choice.profileId, choice.through, namedIdx, choice.passedOver);
      annotatedChoicePassed = hidden.annotatedPassedOver.map((p, idx) =>
        idx === 0 && macEntryWasPassedOver
          ? { ...p, conditionalOnMac: true, conditionalReason: "mac_entry_only" as const }
          : p,
      );
      if (rawFallback.passedOver.length > 0) {
        annotatedFallback = {
          ...annotatedFallback,
          passedOver: hidden.annotatePassedOver(rawFallback.passedOver),
        };
      }
      allConfiguredMacProfiles = hidden.allConfiguredMacProfiles;
      if (hidden.conflict) {
        macConflict = {
          profile: hidden.conflict.profile,
          entry: hidden.conflict.entry,
          macClient: hidden.conflict.macClient,
        };
        macOverrides = hidden.possibleMacOverrides;
      } else {
        altMacAttr = hidden.alternateMacAttribution;
      }
    }

    const rangeDiffers = choice.dependsOnMac
      ? annotatedFallback.profile !== null || annotatedFallback.dependsOnMac !== undefined
      : annotatedFallback.dependsOnMac !== undefined ||
        annotatedFallback.profile !== choice.profileId ||
        !sameSingleThrough(choice.through, annotatedFallback.through);

    const pathPassedOver = samePassedList(annotatedChoicePassed, annotatedFallback.passedOver)
      ? undefined
      : { mac: annotatedChoicePassed, range: annotatedFallback.passedOver };

    const feasibleProfiles = mergeFeasible(
      ownMacReach.profiles,
      rangeReach.profiles,
      allConfiguredMacProfiles,
    );

    return {
      ...choice,
      passedOver: annotatedChoicePassed,
      ...(pathPassedOver ? { pathPassedOver } : {}),
      ...(rangeDiffers ? { possibleRangeFallback: annotatedFallback } : {}),
      ...(macConflict ? { possibleMacOverride: macConflict, possibleMacOverrides: macOverrides } : {}),
      ...(!macConflict && altMacAttr ? { alternateMacAttribution: altMacAttr } : {}),
      feasibleProfiles,
      ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
    };
  };

  if (macOrShadowedRange) {
    const namedClient = named;
    type PathChoice = Omit<ProfileChoice, "through"> & { through: SingleThrough };
    const intersectPassedOver = (a: readonly PassedOver[], b: readonly PassedOver[]): PassedOver[] =>
      a.filter((x) => b.some((y) => samePassedOver(x, y)));

    // Compare the MAC-match path (query carried one of `named`'s MACs) against the range-match path
    // (query was historically named by `named`'s range before a more specific range like a /25 was preferred).
    const evalPath = (pathMacs: readonly string[], pathAllowUnconf: boolean, firstMacEntry: ClientDef | undefined): PathChoice => {
      const pathPassed: PassedOver[] = [];
      const macOwnerName = firstMacEntry?.name ?? "";
      const tryPathEntry = (
        entry: ClientDef,
      ): { profile: string } | { dependsOnMac: string; reason: "partial_macs" | "mac_or_range" | "unconfigured_mac" } | null => {
        if (!entry.profile) {
          pathPassed.push({ entry: entry.name ?? "", why: "no_profile" });
          return null;
        }
        if (admissions.isMissing(entry.profile)) {
          pathPassed.push({ entry: entry.name ?? "", why: "profile_missing", profile: entry.profile });
          return null;
        }
        const a = admissions.checkCandidateMacs(entry.profile, pathMacs, parsedIp, {
          macPresenceUncertain: false,
          allowUnconfiguredMac: pathAllowUnconf,
        });
        if (a.status === "admitted") return { profile: entry.profile };
        if (a.status === "depends_on_mac") return { dependsOnMac: entry.profile, reason: a.reason };
        pathPassed.push({ entry: entry.name ?? "", why: "not_admitted", profile: entry.profile });
        return null;
      };
      if (firstMacEntry) {
        const t = tryPathEntry(firstMacEntry);
        if (t && "profile" in t) return { profileId: t.profile, through: { kind: "mac_entry", entry: firstMacEntry.name ?? "" }, passedOver: pathPassed };
        if (t) return { profileId: null, through: { kind: "none" }, passedOver: pathPassed, dependsOnMac: { profile: t.dependsOnMac, entry: macOwnerName, reason: t.reason } };
      }
      const rangesToWalk = firstMacEntry ? byRangeAll.filter((x) => x.index !== namedIdx) : byRangeAll;
      for (const { index, range } of rangesToWalk) {
        const entry = clients[index];
        if (!entry) continue;
        const t = tryPathEntry(entry);
        if (t && "profile" in t) return { profileId: t.profile, through: { kind: "range_entry", entry: entry.name ?? "", range }, passedOver: pathPassed };
        if (t) {
          // Attribute MAC-set uncertainty (`partial_macs` / `mac_or_range`) to the actual MAC owner,
          // never to a range-only fallthrough entry that owns no MACs.
          const dependsEntry = t.reason === "unconfigured_mac" ? (namedClient.name ?? "") : macOwnerName || (namedClient.name ?? "");
          return { profileId: null, through: { kind: "none" }, passedOver: pathPassed, dependsOnMac: { profile: t.dependsOnMac, entry: dependsEntry, reason: t.reason } };
        }
      }
      if (defaultProfile) {
        if (admissions.isMissing(defaultProfile)) {
          return { profileId: null, through: { kind: "none" }, passedOver: pathPassed, defaultPassedOver: "profile_missing" };
        }
        const a = admissions.checkCandidateMacs(defaultProfile, pathMacs, parsedIp, {
          macPresenceUncertain: false,
          allowUnconfiguredMac: pathAllowUnconf,
        });
        if (a.status === "admitted") return { profileId: defaultProfile, through: { kind: "default" }, passedOver: pathPassed };
        if (a.status === "depends_on_mac") {
          const dependsEntry = a.reason === "unconfigured_mac" ? (namedClient.name ?? "") : macOwnerName || (namedClient.name ?? "");
          return { profileId: null, through: { kind: "none" }, passedOver: pathPassed, dependsOnMac: { profile: defaultProfile, entry: dependsEntry, reason: a.reason } };
        }
        return { profileId: null, through: { kind: "none" }, passedOver: pathPassed, defaultPassedOver: "not_admitted" };
      }
      return { profileId: null, through: { kind: "none" }, passedOver: pathPassed };
    };

    const macChoice = evalPath(ownedNamedMacs, false, namedClient);
    const rangeChoice = evalPath([], true, undefined);
    const commonPassed = intersectPassedOver(macChoice.passedOver, rangeChoice.passedOver);
    const pathPassedOver = samePassedList(macChoice.passedOver, rangeChoice.passedOver)
      ? undefined
      : { mac: macChoice.passedOver, range: rangeChoice.passedOver };
    const rangeReach = collectRangeReachableProfiles();
    const ownMacReach = macChoice.dependsOnMac
      ? collectOwnedNamedMacProfiles()
      : { profiles: macChoice.profileId ? [macChoice.profileId] : [], hasUnknown: false };
    const hasUnknownFeasible = rangeReach.hasUnknown || ownMacReach.hasUnknown;
    const hasOtherConfiguredMacOwners = compiled.macOwner.size > ownedNamedMacs.length;
    const rangeEntryName = rangeChoice.through.kind === "range_entry" ? rangeChoice.through.entry : "";
    const hiddenForShadowed = hasOtherConfiguredMacOwners
      ? analyzeHiddenConfiguredMacs(null, { kind: "none" }, namedIdx, commonPassed)
      : null;
    const extraShadowedOverrides = hiddenForShadowed
      ? hiddenForShadowed.possibleMacOverrides.filter(
          (o) => !(o.macClient !== o.entry && o.profile === rangeChoice.profileId && o.entry === rangeEntryName),
        )
      : [];
    const annotatedCommonPassed = hiddenForShadowed ? hiddenForShadowed.annotatedPassedOver : commonPassed;
    const shadowedFeasibleProfiles = mergeFeasible(
      ownMacReach.profiles,
      rangeReach.profiles,
      hiddenForShadowed?.allConfiguredMacProfiles,
    );

    if (macChoice.dependsOnMac) {
      return {
        ...macChoice,
        passedOver: annotatedCommonPassed,
        ...(pathPassedOver ? { pathPassedOver } : {}),
        ...(extraShadowedOverrides.length > 0
          ? { possibleMacOverride: extraShadowedOverrides[0], possibleMacOverrides: extraShadowedOverrides }
          : {}),
        feasibleProfiles: shadowedFeasibleProfiles,
        ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
      };
    }
    if (rangeChoice.dependsOnMac) {
      return {
        ...rangeChoice,
        passedOver: annotatedCommonPassed,
        ...(pathPassedOver ? { pathPassedOver } : {}),
        ...(extraShadowedOverrides.length > 0
          ? { possibleMacOverride: extraShadowedOverrides[0], possibleMacOverrides: extraShadowedOverrides }
          : {}),
        feasibleProfiles: shadowedFeasibleProfiles,
        ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
      };
    }
    if (macChoice.profileId !== rangeChoice.profileId) {
      return {
        profileId: null,
        through: { kind: "none" },
        passedOver: annotatedCommonPassed,
        ...(pathPassedOver ? { pathPassedOver } : {}),
        ...(extraShadowedOverrides.length > 0
          ? { possibleMacOverride: extraShadowedOverrides[0], possibleMacOverrides: extraShadowedOverrides }
          : {}),
        feasibleProfiles: shadowedFeasibleProfiles,
        ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
        dependsOnMac: {
          profile: macChoice.profileId ?? "",
          entry: namedClient.name ?? "",
          reason: "mac_or_shadowed_range",
          altProfile: rangeChoice.profileId,
          altEntry: rangeEntryName,
        },
      };
    }
    const combinedThrough: ProfileChoice["through"] = sameSingleThrough(macChoice.through, rangeChoice.through)
      ? rangeChoice.through
      : { kind: "mac_or_shadowed_range_entry", macThrough: macChoice.through, rangeThrough: rangeChoice.through };
    return finish({
      ...rangeChoice,
      through: combinedThrough,
      passedOver: commonPassed,
      ...(pathPassedOver ? { pathPassedOver } : {}),
    });
  }

  if (macEntry) {
    const t = tryEntry(macEntry);
    if (t && "profile" in t) {
      return attachHistoricalRangeFallback({
        profileId: t.profile,
        through: { kind: "mac_entry", entry: macEntry.name ?? "" },
        passedOver,
      });
    }
    if (t) {
      return attachHistoricalRangeFallback({
        profileId: null,
        through: { kind: "none" },
        passedOver,
        dependsOnMac: { profile: t.dependsOnMac, entry: macEntry.name ?? "", reason: t.reason },
      });
    }
    macEntryWasPassedOver = passedOver.length > 0;
  }

  const byRange = macIdx !== undefined ? byRangeAll.filter((x) => x.index !== macIdx) : byRangeAll;
  for (const { index, range } of byRange) {
    const entry = clients[index];
    if (!entry) continue;
    const t = tryEntry(entry);
    if (t && "profile" in t) {
      return attachHistoricalRangeFallback(
        finish({
          profileId: t.profile,
          through:
            macOrRangeAmbiguous && index === namedIdx
              ? { kind: "mac_or_range_entry", entry: entry.name ?? "", range }
              : { kind: "range_entry", entry: entry.name ?? "", range },
          passedOver,
        }),
      );
    }
    if (t) {
      return attachHistoricalRangeFallback(
        finish({
          profileId: null,
          through: { kind: "none" },
          passedOver,
          dependsOnMac: { profile: t.dependsOnMac, entry: dependsEntryName || (entry.name ?? ""), reason: t.reason },
        }),
      );
    }
  }

  if (defaultProfile) {
    if (admissions.isMissing(defaultProfile)) {
      return attachHistoricalRangeFallback(finish({ profileId: null, through: { kind: "none" }, passedOver, defaultPassedOver: "profile_missing" }));
    }
    const a = admissions.checkCandidateMacs(defaultProfile, candidateMacs, parsedIp, {
      macPresenceUncertain: macOrRangeAmbiguous,
      allowUnconfiguredMac,
    });
    if (a.status === "admitted") return attachHistoricalRangeFallback(finish({ profileId: defaultProfile, through: { kind: "default" }, passedOver }));
    if (a.status === "depends_on_mac") {
      return attachHistoricalRangeFallback(
        finish({
          profileId: null,
          through: { kind: "none" },
          passedOver,
          dependsOnMac: { profile: defaultProfile, entry: dependsEntryName, reason: a.reason },
        }),
      );
    }
    return attachHistoricalRangeFallback(finish({ profileId: null, through: { kind: "none" }, passedOver, defaultPassedOver: "not_admitted" }));
  }
  return attachHistoricalRangeFallback(finish({ profileId: null, through: { kind: "none" }, passedOver }));
}
