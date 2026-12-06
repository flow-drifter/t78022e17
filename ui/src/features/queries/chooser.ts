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
import {
  parseIp,
  parseIpExact,
  rangeContains,
  v4IntervalsContainPoint,
  v6IntervalsContainPoint,
  type V4Interval,
  type V6Interval,
} from "@/lib/net";
import {
  CompiledAdmissions,
  compileClients,
  rangeMatchesForIp,
  ruleHasMac,
  type CompiledProfileAdmission,
} from "@/features/devices/selection";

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

export interface PathOutcome {
  /** Profile chosen on this path, or null when refused. */
  profile: string | null;
  /** How the profile (or refusal) is reached on this path. */
  through: SingleThrough;
  /** True when this outcome only triggers for an unconfigured MAC admitted by `profile`. */
  byUnconfiguredMac?: boolean;
}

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
    /** Distinct concrete outcomes along the MAC-less / unconfigured-MAC range path. */
    outcomes?: PathOutcome[];
  };
  /** Distinct concrete outcomes across the named client's own configured MACs when MAC-uncertain. */
  ownedMacOutcomes?: PathOutcome[];
  /** Distinct concrete outcomes along the range / MAC-less / unconfigured-MAC path when MAC-uncertain. */
  rangeOutcomes?: PathOutcome[];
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

  // Per-call caches keyed by compiled rule and shared interval/MAC pieces so deep nested ranges
  // (e.g. 110 nested IPv6 prefixes referencing 640 client groups) evaluate each rule/piece once.
  const ipAdmittedByRule = new Map<CompiledProfileAdmission, boolean>();
  const v4PieceHit = new Map<readonly V4Interval[], boolean>();
  const v6PieceHit = new Map<readonly V6Interval[], boolean>();

  const ruleAdmitsParsedIp = (rule: CompiledProfileAdmission): boolean => {
    const cached = ipAdmittedByRule.get(rule);
    if (cached !== undefined) return cached;
    let ok = false;
    if (rule.kind === "all") {
      ok = parsedIp !== null;
    } else if (rule.kind !== "none" && parsedIp !== null) {
      if (parsedIp.family === 4) {
        for (const piece of rule.v4Pieces) {
          let hit = v4PieceHit.get(piece);
          if (hit === undefined) {
            hit = v4IntervalsContainPoint(piece, parsedIp.value);
            v4PieceHit.set(piece, hit);
          }
          if (hit) {
            ok = true;
            break;
          }
        }
      } else {
        for (const piece of rule.v6Pieces) {
          let hit = v6PieceHit.get(piece);
          if (hit === undefined) {
            hit = v6IntervalsContainPoint(piece, parsedIp.value);
            v6PieceHit.set(piece, hit);
          }
          if (hit) {
            ok = true;
            break;
          }
        }
      }
    }
    ipAdmittedByRule.set(rule, ok);
    return ok;
  };

  const ruleAdmitsIpOrAll = (rule: CompiledProfileAdmission): boolean =>
    rule.kind === "all" || (parsedIp !== null && ruleAdmitsParsedIp(rule));

  type CandidateCheckResult =
    | { status: "admitted" | "denied" | "unknown" }
    | { status: "depends_on_mac"; reason: "partial_macs" | "mac_or_range" | "unconfigured_mac" };

  const makeCandidateChecker = (
    pathMacs: readonly string[],
    macPresenceUncertain: boolean,
    pathAllowUnconf: boolean,
  ): ((profileId: string) => CandidateCheckResult) => {
    const byRule = new Map<CompiledProfileAdmission, CandidateCheckResult>();
    const macSet = pathMacs.length > 0 ? new Set(pathMacs) : null;
    const pieceOverlapsCache = macSet ? new Map<ReadonlySet<string>, boolean>() : null;

    const pieceOverlaps = (piece: ReadonlySet<string>): boolean => {
      if (!macSet || !pieceOverlapsCache) return false;
      const cached = pieceOverlapsCache.get(piece);
      if (cached !== undefined) return cached;
      let hit = false;
      if (piece.size <= macSet.size) {
        for (const m of piece) {
          if (macSet.has(m)) {
            hit = true;
            break;
          }
        }
      } else {
        for (const m of macSet) {
          if (piece.has(m)) {
            hit = true;
            break;
          }
        }
      }
      pieceOverlapsCache.set(piece, hit);
      return hit;
    };

    return (profileId: string): CandidateCheckResult => {
      const rule = admissions.getRuleInfo(profileId);
      if (rule === null || rule.kind === "none") return { status: "denied" };
      const cached = byRule.get(rule);
      if (cached) return cached;

      let res: CandidateCheckResult;
      if (ruleAdmitsIpOrAll(rule)) {
        res = { status: "admitted" };
      } else {
        let hitPieces: ReadonlySet<string>[] | null = null;
        if (macSet && rule.macPieces.length > 0) {
          for (const piece of rule.macPieces) {
            if (pieceOverlaps(piece)) {
              if (!hitPieces) hitPieces = [piece];
              else hitPieces.push(piece);
              if (macPresenceUncertain) break;
            }
          }
        }
        if (hitPieces && macSet) {
          if (macPresenceUncertain) {
            res = { status: "depends_on_mac", reason: "mac_or_range" };
          } else if (hitPieces.length === 1) {
            const only = hitPieces[0];
            let allHit = Boolean(only && only.size >= macSet.size);
            if (allHit && only) {
              for (const m of macSet) {
                if (!only.has(m)) {
                  allHit = false;
                  break;
                }
              }
            }
            res = allHit ? { status: "admitted" } : { status: "depends_on_mac", reason: "partial_macs" };
          } else {
            let totalHitCap = 0;
            for (const p of hitPieces) totalHitCap += p.size;
            if (totalHitCap < macSet.size) {
              res = { status: "depends_on_mac", reason: "partial_macs" };
            } else if (macSet.size * hitPieces.length <= totalHitCap) {
              let allHit = true;
              for (const m of macSet) {
                let found = false;
                for (const p of hitPieces) {
                  if (p.has(m)) {
                    found = true;
                    break;
                  }
                }
                if (!found) {
                  allHit = false;
                  break;
                }
              }
              res = allHit ? { status: "admitted" } : { status: "depends_on_mac", reason: "partial_macs" };
            } else {
              const matched = new Set<string>();
              for (const p of hitPieces) {
                for (const m of p) {
                  if (macSet.has(m)) matched.add(m);
                }
              }
              res = matched.size === macSet.size ? { status: "admitted" } : { status: "depends_on_mac", reason: "partial_macs" };
            }
          }
        } else if (pathAllowUnconf && admissions.hasUnconfiguredAdmittedMac(rule)) {
          res = { status: "depends_on_mac", reason: "unconfigured_mac" };
        } else if (rule.hasUnknownNetworks) {
          res = { status: "unknown" };
        } else {
          res = { status: "denied" };
        }
      }
      byRule.set(rule, res);
      return res;
    };
  };

  const mainChecker = makeCandidateChecker(candidateMacs, macOrRangeAmbiguous, allowUnconfiguredMac);
  const macLessChecker = makeCandidateChecker([], false, true);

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
    const a = mainChecker(entry.profile);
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

  const singleThroughKey = (t: SingleThrough): string => {
    if (t.kind === "mac_entry") return `m:${t.entry}`;
    if (t.kind === "range_entry") return `r:${t.entry}:${t.range}`;
    if (t.kind === "mac_or_range_entry") return `mr:${t.entry}:${t.range}`;
    return t.kind;
  };

  interface FallthroughTable {
    ipWinnerPos: number;
    ipFallbackProfile: string | null;
    ipFallbackEntry: string;
    ipFallbackThrough: SingleThrough;
    firstUnknownPos: number;
    defaultUnknownOnIp: boolean;
    macFallthroughWinner: Map<string, { profile: string; entry: string; range: string; pos: number }>;
  }

  let cachedFallthroughTable: FallthroughTable | null = null;
  const getFallthroughTable = (): FallthroughTable => {
    if (cachedFallthroughTable) return cachedFallthroughTable;

    let ipWinnerPos = byRangeAll.length;
    let ipFallbackProfile: string | null = null;
    let ipFallbackEntry = "";
    let ipFallbackThrough: SingleThrough = { kind: "none" };
    let firstUnknownPos = byRangeAll.length;
    let defaultUnknownOnIp = false;

    for (let k = 0; k < byRangeAll.length; k++) {
      const match = byRangeAll[k];
      const c = match ? compiled.clients[match.index] : undefined;
      if (!c?.profile) continue;
      const rule = admissions.getRuleInfo(c.profile);
      if (!rule || rule.kind === "none") continue;
      if (ruleAdmitsParsedIp(rule)) {
        ipWinnerPos = k;
        ipFallbackProfile = c.profile;
        ipFallbackEntry = c.name ?? "";
        ipFallbackThrough = { kind: "range_entry", entry: c.name ?? "", range: match?.range ?? "" };
        break;
      }
      if (firstUnknownPos === byRangeAll.length && rule.hasUnknownNetworks) {
        firstUnknownPos = k;
      }
    }
    if (ipFallbackProfile === null && defaultProfile) {
      const defRule = admissions.getRuleInfo(defaultProfile);
      if (defRule && defRule.kind !== "none") {
        if (ruleAdmitsIpOrAll(defRule)) {
          ipFallbackProfile = defaultProfile;
          ipFallbackEntry = "";
          ipFallbackThrough = { kind: "default" };
        } else if (defRule.hasUnknownNetworks) {
          defaultUnknownOnIp = true;
        }
      }
    }

    const macFallthroughWinner = new Map<string, { profile: string; entry: string; range: string; pos: number }>();
    const seenFallthroughRules = new Set<CompiledProfileAdmission>();
    const seenFallthroughPieces = new Set<ReadonlySet<string>>();
    const macScanLimit = Math.min(ipWinnerPos, firstUnknownPos);
    for (let k = 0; k < macScanLimit; k++) {
      const match = byRangeAll[k];
      const c = match ? compiled.clients[match.index] : undefined;
      if (!c?.profile) continue;
      const rule = admissions.getRuleInfo(c.profile);
      if (!rule || rule.macPieces.length === 0 || seenFallthroughRules.has(rule)) continue;
      seenFallthroughRules.add(rule);
      const entryName = c.name ?? "";
      const rangeStr = match?.range ?? "";
      for (const piece of rule.macPieces) {
        if (seenFallthroughPieces.has(piece)) continue;
        seenFallthroughPieces.add(piece);
        for (const m of piece) {
          if (compiled.macOwner.has(m) && !macFallthroughWinner.has(m)) {
            macFallthroughWinner.set(m, { profile: c.profile, entry: entryName, range: rangeStr, pos: k });
          }
        }
      }
    }
    if (
      ipWinnerPos === byRangeAll.length &&
      firstUnknownPos === byRangeAll.length &&
      ipFallbackProfile === null &&
      defaultProfile
    ) {
      const rule = admissions.getRuleInfo(defaultProfile);
      if (rule && rule.macPieces.length > 0 && !seenFallthroughRules.has(rule)) {
        for (const piece of rule.macPieces) {
          if (seenFallthroughPieces.has(piece)) continue;
          seenFallthroughPieces.add(piece);
          for (const m of piece) {
            if (compiled.macOwner.has(m) && !macFallthroughWinner.has(m)) {
              macFallthroughWinner.set(m, { profile: defaultProfile, entry: "", range: "", pos: byRangeAll.length });
            }
          }
        }
      }
    }

    cachedFallthroughTable = {
      ipWinnerPos,
      ipFallbackProfile,
      ipFallbackEntry,
      ipFallbackThrough,
      firstUnknownPos,
      defaultUnknownOnIp,
      macFallthroughWinner,
    };
    return cachedFallthroughTable;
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
    const table = getFallthroughTable();
    const { ipWinnerPos, ipFallbackProfile, ipFallbackEntry, macFallthroughWinner } = table;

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

    // For multi-piece owner rules queried across many MACs, invert into a bounded Set of owned MACs
    // once rather than scanning all 640 pieces for every MAC.
    const ownerRuleMacCount = new Map<CompiledProfileAdmission, number>();
    for (const [, ownerIdx] of compiled.macOwner) {
      if (skipOwnerIdx !== undefined && ownerIdx === skipOwnerIdx) continue;
      const owner = compiled.clients[ownerIdx];
      if (!owner?.profile) continue;
      const rule = admissions.getRuleInfo(owner.profile);
      if (rule && rule.kind === "rules" && rule.macPieces.length > 8) {
        ownerRuleMacCount.set(rule, (ownerRuleMacCount.get(rule) ?? 0) + 1);
      }
    }
    const ownerRuleAdmittedSet = new Map<CompiledProfileAdmission, Set<string>>();
    let materializedOwnerEntries = 0;
    const MAX_OWNER_RULE_ENTRIES = 65536;
    for (const [rule, count] of ownerRuleMacCount) {
      if (count * rule.macPieces.length > rule.macUpperBound && materializedOwnerEntries + Math.min(rule.macUpperBound, compiled.macOwner.size) <= MAX_OWNER_RULE_ENTRIES) {
        const set = new Set<string>();
        for (const piece of rule.macPieces) {
          for (const m of piece) {
            if (compiled.macOwner.has(m)) set.add(m);
          }
        }
        ownerRuleAdmittedSet.set(rule, set);
        materializedOwnerEntries += set.size;
      }
    }
    const ownerRuleHasMac = (rule: CompiledProfileAdmission, m: string): boolean => {
      const fast = ownerRuleAdmittedSet.get(rule);
      if (fast) return fast.has(m);
      return ruleHasMac(rule, m);
    };

    let conflict: { profile: string; entry: string; macClient: string; ownerIdx: number; stopPos: number } | null = null;
    const overridesByProfile = new Map<string, { override: { profile: string; entry: string; macClient: string }; isIpFallback: boolean }>();
    const allConfiguredMacProfileSet = new Set<string>();
    let alternateMacAttribution: { entry: string; macClient: string } | undefined;
    let minStopPos = Number.POSITIVE_INFINITY;
    const admittedRangeEntries = new Set<string>();

    const recordOverride = (
      profile: string,
      entry: string,
      macClient: string,
      ownerIdx: number,
      stopPos: number,
      isIpFallback: boolean,
    ) => {
      if (!conflict) {
        conflict = { profile, entry, macClient, ownerIdx, stopPos };
      }
      const existing = overridesByProfile.get(profile);
      if (!existing || (existing.isIpFallback && !isIpFallback)) {
        overridesByProfile.set(profile, { override: { profile, entry, macClient }, isIpFallback });
      }
    };

    for (const [configuredMac, ownerIdx] of compiled.macOwner) {
      if (skipOwnerIdx !== undefined && ownerIdx === skipOwnerIdx) continue;
      const owner = compiled.clients[ownerIdx];
      if (owner?.profile) {
        const rule = admissions.getRuleInfo(owner.profile);
        if (rule !== null && rule.kind !== "none") {
          const admitted = rule.kind === "all" || ownerRuleHasMac(rule, configuredMac) || (parsedIp !== null && ruleAdmitsParsedIp(rule));
          if (admitted) {
            minStopPos = -1;
            allConfiguredMacProfileSet.add(owner.profile);
            const ownerName = owner.name ?? "";
            if (owner.profile !== choiceProfileId) {
              recordOverride(owner.profile, ownerName, ownerName, ownerIdx, -1, false);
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
          recordOverride(ft.profile, ft.entry, ownerName, ownerIdx, ft.pos, false);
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
          recordOverride(ipFallbackProfile, ipFallbackEntry, ownerName, ownerIdx, ipWinnerPos, true);
        } else if (
          !alternateMacAttribution &&
          isDifferentSameProfileSupplier(ipFallbackEntry ? "range" : "default", ipFallbackEntry)
        ) {
          alternateMacAttribution = { entry: ipFallbackEntry, macClient: ownerName };
        }
      }
    }

    const ruleAdmitsEligibleMac = new Map<CompiledProfileAdmission, boolean>();
    const pieceHasEligibleMac = new Map<ReadonlySet<string>, boolean>();
    const profileAdmitsEligibleConfiguredMac = (profileId: string): boolean => {
      const rule = admissions.getRuleInfo(profileId);
      if (!rule || rule.macPieces.length === 0) return false;
      const cached = ruleAdmitsEligibleMac.get(rule);
      if (cached !== undefined) return cached;
      let ok = false;
      if (rule.macUpperBound <= compiled.macOwner.size) {
        for (const piece of rule.macPieces) {
          let pieceOk = pieceHasEligibleMac.get(piece);
          if (pieceOk === undefined) {
            pieceOk = false;
            for (const m of piece) {
              const ownerIdx = compiled.macOwner.get(m);
              if (ownerIdx !== undefined && (skipOwnerIdx === undefined || ownerIdx !== skipOwnerIdx)) {
                pieceOk = true;
                break;
              }
            }
            pieceHasEligibleMac.set(piece, pieceOk);
          }
          if (pieceOk) {
            ok = true;
            break;
          }
        }
      } else {
        for (const piece of rule.macPieces) {
          let pieceOk = pieceHasEligibleMac.get(piece);
          if (pieceOk === undefined) {
            pieceOk = false;
            if (piece.size <= compiled.macOwner.size) {
              for (const m of piece) {
                const ownerIdx = compiled.macOwner.get(m);
                if (ownerIdx !== undefined && (skipOwnerIdx === undefined || ownerIdx !== skipOwnerIdx)) {
                  pieceOk = true;
                  break;
                }
              }
            } else {
              for (const [m, ownerIdx] of compiled.macOwner) {
                if (skipOwnerIdx !== undefined && ownerIdx === skipOwnerIdx) continue;
                if (piece.has(m)) {
                  pieceOk = true;
                  break;
                }
              }
            }
            pieceHasEligibleMac.set(piece, pieceOk);
          }
          if (pieceOk) {
            ok = true;
            break;
          }
        }
      }
      ruleAdmitsEligibleMac.set(rule, ok);
      return ok;
    };

    const firstRangePosByName = new Map<string, number>();
    for (let k = 0; k < byRangeAll.length; k++) {
      const match = byRangeAll[k];
      const c = match ? compiled.clients[match.index] : undefined;
      const name = c?.name ?? "";
      if (c && !firstRangePosByName.has(name)) {
        firstRangePosByName.set(name, k);
      }
    }

    const annotatePassedOver = (list: readonly PassedOver[]): PassedOver[] => {
      return list.map((p) => {
        const pos = firstRangePosByName.get(p.entry);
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
      possibleMacOverrides: [...overridesByProfile.values()].map((x) => x.override),
      allConfiguredMacProfiles: [...allConfiguredMacProfileSet],
      alternateMacAttribution,
      annotatedPassedOver,
      unconditionalPassedOver,
      annotatePassedOver,
    };
  };

  // Computes the exact set of profile IDs and concrete outcomes reachable on the MAC-less /
  // unconfigured-MAC range path (walking past `unconfigured_mac` entries to later range entries
  // and default, while subtracting unconfigured MAC sets already intercepted by earlier entries).
  const collectRangeReachableProfiles = (): { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean } => {
    const out = new Set<string>();
    const outcomes: PathOutcome[] = [];
    const seenOutcomeKeys = new Set<string>();
    const pushOutcome = (o: PathOutcome) => {
      const k = `${o.profile ?? ""}\0${singleThroughKey(o.through)}\0${o.byUnconfiguredMac ? "u" : "d"}`;
      if (seenOutcomeKeys.has(k)) return;
      seenOutcomeKeys.add(k);
      outcomes.push(o);
      if (o.profile) out.add(o.profile);
    };
    let hasUnknown = false;
    const seenUnconfRules = new Set<CompiledProfileAdmission>();
    const coveredUnconfPieces = new Set<ReadonlySet<string>>();
    const coveredUnconfPieceList: ReadonlySet<string>[] = [];
    let coveredUnconfUnion: Set<string> | null = null;
    const hasUncoveredUnconf = (rule: CompiledProfileAdmission): boolean => {
      if (seenUnconfRules.has(rule)) return false;
      seenUnconfRules.add(rule);
      const pieces = admissions.getUnconfiguredMacPieces(rule);
      if (pieces.length === 0) return false;
      if (coveredUnconfPieces.size === 0) {
        for (const p of pieces) {
          if (!coveredUnconfPieces.has(p)) {
            coveredUnconfPieces.add(p);
            coveredUnconfPieceList.push(p);
          }
        }
        return true;
      }
      const prevCount = coveredUnconfPieceList.length;
      if (prevCount > 8 && !coveredUnconfUnion) {
        coveredUnconfUnion = new Set<string>();
        for (const p of coveredUnconfPieceList) {
          for (const m of p) coveredUnconfUnion.add(m);
        }
      }
      let uncovered = false;
      for (const piece of pieces) {
        if (coveredUnconfPieces.has(piece)) continue;
        if (coveredUnconfUnion) {
          for (const m of piece) {
            if (!coveredUnconfUnion.has(m)) {
              uncovered = true;
              break;
            }
          }
        } else {
          for (const m of piece) {
            let covered = false;
            for (let i = 0; i < prevCount; i++) {
              if (coveredUnconfPieceList[i]?.has(m)) {
                covered = true;
                break;
              }
            }
            if (!covered) {
              uncovered = true;
              break;
            }
          }
        }
        if (uncovered) break;
      }
      for (const p of pieces) {
        if (!coveredUnconfPieces.has(p)) {
          coveredUnconfPieces.add(p);
          coveredUnconfPieceList.push(p);
          if (coveredUnconfUnion) {
            for (const m of p) coveredUnconfUnion.add(m);
          }
        }
      }
      return uncovered;
    };

    for (const { index, range } of byRangeAll) {
      const entry = clients[index];
      if (!entry?.profile || admissions.isMissing(entry.profile)) continue;
      const a = macLessChecker(entry.profile);
      if (a.status === "admitted") {
        pushOutcome({ profile: entry.profile, through: { kind: "range_entry", entry: entry.name ?? "", range } });
        return { profiles: [...out], outcomes, hasUnknown };
      }
      if (a.status === "depends_on_mac" && a.reason === "unconfigured_mac") {
        const rule = admissions.getRuleInfo(entry.profile);
        if (rule && hasUncoveredUnconf(rule)) {
          pushOutcome({
            profile: entry.profile,
            through: { kind: "range_entry", entry: entry.name ?? "", range },
            byUnconfiguredMac: true,
          });
        }
        continue;
      }
      if (a.status === "unknown") hasUnknown = true;
    }
    if (defaultProfile && !admissions.isMissing(defaultProfile)) {
      const a = macLessChecker(defaultProfile);
      if (a.status === "admitted") {
        pushOutcome({ profile: defaultProfile, through: { kind: "default" } });
        return { profiles: [...out], outcomes, hasUnknown };
      }
      if (a.status === "depends_on_mac" && a.reason === "unconfigured_mac") {
        const rule = admissions.getRuleInfo(defaultProfile);
        if (rule && hasUncoveredUnconf(rule)) {
          pushOutcome({ profile: defaultProfile, through: { kind: "default" }, byUnconfiguredMac: true });
        }
        pushOutcome({ profile: null, through: { kind: "none" } });
        return { profiles: [...out], outcomes, hasUnknown };
      }
      if (a.status === "unknown") {
        hasUnknown = true;
      } else {
        pushOutcome({ profile: null, through: { kind: "none" } });
      }
    } else {
      pushOutcome({ profile: null, through: { kind: "none" } });
    }
    return { profiles: [...out], outcomes, hasUnknown };
  };

  const collectOwnedNamedMacProfiles = (): { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean } => {
    if (!named || ownedNamedMacs.length === 0) return { profiles: [], outcomes: [], hasUnknown: false };
    const out = new Set<string>();
    const outcomes: PathOutcome[] = [];
    const seenOutcomeKeys = new Set<string>();
    const pushOutcome = (o: PathOutcome) => {
      const k = `${o.profile ?? ""}\0${singleThroughKey(o.through)}`;
      if (seenOutcomeKeys.has(k)) return;
      seenOutcomeKeys.add(k);
      outcomes.push(o);
      if (o.profile) out.add(o.profile);
    };
    let hasUnknown = false;

    const namedProfile = named.profile && !admissions.isMissing(named.profile) ? named.profile : null;
    const namedRule = namedProfile ? admissions.getRuleInfo(namedProfile) : null;
    const namedAdmitsAllOwned = namedRule !== null && namedRule.kind !== "none" && ruleAdmitsIpOrAll(namedRule);
    if (namedProfile && namedAdmitsAllOwned) {
      pushOutcome({ profile: namedProfile, through: { kind: "mac_entry", entry: named.name ?? "" } });
      return { profiles: [...out], outcomes, hasUnknown: false };
    }

    // Build a bounded lookup set for `namedRule` when it has many MAC pieces to avoid O(M * P).
    let namedRuleOwnedSet: Set<string> | null = null;
    if (namedRule && namedRule.kind === "rules" && namedRule.macPieces.length > 8 && ownedNamedMacs.length * namedRule.macPieces.length > namedRule.macUpperBound) {
      const ownedSet = new Set(ownedNamedMacs);
      namedRuleOwnedSet = new Set<string>();
      for (const piece of namedRule.macPieces) {
        for (const m of piece) {
          if (ownedSet.has(m)) namedRuleOwnedSet.add(m);
        }
      }
    }
    const namedAdmitsMac = (m: string): boolean => {
      if (!namedRule || namedRule.kind === "none") return false;
      if (namedRuleOwnedSet) return namedRuleOwnedSet.has(m);
      return ruleHasMac(namedRule, m);
    };

    let table: FallthroughTable | null = null;
    for (const m of ownedNamedMacs) {
      if (namedProfile && namedRule && namedRule.kind !== "none") {
        if (namedAdmitsMac(m)) {
          pushOutcome({ profile: namedProfile, through: { kind: "mac_entry", entry: named.name ?? "" } });
          continue;
        }
        if (namedRule.hasUnknownNetworks) {
          hasUnknown = true;
          continue;
        }
      }
      if (!table) table = getFallthroughTable();
      const ft = table.macFallthroughWinner.get(m);
      if (ft) {
        pushOutcome({
          profile: ft.profile,
          through: ft.pos < byRangeAll.length ? { kind: "range_entry", entry: ft.entry, range: ft.range } : { kind: "default" },
        });
        continue;
      }
      if (table.firstUnknownPos < table.ipWinnerPos) {
        hasUnknown = true;
        continue;
      }
      if (table.ipFallbackProfile !== null) {
        pushOutcome({ profile: table.ipFallbackProfile, through: table.ipFallbackThrough });
        continue;
      }
      if (table.defaultUnknownOnIp) {
        hasUnknown = true;
        continue;
      }
      pushOutcome({ profile: null, through: { kind: "none" } });
    }
    return { profiles: [...out], outcomes, hasUnknown };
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
    const ownMacReach = macOrRangeAmbiguous
      ? collectOwnedNamedMacProfiles()
      : { profiles: [], outcomes: [] as PathOutcome[], hasUnknown: false };
    const hasUnknownFeasible = rangeReach.hasUnknown || ownMacReach.hasUnknown;

    if (compiled.macOwner.size === 0) {
      return {
        ...choice,
        ...(choice.dependsOnMac && ownMacReach.outcomes.length > 0 ? { ownedMacOutcomes: ownMacReach.outcomes } : {}),
        ...(choice.dependsOnMac ? { rangeOutcomes: rangeReach.outcomes } : {}),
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
      const filteredOverrides = possibleMacOverrides.filter(
        (o) =>
          !(
            o.macClient !== o.entry &&
            rangeReach.outcomes.some(
              (ro) =>
                !ro.byUnconfiguredMac &&
                ro.profile === o.profile &&
                ((ro.through.kind === "range_entry" && ro.through.entry === o.entry) ||
                  (ro.through.kind === "default" && o.entry === "")),
            )
          ),
      );
      return {
        ...choice,
        passedOver: annotatedPassedOver,
        ...(ownMacReach.outcomes.length > 0 ? { ownedMacOutcomes: ownMacReach.outcomes } : {}),
        rangeOutcomes: rangeReach.outcomes,
        ...(filteredOverrides.length > 0
          ? { possibleMacOverride: filteredOverrides[0], possibleMacOverrides: filteredOverrides }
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
          rangeOutcomes: rangeReach.outcomes,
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
      const a = macLessChecker(entry.profile);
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
      const a = macLessChecker(defaultProfile);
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
    const ownMacReach = choice.dependsOnMac
      ? collectOwnedNamedMacProfiles()
      : {
          profiles: choice.profileId ? [choice.profileId] : [],
          outcomes: [{ profile: choice.profileId, through: choice.through }],
          hasUnknown: false,
        };
    const hasUnknownFeasible = rangeReach.hasUnknown || ownMacReach.hasUnknown;
    const hasOtherConfiguredMacOwners = compiled.macOwner.size > ownedNamedMacs.length;

    const qualifyMacPathPassedOver = (list: readonly PassedOver[]): PassedOver[] =>
      list.map((p, idx) => {
        if (idx === 0 && macEntryWasPassedOver) {
          return { ...p, conditionalOnMac: true, conditionalReason: "mac_entry_only" as const };
        }
        if (p.conditionalReason !== "mac_admits" && p.why === "not_admitted" && p.profile) {
          const rule = admissions.getRuleInfo(p.profile);
          if (rule && admissions.hasUnconfiguredAdmittedMac(rule)) {
            return { ...p, conditionalOnMac: true, conditionalReason: "mac_admits" as const };
          }
        }
        return p;
      });

    let annotatedChoicePassed: PassedOver[] = qualifyMacPathPassedOver(choice.passedOver);
    let annotatedFallback: NonNullable<ProfileChoice["possibleRangeFallback"]> = {
      ...rawFallback,
      reachableProfiles: rangeReach.profiles,
      outcomes: rangeReach.outcomes,
    };
    let macConflict: { profile: string; entry: string; macClient: string } | null = null;
    let macOverrides: { profile: string; entry: string; macClient: string }[] = [];
    let allConfiguredMacProfiles: string[] = [];
    let altMacAttr: { entry: string; macClient: string } | undefined;

    if (hasOtherConfiguredMacOwners) {
      const hidden = analyzeHiddenConfiguredMacs(choice.profileId, choice.through, namedIdx, choice.passedOver);
      annotatedChoicePassed = qualifyMacPathPassedOver(hidden.annotatedPassedOver);
      if (rawFallback.passedOver.length > 0) {
        annotatedFallback = {
          ...annotatedFallback,
          passedOver: hidden.annotatePassedOver(rawFallback.passedOver),
        };
      }
      allConfiguredMacProfiles = hidden.allConfiguredMacProfiles;
      if (hidden.conflict) {
        const filteredMacOverrides = choice.dependsOnMac
          ? hidden.possibleMacOverrides.filter(
              (o) =>
                !(
                  o.macClient !== o.entry &&
                  rangeReach.outcomes.some(
                    (ro) =>
                      !ro.byUnconfiguredMac &&
                      ro.profile === o.profile &&
                      ((ro.through.kind === "range_entry" && ro.through.entry === o.entry) ||
                        (ro.through.kind === "default" && o.entry === "")),
                  )
                ),
            )
          : hidden.possibleMacOverrides;
        if (filteredMacOverrides.length > 0) {
          macConflict = filteredMacOverrides[0] ?? null;
          macOverrides = filteredMacOverrides;
        }
      } else {
        altMacAttr = hidden.alternateMacAttribution;
      }
    }

    const ownedHasRefusal = ownMacReach.outcomes.some((o) => o.profile === null);
    const rangeDiffers = choice.dependsOnMac
      ? annotatedFallback.dependsOnMac !== undefined ||
        annotatedFallback.profile !== null ||
        !ownedHasRefusal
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
      ...(choice.dependsOnMac && ownMacReach.outcomes.length > 0 ? { ownedMacOutcomes: ownMacReach.outcomes } : {}),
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
      const pathChecker =
        pathMacs.length === 0 && pathAllowUnconf
          ? macLessChecker
          : makeCandidateChecker(pathMacs, false, pathAllowUnconf);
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
        const a = pathChecker(entry.profile);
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
        const a = pathChecker(defaultProfile);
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
      : {
          profiles: macChoice.profileId ? [macChoice.profileId] : [],
          outcomes: [{ profile: macChoice.profileId, through: macChoice.through }],
          hasUnknown: false,
        };
    const hasUnknownFeasible = rangeReach.hasUnknown || ownMacReach.hasUnknown;
    const hasOtherConfiguredMacOwners = compiled.macOwner.size > ownedNamedMacs.length;
    const rangeEntryName = rangeChoice.through.kind === "range_entry" ? rangeChoice.through.entry : "";
    const hiddenForShadowed = hasOtherConfiguredMacOwners
      ? analyzeHiddenConfiguredMacs(null, { kind: "none" }, namedIdx, commonPassed)
      : null;
    const extraShadowedOverrides = hiddenForShadowed
      ? hiddenForShadowed.possibleMacOverrides.filter(
          (o) =>
            !(
              o.macClient !== o.entry &&
              rangeReach.outcomes.some(
                (ro) =>
                  !ro.byUnconfiguredMac &&
                  ro.profile === o.profile &&
                  ((ro.through.kind === "range_entry" && ro.through.entry === o.entry) ||
                    (ro.through.kind === "default" && o.entry === "")),
              )
            ),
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
        ownedMacOutcomes: ownMacReach.outcomes,
        rangeOutcomes: rangeReach.outcomes,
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
        ownedMacOutcomes: ownMacReach.outcomes,
        rangeOutcomes: rangeReach.outcomes,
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
        ownedMacOutcomes: ownMacReach.outcomes,
        rangeOutcomes: rangeReach.outcomes,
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
    const a = mainChecker(defaultProfile);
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
