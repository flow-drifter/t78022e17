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
  /** True when this `not_admitted` denial only holds without a matching configured MAC. */
  conditionalOnMac?: boolean;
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
   * Set when the named client still owns the winning source range at this address, yet a hidden MAC
   * from this historical query could now be listed on another client entry whose MAC match (or
   * MAC-based admission) would yield a different profile today.
   */
  possibleMacOverride?: { profile: string; entry: string; macClient: string };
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

  // Reuse `byRangeAll` and compiled interval/MAC admission lookup once for `parsedIp` instead of
  // calling `evaluateAt` per configured MAC (eliminating O(M * R) range scans at 4096-entry limits).
  const analyzeHiddenConfiguredMacs = (
    choiceProfileId: string | null,
    skipOwnerIdx: number | undefined,
    choicePassedOver: readonly PassedOver[],
  ): {
    conflict: { profile: string; entry: string; macClient: string } | null;
    annotatedPassedOver: PassedOver[];
    unconditionalPassedOver: PassedOver[];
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

    const macFallthroughWinner = new Map<string, { profile: string; entry: string }>();
    for (let k = 0; k < ipWinnerPos; k++) {
      const match = byRangeAll[k];
      const c = match ? compiled.clients[match.index] : undefined;
      if (!c?.profile) continue;
      const rule = admissions.getRuleInfo(c.profile);
      if (!rule || rule.macPieces.length === 0) continue;
      for (const piece of rule.macPieces) {
        for (const m of piece) {
          if (compiled.macOwner.has(m) && !macFallthroughWinner.has(m)) {
            macFallthroughWinner.set(m, { profile: c.profile, entry: c.name ?? "" });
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
              macFallthroughWinner.set(m, { profile: defaultProfile, entry: "" });
            }
          }
        }
      }
    }

    let conflict: { profile: string; entry: string; macClient: string } | null = null;
    let anyMacStopsAtOwner = false;
    const admittedRangeEntries = new Set<string>();

    for (const [configuredMac, ownerIdx] of compiled.macOwner) {
      if (skipOwnerIdx !== undefined && ownerIdx === skipOwnerIdx) continue;
      const owner = compiled.clients[ownerIdx];
      if (owner?.profile) {
        const rule = admissions.getRuleInfo(owner.profile);
        if (rule !== null && rule.kind !== "none") {
          const admitted = rule.kind === "all" || ruleHasMac(rule, configuredMac) || (parsedIp !== null && profileAdmitsIp(owner.profile));
          if (admitted) {
            anyMacStopsAtOwner = true;
            if (!conflict && owner.profile !== choiceProfileId) {
              conflict = { profile: owner.profile, entry: owner.name ?? "", macClient: owner.name ?? "" };
            }
            if (conflict && choicePassedOver.length === 0) break;
            continue;
          }
          if (parsedIp === null && (rule.v4Pieces.length > 0 || rule.v6Pieces.length > 0)) continue;
        }
      }
      const ft = macFallthroughWinner.get(configuredMac);
      if (ft) {
        if (ft.entry) admittedRangeEntries.add(ft.entry);
        if (!conflict && ft.profile !== choiceProfileId) {
          conflict = { profile: ft.profile, entry: ft.entry, macClient: owner?.name ?? "" };
        }
        if (conflict && choicePassedOver.length === 0) break;
        continue;
      }
      if (parsedIp === null && defaultProfile) {
        const defRule = admissions.getRuleInfo(defaultProfile);
        if (defRule && defRule.kind === "rules" && (defRule.v4Pieces.length > 0 || defRule.v6Pieces.length > 0)) {
          continue;
        }
      }
      if (!conflict && ipFallbackProfile !== choiceProfileId) {
        conflict = { profile: ipFallbackProfile ?? choiceProfileId ?? "", entry: ipFallbackEntry, macClient: owner?.name ?? "" };
        if (choicePassedOver.length === 0) break;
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

    const annotatedPassedOver: PassedOver[] = choicePassedOver.map((p) => {
      if (p.why !== "not_admitted" || !p.profile) return p;
      const conditional =
        anyMacStopsAtOwner || admittedRangeEntries.has(p.entry) || profileAdmitsEligibleConfiguredMac(p.profile);
      return conditional ? { ...p, conditionalOnMac: true } : p;
    });
    const unconditionalPassedOver = annotatedPassedOver.filter((p) => !p.conditionalOnMac);
    return { conflict, annotatedPassedOver, unconditionalPassedOver };
  };

  const finish = (choice: ProfileChoice): ProfileChoice => {
    if (choice.dependsOnMac || !hasClientName || macIdx !== undefined || compiled.macOwner.size === 0) {
      return choice;
    }
    const skipOwnerIdx = historicalClientName ? undefined : namedIdx >= 0 ? namedIdx : undefined;
    const { conflict, annotatedPassedOver, unconditionalPassedOver } = analyzeHiddenConfiguredMacs(
      choice.profileId,
      skipOwnerIdx,
      choice.passedOver,
    );
    if (historicalClientName) {
      // Historically logged under a removed or moved range-named client: any configured MAC whose
      // effective profile differs means the current outcome depends on the hidden MAC. Preserve
      // both MAC-owner and profile-supplier identities and suppress conditional denials.
      if (conflict) {
        const hasSuppressed = unconditionalPassedOver.length !== annotatedPassedOver.length;
        return {
          profileId: null,
          through: { kind: "none" },
          passedOver: unconditionalPassedOver,
          ...(hasSuppressed ? { pathPassedOver: { mac: [], range: annotatedPassedOver } } : {}),
          dependsOnMac: {
            profile: conflict.profile,
            entry: conflict.entry,
            macClient: conflict.macClient,
            reason: "hidden_mac",
          },
        };
      }
      return { ...choice, passedOver: annotatedPassedOver };
    }
    // The named client still owns the winning source range at this address, yet a MAC hidden behind
    // that range at query time may now be listed on a different client entry assigning another profile.
    if (conflict) {
      return { ...choice, passedOver: annotatedPassedOver, possibleMacOverride: conflict };
    }
    return { ...choice, passedOver: annotatedPassedOver };
  };

  if (macOrShadowedRange) {
    const namedClient = named;
    type PathChoice = Omit<ProfileChoice, "through"> & { through: SingleThrough };
    const samePassedOver = (a: PassedOver, b: PassedOver): boolean =>
      a.entry === b.entry && a.why === b.why && a.profile === b.profile;
    const samePassedList = (a: readonly PassedOver[], b: readonly PassedOver[]): boolean =>
      a.length === b.length && a.every((x, i) => b[i] !== undefined && samePassedOver(x, b[i]));
    const intersectPassedOver = (a: readonly PassedOver[], b: readonly PassedOver[]): PassedOver[] =>
      a.filter((x) => b.some((y) => samePassedOver(x, y)));
    const sameSingleThrough = (a: SingleThrough, b: SingleThrough): boolean => {
      if (a.kind !== b.kind) return false;
      if (a.kind === "mac_entry" && b.kind === "mac_entry") return a.entry === b.entry;
      if (a.kind === "range_entry" && b.kind === "range_entry") return a.entry === b.entry && a.range === b.range;
      if (a.kind === "mac_or_range_entry" && b.kind === "mac_or_range_entry") return a.entry === b.entry && a.range === b.range;
      return true;
    };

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
    if (macChoice.dependsOnMac) {
      return {
        ...macChoice,
        passedOver: commonPassed,
        ...(pathPassedOver ? { pathPassedOver } : {}),
      };
    }
    if (rangeChoice.dependsOnMac) {
      return {
        ...rangeChoice,
        passedOver: commonPassed,
        ...(pathPassedOver ? { pathPassedOver } : {}),
      };
    }
    if (macChoice.profileId !== rangeChoice.profileId) {
      return {
        profileId: null,
        through: { kind: "none" },
        passedOver: commonPassed,
        ...(pathPassedOver ? { pathPassedOver } : {}),
        dependsOnMac: {
          profile: macChoice.profileId ?? "",
          entry: namedClient.name ?? "",
          reason: "mac_or_shadowed_range",
          altProfile: rangeChoice.profileId,
          altEntry: rangeChoice.through.kind === "range_entry" ? rangeChoice.through.entry : "",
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
