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
  type ParsedIp,
  type V4Interval,
  type V6Interval,
} from "@/lib/net";
import {
  CompiledAdmissions,
  compileClients,
  rangeMatchesForIp,
  ruleHasMac,
  type CompiledClients,
  type CompiledProfileAdmission,
  type RangeMatch,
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
  /** True when this range outcome is only reached if an earlier candidate with unread admission denies the query. */
  afterUnknown?: boolean;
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
    /** For `mac_or_shadowed_range`: the profile a range-only match now yields (or null if refused or unknown). */
    altProfile?: string | null;
    /** For `mac_or_shadowed_range`: the range client entry now preferred over `entry`, if any. */
    altEntry?: string;
    /** For `mac_or_shadowed_range`: true when the MAC path stopped at an unread admission rather than refusing. */
    macUnknown?: boolean;
    /** For `mac_or_shadowed_range`: true when the range path stopped at an unread admission rather than refusing. */
    altUnknown?: boolean;
    /** For `partial_macs`: true when non-matched owned MACs depend on unread networks rather than being definitely denied. */
    otherMacsUnknown?: boolean;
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
    /** True when admission along the range fallback path depends on unread network definitions. */
    hasUnknown?: boolean;
  };
  /** Distinct concrete outcomes across the named client's own configured MACs when MAC-uncertain. */
  ownedMacOutcomes?: PathOutcome[];
  /** True when the owned-MAC path stopped on an unread admission with no concrete outcome. */
  ownedMacOutcomesUnknown?: boolean;
  /** Distinct concrete outcomes along the range / MAC-less / unconfigured-MAC path when MAC-uncertain. */
  rangeOutcomes?: PathOutcome[];
  /** True when the source-range path stopped on an unread admission with no concrete outcome. */
  rangeOutcomesUnknown?: boolean;
  /** Complete set of concrete profile IDs reachable across all feasible paths for this record. */
  feasibleProfiles?: string[];
  /** True when an admission check on a feasible path returned `unknown`, preventing a definite difference claim. */
  hasUnknownFeasibleProfile?: boolean;
  /** True when the primary MAC path stopped on an unread admission rather than confirming refusal. */
  macPathUnknown?: boolean;
  /** True when the primary source-range path stopped on an unread admission rather than confirming refusal. */
  rangePathUnknown?: boolean;
}

type CandidateCheckResult =
  | { status: "admitted" | "denied" | "unknown" }
  | { status: "depends_on_mac"; reason: "partial_macs" | "mac_or_range" | "unconfigured_mac"; hasUnknownNetworks?: boolean };

type TryEntryResult =
  | { profile: string }
  | { dependsOnMac: string; reason: "partial_macs" | "mac_or_range" | "unconfigured_mac"; hasUnknownNetworks?: boolean }
  | { unknown: true }
  | null;

interface FallthroughTable {
  ipWinnerPos: number;
  ipFallbackProfile: string | null;
  ipFallbackEntry: string;
  ipFallbackThrough: SingleThrough;
  firstUnknownPos: number;
  defaultUnknownOnIp: boolean;
  macFallthroughWinner: Map<string, { profile: string; entry: string; range: string; pos: number }>;
}

interface ChooserEnv {
  clients: readonly ClientDef[];
  compiled: ReturnType<typeof compileClients>;
  admissions: CompiledAdmissions;
  defaultProfile: string | null | undefined;
  parsedIp: ReturnType<typeof parseIp>;
  byRangeAll: ReturnType<typeof rangeMatchesForIp>;
  loggedMac: string | null;
  namedIdx: number;
  named: ClientDef | undefined;
  ownedNamedMacs: string[];
  macOrRangeAmbiguous: boolean;
  macOrShadowedRange: boolean;
  macIdx: number | undefined;
  macEntry: ClientDef | undefined;
  hasClientName: boolean;
  historicalClientName: boolean;
  allowUnconfiguredMac: boolean;
  candidateMacs: string[];
  dependsEntryName: string;
  ipAdmittedByRule: Map<CompiledProfileAdmission, boolean>;
  v4PieceHit: Map<readonly V4Interval[], boolean>;
  v6PieceHit: Map<readonly V6Interval[], boolean>;
  mainChecker: (profileId: string) => CandidateCheckResult;
  macLessChecker: (profileId: string) => CandidateCheckResult;
  cachedFallthroughTable: FallthroughTable | null;
}

function sameSingleThrough(a: SingleThrough, b: SingleThrough): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "mac_entry" && b.kind === "mac_entry") return a.entry === b.entry;
  if (a.kind === "range_entry" && b.kind === "range_entry") return a.entry === b.entry && a.range === b.range;
  if (a.kind === "mac_or_range_entry" && b.kind === "mac_or_range_entry") return a.entry === b.entry && a.range === b.range;
  return true;
}

function singleThroughKey(t: SingleThrough): string {
  if (t.kind === "mac_entry") return `m:${t.entry}`;
  if (t.kind === "range_entry") return `r:${t.entry}:${t.range}`;
  if (t.kind === "mac_or_range_entry") return `mr:${t.entry}:${t.range}`;
  return t.kind;
}

function samePassedOver(a: PassedOver, b: PassedOver): boolean {
  return a.entry === b.entry && a.why === b.why && a.profile === b.profile;
}

function samePassedList(a: readonly PassedOver[], b: readonly PassedOver[]): boolean {
  return a.length === b.length && a.every((x, i) => b[i] !== undefined && samePassedOver(x, b[i]));
}

function mergeFeasible(...groups: readonly (readonly string[] | undefined)[]): string[] {
  const set = new Set<string>();
  for (const g of groups) {
    if (!g) continue;
    for (const p of g) {
      if (p) set.add(p);
    }
  }
  return [...set];
}

function collectOwnedNamedMacs(
  named: ClientDef | undefined,
  namedIdx: number,
  macOwner: ReadonlyMap<string, number>,
): string[] {
  if (!named) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of named.macs ?? []) {
    const norm = normalizeMac(raw);
    if (norm && macOwner.get(norm) === namedIdx && !seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  }
  return out;
}

function resolveMacIdx(
  loggedMac: string | null,
  named: ClientDef | undefined,
  namedIdx: number,
  ownedNamedMacs: readonly string[],
  namedCoversIp: boolean,
  macOwner: ReadonlyMap<string, number>,
): number | undefined {
  if (loggedMac !== null) return macOwner.get(loggedMac);
  if (named !== undefined && ownedNamedMacs.length > 0 && !namedCoversIp) return namedIdx;
  return undefined;
}

function resolveCandidateMacs(
  loggedMac: string | null,
  macIdx: number | undefined,
  macOrRangeAmbiguous: boolean,
  ownedNamedMacs: string[],
): string[] {
  if (loggedMac !== null) return [loggedMac];
  if (macIdx !== undefined || macOrRangeAmbiguous) return ownedNamedMacs;
  return [];
}

function checkV4PiecesPoint(
  pieces: readonly (readonly V4Interval[])[],
  value: number,
  cache: Map<readonly V4Interval[], boolean>,
): boolean {
  for (const piece of pieces) {
    let hit = cache.get(piece);
    if (hit === undefined) {
      hit = v4IntervalsContainPoint(piece, value);
      cache.set(piece, hit);
    }
    if (hit) return true;
  }
  return false;
}

function checkV6PiecesPoint(
  pieces: readonly (readonly V6Interval[])[],
  value: bigint,
  cache: Map<readonly V6Interval[], boolean>,
): boolean {
  for (const piece of pieces) {
    let hit = cache.get(piece);
    if (hit === undefined) {
      hit = v6IntervalsContainPoint(piece, value);
      cache.set(piece, hit);
    }
    if (hit) return true;
  }
  return false;
}

function ruleAdmitsParsedIp(env: ChooserEnv, rule: CompiledProfileAdmission): boolean {
  const cached = env.ipAdmittedByRule.get(rule);
  if (cached !== undefined) return cached;
  let ok = false;
  if (rule.kind === "all") {
    ok = env.parsedIp !== null;
  } else if (rule.kind !== "none" && env.parsedIp !== null) {
    ok =
      env.parsedIp.family === 4
        ? checkV4PiecesPoint(rule.v4Pieces, env.parsedIp.value, env.v4PieceHit)
        : checkV6PiecesPoint(rule.v6Pieces, env.parsedIp.value, env.v6PieceHit);
  }
  env.ipAdmittedByRule.set(rule, ok);
  return ok;
}

function ruleAdmitsIpOrAll(env: ChooserEnv, rule: CompiledProfileAdmission): boolean {
  return rule.kind === "all" || (env.parsedIp !== null && ruleAdmitsParsedIp(env, rule));
}

function setOverlapsSet(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  const [small, large] = a.size <= b.size ? [a, b] : [b, a];
  for (const m of small) {
    if (large.has(m)) return true;
  }
  return false;
}

function allMacsInSinglePiece(macSet: ReadonlySet<string>, piece: ReadonlySet<string>): boolean {
  if (piece.size < macSet.size) return false;
  for (const m of macSet) {
    if (!piece.has(m)) return false;
  }
  return true;
}

function allMacsInHitPiecesByMacScan(macSet: ReadonlySet<string>, hitPieces: readonly ReadonlySet<string>[]): boolean {
  for (const m of macSet) {
    if (!hitPieces.some((p) => p.has(m))) return false;
  }
  return true;
}

function allMacsInHitPiecesByPieceScan(macSet: ReadonlySet<string>, hitPieces: readonly ReadonlySet<string>[]): boolean {
  const matched = new Set<string>();
  for (const p of hitPieces) {
    for (const m of p) {
      if (macSet.has(m)) matched.add(m);
    }
  }
  return matched.size === macSet.size;
}

function classifyMacHits(
  macSet: ReadonlySet<string>,
  hitPieces: readonly ReadonlySet<string>[],
  macPresenceUncertain: boolean,
): CandidateCheckResult {
  if (macPresenceUncertain) return { status: "depends_on_mac", reason: "mac_or_range" };
  if (hitPieces.length === 1 && hitPieces[0]) {
    return allMacsInSinglePiece(macSet, hitPieces[0])
      ? { status: "admitted" }
      : { status: "depends_on_mac", reason: "partial_macs" };
  }
  let totalHitCap = 0;
  for (const p of hitPieces) totalHitCap += p.size;
  if (totalHitCap < macSet.size) return { status: "depends_on_mac", reason: "partial_macs" };
  const allHit =
    macSet.size * hitPieces.length <= totalHitCap
      ? allMacsInHitPiecesByMacScan(macSet, hitPieces)
      : allMacsInHitPiecesByPieceScan(macSet, hitPieces);
  return allHit ? { status: "admitted" } : { status: "depends_on_mac", reason: "partial_macs" };
}

function collectHitMacPieces(
  rule: CompiledProfileAdmission,
  macSet: ReadonlySet<string>,
  pieceOverlapsCache: Map<ReadonlySet<string>, boolean>,
  stopAtFirst: boolean,
): ReadonlySet<string>[] | null {
  let hitPieces: ReadonlySet<string>[] | null = null;
  for (const piece of rule.macPieces) {
    let hit = pieceOverlapsCache.get(piece);
    if (hit === undefined) {
      hit = setOverlapsSet(piece, macSet);
      pieceOverlapsCache.set(piece, hit);
    }
    if (!hit) continue;
    hitPieces ??= [];
    hitPieces.push(piece);
    if (stopAtFirst) break;
  }
  return hitPieces;
}

function evaluateCandidateProfile(
  env: ChooserEnv,
  rule: CompiledProfileAdmission,
  macSet: ReadonlySet<string> | null,
  pieceOverlapsCache: Map<ReadonlySet<string>, boolean> | null,
  macPresenceUncertain: boolean,
  pathAllowUnconf: boolean,
): CandidateCheckResult {
  if (ruleAdmitsIpOrAll(env, rule)) return { status: "admitted" };
  const hitPieces =
    macSet && pieceOverlapsCache && rule.macPieces.length > 0
      ? collectHitMacPieces(rule, macSet, pieceOverlapsCache, macPresenceUncertain)
      : null;
  if (hitPieces && macSet) {
    const res = classifyMacHits(macSet, hitPieces, macPresenceUncertain);
    if (res.status === "depends_on_mac" && rule.hasUnknownNetworks) {
      return { ...res, hasUnknownNetworks: true };
    }
    return res;
  }
  if (pathAllowUnconf && env.admissions.hasUnconfiguredAdmittedMac(rule)) {
    return {
      status: "depends_on_mac",
      reason: "unconfigured_mac",
      ...(rule.hasUnknownNetworks ? { hasUnknownNetworks: true } : {}),
    };
  }
  return rule.hasUnknownNetworks ? { status: "unknown" } : { status: "denied" };
}

function makeCandidateChecker(
  env: ChooserEnv,
  pathMacs: readonly string[],
  macPresenceUncertain: boolean,
  pathAllowUnconf: boolean,
): (profileId: string) => CandidateCheckResult {
  const byRule = new Map<CompiledProfileAdmission, CandidateCheckResult>();
  const macSet = pathMacs.length > 0 ? new Set(pathMacs) : null;
  const pieceOverlapsCache = macSet ? new Map<ReadonlySet<string>, boolean>() : null;

  return (profileId: string): CandidateCheckResult => {
    const rule = env.admissions.getRuleInfo(profileId);
    if (rule === null || rule.kind === "none") return { status: "denied" };
    const cached = byRule.get(rule);
    if (cached) return cached;
    const res = evaluateCandidateProfile(env, rule, macSet, pieceOverlapsCache, macPresenceUncertain, pathAllowUnconf);
    byRule.set(rule, res);
    return res;
  };
}

function tryProfileCandidate(
  admissions: CompiledAdmissions,
  checker: (profileId: string) => CandidateCheckResult,
  entry: ClientDef,
  passedOver: PassedOver[],
): TryEntryResult {
  if (!entry.profile) {
    passedOver.push({ entry: entry.name ?? "", why: "no_profile" });
    return null;
  }
  if (admissions.isMissing(entry.profile)) {
    passedOver.push({ entry: entry.name ?? "", why: "profile_missing", profile: entry.profile });
    return null;
  }
  const a = checker(entry.profile);
  if (a.status === "admitted") return { profile: entry.profile };
  if (a.status === "depends_on_mac") {
    return {
      dependsOnMac: entry.profile,
      reason: a.reason,
      ...(a.hasUnknownNetworks ? { hasUnknownNetworks: true } : {}),
    };
  }
  if (a.status === "unknown") return { unknown: true };
  passedOver.push({ entry: entry.name ?? "", why: "not_admitted", profile: entry.profile });
  return null;
}

function resolveDefaultIpFallback(env: ChooserEnv): {
  ipFallbackProfile: string | null;
  ipFallbackThrough: SingleThrough;
  defaultUnknownOnIp: boolean;
} {
  if (!env.defaultProfile) return { ipFallbackProfile: null, ipFallbackThrough: { kind: "none" }, defaultUnknownOnIp: false };
  const defRule = env.admissions.getRuleInfo(env.defaultProfile);
  if (!defRule || defRule.kind === "none") {
    return { ipFallbackProfile: null, ipFallbackThrough: { kind: "none" }, defaultUnknownOnIp: false };
  }
  if (ruleAdmitsIpOrAll(env, defRule)) {
    return { ipFallbackProfile: env.defaultProfile, ipFallbackThrough: { kind: "default" }, defaultUnknownOnIp: false };
  }
  return { ipFallbackProfile: null, ipFallbackThrough: { kind: "none" }, defaultUnknownOnIp: defRule.hasUnknownNetworks };
}

function scanIpFallthrough(env: ChooserEnv) {
  let ipWinnerPos = env.byRangeAll.length;
  let ipFallbackProfile: string | null = null;
  let ipFallbackEntry = "";
  let ipFallbackThrough: SingleThrough = { kind: "none" };
  let firstUnknownPos = env.byRangeAll.length;

  for (let k = 0; k < env.byRangeAll.length; k++) {
    const match = env.byRangeAll[k];
    const c = match ? env.compiled.clients[match.index] : undefined;
    const rule = c?.profile ? env.admissions.getRuleInfo(c.profile) : null;
    if (!c?.profile || !rule || rule.kind === "none") continue;
    if (ruleAdmitsParsedIp(env, rule)) {
      ipWinnerPos = k;
      ipFallbackProfile = c.profile;
      ipFallbackEntry = c.name ?? "";
      ipFallbackThrough = { kind: "range_entry", entry: c.name ?? "", range: match?.range ?? "" };
      break;
    }
    if (firstUnknownPos === env.byRangeAll.length && rule.hasUnknownNetworks) firstUnknownPos = k;
  }
  if (ipFallbackProfile !== null) {
    return { ipWinnerPos, ipFallbackProfile, ipFallbackEntry, ipFallbackThrough, firstUnknownPos, defaultUnknownOnIp: false };
  }
  const def = resolveDefaultIpFallback(env);
  return {
    ipWinnerPos,
    ipFallbackProfile: def.ipFallbackProfile,
    ipFallbackEntry: "",
    ipFallbackThrough: def.ipFallbackThrough,
    firstUnknownPos,
    defaultUnknownOnIp: def.defaultUnknownOnIp,
  };
}

function recordRuleMacFallthrough(
  rule: CompiledProfileAdmission,
  entryInfo: { profile: string; entry: string; range: string; pos: number },
  macOwner: ReadonlyMap<string, number>,
  seenPieces: Set<ReadonlySet<string>>,
  macFallthroughWinner: Map<string, { profile: string; entry: string; range: string; pos: number }>,
): void {
  for (const piece of rule.macPieces) {
    if (seenPieces.has(piece)) continue;
    seenPieces.add(piece);
    for (const m of piece) {
      if (macOwner.has(m) && !macFallthroughWinner.has(m)) {
        macFallthroughWinner.set(m, entryInfo);
      }
    }
  }
}

function getFallthroughTable(env: ChooserEnv): FallthroughTable {
  if (env.cachedFallthroughTable) return env.cachedFallthroughTable;
  const ipScan = scanIpFallthrough(env);
  const macFallthroughWinner = new Map<string, { profile: string; entry: string; range: string; pos: number }>();
  const seenFallthroughRules = new Set<CompiledProfileAdmission>();
  const seenFallthroughPieces = new Set<ReadonlySet<string>>();

  // Include `firstUnknownPos` itself (when before `ipWinnerPos`) so MACs directly admitted by its
  // loaded pieces still resolve definitively instead of being dropped as unknown.
  const macScanEnd =
    ipScan.firstUnknownPos < ipScan.ipWinnerPos
      ? Math.min(ipScan.firstUnknownPos + 1, env.byRangeAll.length)
      : ipScan.ipWinnerPos;
  for (let k = 0; k < macScanEnd; k++) {
    const match = env.byRangeAll[k];
    const c = match ? env.compiled.clients[match.index] : undefined;
    if (!c?.profile) continue;
    const rule = env.admissions.getRuleInfo(c.profile);
    if (!rule || rule.macPieces.length === 0 || seenFallthroughRules.has(rule)) continue;
    seenFallthroughRules.add(rule);
    recordRuleMacFallthrough(
      rule,
      { profile: c.profile, entry: c.name ?? "", range: match?.range ?? "", pos: k },
      env.compiled.macOwner,
      seenFallthroughPieces,
      macFallthroughWinner,
    );
  }
  if (
    ipScan.ipWinnerPos === env.byRangeAll.length &&
    ipScan.firstUnknownPos === env.byRangeAll.length &&
    ipScan.ipFallbackProfile === null &&
    env.defaultProfile
  ) {
    const rule = env.admissions.getRuleInfo(env.defaultProfile);
    if (rule && rule.macPieces.length > 0 && !seenFallthroughRules.has(rule)) {
      recordRuleMacFallthrough(
        rule,
        { profile: env.defaultProfile, entry: "", range: "", pos: env.byRangeAll.length },
        env.compiled.macOwner,
        seenFallthroughPieces,
        macFallthroughWinner,
      );
    }
  }
  env.cachedFallthroughTable = { ...ipScan, macFallthroughWinner };
  return env.cachedFallthroughTable;
}

function isDifferentSameProfileSupplier(
  choiceProfileId: string | null,
  choiceThrough: ProfileChoice["through"],
  supplierKind: "mac" | "range" | "default",
  supplierEntry: string,
): boolean {
  if (choiceProfileId === null || choiceThrough.kind === "mac_or_shadowed_range_entry") return false;
  if (supplierKind === "mac") return !(choiceThrough.kind === "mac_entry" && choiceThrough.entry === supplierEntry);
  if (supplierKind === "range") {
    return !(
      (choiceThrough.kind === "range_entry" || choiceThrough.kind === "mac_or_range_entry") &&
      choiceThrough.entry === supplierEntry
    );
  }
  return choiceThrough.kind !== "default";
}

function collectOwnedMacsInRule(rule: CompiledProfileAdmission, macOwner: ReadonlyMap<string, number>): Set<string> {
  const set = new Set<string>();
  for (const piece of rule.macPieces) {
    for (const m of piece) {
      if (macOwner.has(m)) set.add(m);
    }
  }
  return set;
}

function buildOwnerRuleAdmittedSets(env: ChooserEnv, skipOwnerIdx: number | undefined): Map<CompiledProfileAdmission, Set<string>> {
  const ownerRuleMacCount = new Map<CompiledProfileAdmission, number>();
  for (const [, ownerIdx] of env.compiled.macOwner) {
    if (skipOwnerIdx !== undefined && ownerIdx === skipOwnerIdx) continue;
    const profile = env.compiled.clients[ownerIdx]?.profile;
    const rule = profile ? env.admissions.getRuleInfo(profile) : null;
    if (rule?.kind === "rules" && rule.macPieces.length > 8) {
      ownerRuleMacCount.set(rule, (ownerRuleMacCount.get(rule) ?? 0) + 1);
    }
  }
  const ownerRuleAdmittedSet = new Map<CompiledProfileAdmission, Set<string>>();
  let materializedOwnerEntries = 0;
  const MAX_OWNER_RULE_ENTRIES = 65536;
  for (const [rule, count] of ownerRuleMacCount) {
    const est = Math.min(rule.macUpperBound, env.compiled.macOwner.size);
    if (count * rule.macPieces.length <= rule.macUpperBound || materializedOwnerEntries + est > MAX_OWNER_RULE_ENTRIES) {
      continue;
    }
    const set = collectOwnedMacsInRule(rule, env.compiled.macOwner);
    ownerRuleAdmittedSet.set(rule, set);
    materializedOwnerEntries += set.size;
  }
  return ownerRuleAdmittedSet;
}

function pieceHasEligibleConfiguredMac(
  piece: ReadonlySet<string>,
  macOwner: ReadonlyMap<string, number>,
  skipOwnerIdx: number | undefined,
): boolean {
  if (piece.size <= macOwner.size) {
    for (const m of piece) {
      const ownerIdx = macOwner.get(m);
      if (ownerIdx !== undefined && (skipOwnerIdx === undefined || ownerIdx !== skipOwnerIdx)) return true;
    }
    return false;
  }
  for (const [m, ownerIdx] of macOwner) {
    if (skipOwnerIdx !== undefined && ownerIdx === skipOwnerIdx) continue;
    if (piece.has(m)) return true;
  }
  return false;
}

function makeEligibleConfiguredMacChecker(env: ChooserEnv, skipOwnerIdx: number | undefined): (profileId: string) => boolean {
  const ruleAdmitsEligibleMac = new Map<CompiledProfileAdmission, boolean>();
  const pieceHasEligibleMac = new Map<ReadonlySet<string>, boolean>();
  return (profileId: string): boolean => {
    const rule = env.admissions.getRuleInfo(profileId);
    if (!rule || rule.macPieces.length === 0) return false;
    const cached = ruleAdmitsEligibleMac.get(rule);
    if (cached !== undefined) return cached;
    let ok = false;
    for (const piece of rule.macPieces) {
      let pieceOk = pieceHasEligibleMac.get(piece);
      if (pieceOk === undefined) {
        pieceOk = pieceHasEligibleConfiguredMac(piece, env.compiled.macOwner, skipOwnerIdx);
        pieceHasEligibleMac.set(piece, pieceOk);
      }
      if (pieceOk) {
        ok = true;
        break;
      }
    }
    ruleAdmitsEligibleMac.set(rule, ok);
    return ok;
  };
}

interface HiddenMacAcc {
  choiceProfileId: string | null;
  choiceThrough: ProfileChoice["through"];
  conflict: { profile: string; entry: string; macClient: string; ownerIdx: number; stopPos: number } | null;
  overridesByProfile: Map<string, { override: { profile: string; entry: string; macClient: string }; isIpFallback: boolean }>;
  allConfiguredMacProfileSet: Set<string>;
  alternateMacAttribution: { entry: string; macClient: string } | undefined;
  minStopPos: number;
  admittedRangeEntries: Set<string>;
  hasUnknown: boolean;
}

interface HiddenMacHit {
  profile: string;
  entry: string;
  macClient: string;
  ownerIdx: number;
  stopPos: number;
  supplierKind: "mac" | "range" | "default";
  isIpFallback: boolean;
}

function recordHiddenMacResult(acc: HiddenMacAcc, hit: HiddenMacHit): void {
  acc.allConfiguredMacProfileSet.add(hit.profile);
  if (hit.profile !== acc.choiceProfileId) {
    acc.conflict ??= { profile: hit.profile, entry: hit.entry, macClient: hit.macClient, ownerIdx: hit.ownerIdx, stopPos: hit.stopPos };
    const existing = acc.overridesByProfile.get(hit.profile);
    if (!existing || (existing.isIpFallback && !hit.isIpFallback)) {
      acc.overridesByProfile.set(hit.profile, {
        override: { profile: hit.profile, entry: hit.entry, macClient: hit.macClient },
        isIpFallback: hit.isIpFallback,
      });
    }
    return;
  }
  if (!acc.alternateMacAttribution && isDifferentSameProfileSupplier(acc.choiceProfileId, acc.choiceThrough, hit.supplierKind, hit.entry)) {
    acc.alternateMacAttribution = { entry: hit.entry, macClient: hit.macClient };
  }
}

function checkHiddenMacOwnerProfile(
  env: ChooserEnv,
  configuredMac: string,
  ownerIdx: number,
  owner: ClientDef | undefined,
  ownerRuleAdmittedSet: ReadonlyMap<CompiledProfileAdmission, Set<string>>,
  acc: HiddenMacAcc,
): boolean {
  if (!owner?.profile) return false;
  const rule = env.admissions.getRuleInfo(owner.profile);
  if (rule === null || rule.kind === "none") return false;
  const fast = ownerRuleAdmittedSet.get(rule);
  const hasMac = fast ? fast.has(configuredMac) : ruleHasMac(rule, configuredMac);
  if (rule.kind === "all" || hasMac || (env.parsedIp !== null && ruleAdmitsParsedIp(env, rule))) {
    const ownerName = owner.name ?? "";
    acc.minStopPos = -1;
    recordHiddenMacResult(acc, {
      profile: owner.profile,
      entry: ownerName,
      macClient: ownerName,
      ownerIdx,
      stopPos: -1,
      supplierKind: "mac",
      isIpFallback: false,
    });
    return true;
  }
  if (rule.hasUnknownNetworks || (env.parsedIp === null && (rule.v4Pieces.length > 0 || rule.v6Pieces.length > 0))) {
    acc.hasUnknown = true;
    return true;
  }
  return false;
}

function isAddresslessDefaultIpRestricted(env: ChooserEnv): boolean {
  if (env.parsedIp !== null || !env.defaultProfile) return false;
  const defRule = env.admissions.getRuleInfo(env.defaultProfile);
  return Boolean(defRule && defRule.kind === "rules" && (defRule.v4Pieces.length > 0 || defRule.v6Pieces.length > 0));
}

function evaluateOneHiddenConfiguredMac(
  env: ChooserEnv,
  configuredMac: string,
  ownerIdx: number,
  table: FallthroughTable,
  ownerRuleAdmittedSet: ReadonlyMap<CompiledProfileAdmission, Set<string>>,
  acc: HiddenMacAcc,
): void {
  const owner = env.compiled.clients[ownerIdx];
  if (checkHiddenMacOwnerProfile(env, configuredMac, ownerIdx, owner, ownerRuleAdmittedSet, acc)) return;

  const ownerName = owner?.name ?? "";
  const ft = table.macFallthroughWinner.get(configuredMac);
  if (ft) {
    if (ft.pos < acc.minStopPos) acc.minStopPos = ft.pos;
    if (ft.entry) acc.admittedRangeEntries.add(ft.entry);
    recordHiddenMacResult(acc, {
      profile: ft.profile,
      entry: ft.entry,
      macClient: ownerName,
      ownerIdx,
      stopPos: ft.pos,
      supplierKind: ft.entry ? "range" : "default",
      isIpFallback: false,
    });
    return;
  }
  if (table.firstUnknownPos < table.ipWinnerPos || isAddresslessDefaultIpRestricted(env)) {
    acc.hasUnknown = true;
    return;
  }
  if (table.ipFallbackProfile !== null) {
    recordHiddenMacResult(acc, {
      profile: table.ipFallbackProfile,
      entry: table.ipFallbackEntry,
      macClient: ownerName,
      ownerIdx,
      stopPos: table.ipWinnerPos,
      supplierKind: table.ipFallbackEntry ? "range" : "default",
      isIpFallback: true,
    });
    return;
  }
  if (table.defaultUnknownOnIp) acc.hasUnknown = true;
}

function buildRangePositionMap(env: ChooserEnv): Map<string, number> {
  const map = new Map<string, number>();
  for (let k = 0; k < env.byRangeAll.length; k++) {
    const match = env.byRangeAll[k];
    const c = match ? env.compiled.clients[match.index] : undefined;
    const name = c?.name ?? "";
    if (c && !map.has(name)) map.set(name, k);
  }
  return map;
}

function annotateHiddenPassedOver(
  list: readonly PassedOver[],
  firstRangePosByName: ReadonlyMap<string, number>,
  admittedRangeEntries: ReadonlySet<string>,
  minStopPos: number,
  profileAdmitsEligibleConfiguredMac: (profileId: string) => boolean,
): PassedOver[] {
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
}

function analyzeHiddenConfiguredMacs(
  env: ChooserEnv,
  choiceProfileId: string | null,
  choiceThrough: ProfileChoice["through"],
  skipOwnerIdx: number | undefined,
  choicePassedOver: readonly PassedOver[],
) {
  const table = getFallthroughTable(env);
  const ownerRuleAdmittedSet = buildOwnerRuleAdmittedSets(env, skipOwnerIdx);
  const acc: HiddenMacAcc = {
    choiceProfileId,
    choiceThrough,
    conflict: null,
    overridesByProfile: new Map(),
    allConfiguredMacProfileSet: new Set(),
    alternateMacAttribution: undefined,
    minStopPos: Number.POSITIVE_INFINITY,
    admittedRangeEntries: new Set(),
    hasUnknown: false,
  };
  for (const [configuredMac, ownerIdx] of env.compiled.macOwner) {
    if (skipOwnerIdx !== undefined && ownerIdx === skipOwnerIdx) continue;
    evaluateOneHiddenConfiguredMac(env, configuredMac, ownerIdx, table, ownerRuleAdmittedSet, acc);
  }
  const profileAdmitsEligibleConfiguredMac = makeEligibleConfiguredMacChecker(env, skipOwnerIdx);
  const firstRangePosByName = buildRangePositionMap(env);
  const annotatePassedOver = (list: readonly PassedOver[]) =>
    annotateHiddenPassedOver(list, firstRangePosByName, acc.admittedRangeEntries, acc.minStopPos, profileAdmitsEligibleConfiguredMac);
  const annotatedPassedOver = annotatePassedOver(choicePassedOver);
  return {
    conflict: acc.conflict,
    possibleMacOverrides: [...acc.overridesByProfile.values()].map((x) => x.override),
    allConfiguredMacProfiles: [...acc.allConfiguredMacProfileSet],
    alternateMacAttribution: acc.alternateMacAttribution,
    annotatedPassedOver,
    unconditionalPassedOver: annotatedPassedOver.filter((p) => !p.conditionalOnMac),
    annotatePassedOver,
    hasUnknown: acc.hasUnknown,
  };
}

class UnconfCoverageTracker {
  private readonly admissions: CompiledAdmissions;
  private readonly seenRules = new Set<CompiledProfileAdmission>();
  private readonly coveredSet = new Set<ReadonlySet<string>>();
  private readonly coveredList: ReadonlySet<string>[] = [];
  private coveredUnion: Set<string> | null = null;

  constructor(admissions: CompiledAdmissions) {
    this.admissions = admissions;
  }

  private isPieceUncovered(piece: ReadonlySet<string>, prevCount: number): boolean {
    if (this.coveredUnion) {
      for (const m of piece) {
        if (!this.coveredUnion.has(m)) return true;
      }
      return false;
    }
    for (const m of piece) {
      let covered = false;
      for (let i = 0; i < prevCount; i++) {
        if (this.coveredList[i]?.has(m)) {
          covered = true;
          break;
        }
      }
      if (!covered) return true;
    }
    return false;
  }

  private addPieces(pieces: readonly ReadonlySet<string>[]): void {
    for (const p of pieces) {
      if (this.coveredSet.has(p)) continue;
      this.coveredSet.add(p);
      this.coveredList.push(p);
      if (this.coveredUnion) {
        for (const m of p) this.coveredUnion.add(m);
      }
    }
  }

  hasUncovered(rule: CompiledProfileAdmission): boolean {
    if (this.seenRules.has(rule)) return false;
    this.seenRules.add(rule);
    const pieces = this.admissions.getUnconfiguredMacPieces(rule);
    if (pieces.length === 0) return false;
    if (this.coveredSet.size === 0) {
      this.addPieces(pieces);
      return true;
    }
    const prevCount = this.coveredList.length;
    if (prevCount > 8 && !this.coveredUnion) {
      this.coveredUnion = new Set<string>();
      for (const p of this.coveredList) {
        for (const m of p) this.coveredUnion.add(m);
      }
    }
    const uncovered = pieces.some((piece) => !this.coveredSet.has(piece) && this.isPieceUncovered(piece, prevCount));
    this.addPieces(pieces);
    return uncovered;
  }
}

function pushUniqueOutcome(
  o: PathOutcome,
  seenOutcomeKeys: Set<string>,
  outcomes: PathOutcome[],
  profileSet: Set<string>,
  includeUnconfKey: boolean,
): void {
  const base = `${o.profile ?? ""}\0${singleThroughKey(o.through)}`;
  const unconfTag = o.byUnconfiguredMac ? "u" : "d";
  const k = includeUnconfKey ? `${base}\0${unconfTag}` : base;
  if (seenOutcomeKeys.has(k)) return;
  seenOutcomeKeys.add(k);
  outcomes.push(o);
  if (o.profile) profileSet.add(o.profile);
}

function appendDefaultRangeReachable(
  env: ChooserEnv,
  tracker: UnconfCoverageTracker,
  earlierUnknown: boolean,
  push: (o: PathOutcome) => void,
): boolean {
  if (!env.defaultProfile || env.admissions.isMissing(env.defaultProfile)) {
    if (!earlierUnknown) push({ profile: null, through: { kind: "none" } });
    return false;
  }
  const a = env.macLessChecker(env.defaultProfile);
  if (a.status === "admitted") {
    push({ profile: env.defaultProfile, through: { kind: "default" } });
    return false;
  }
  if (a.status === "depends_on_mac" && a.reason === "unconfigured_mac") {
    const rule = env.admissions.getRuleInfo(env.defaultProfile);
    if (rule && tracker.hasUncovered(rule)) {
      push({ profile: env.defaultProfile, through: { kind: "default" }, byUnconfiguredMac: true });
    }
    if (!earlierUnknown && !a.hasUnknownNetworks) push({ profile: null, through: { kind: "none" } });
    return Boolean(a.hasUnknownNetworks);
  }
  if (a.status === "unknown") return true;
  if (!earlierUnknown) push({ profile: null, through: { kind: "none" } });
  return false;
}

function visitRangeReachableCandidate(
  env: ChooserEnv,
  entry: ClientDef,
  range: string,
  tracker: UnconfCoverageTracker,
  push: (o: PathOutcome) => void,
): "stop" | "unknown" | "continue" {
  if (!entry.profile || env.admissions.isMissing(entry.profile)) return "continue";
  const a = env.macLessChecker(entry.profile);
  if (a.status === "admitted") {
    push({ profile: entry.profile, through: { kind: "range_entry", entry: entry.name ?? "", range } });
    return "stop";
  }
  if (a.status === "depends_on_mac" && a.reason === "unconfigured_mac") {
    const rule = env.admissions.getRuleInfo(entry.profile);
    if (rule && tracker.hasUncovered(rule)) {
      push({ profile: entry.profile, through: { kind: "range_entry", entry: entry.name ?? "", range }, byUnconfiguredMac: true });
    }
    return a.hasUnknownNetworks ? "unknown" : "continue";
  }
  return a.status === "unknown" ? "unknown" : "continue";
}

function collectRangeReachableProfiles(env: ChooserEnv): { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean } {
  const out = new Set<string>();
  const outcomes: PathOutcome[] = [];
  const seenOutcomeKeys = new Set<string>();
  let hasUnknown = false;
  const push = (o: PathOutcome) =>
    pushUniqueOutcome(hasUnknown ? { ...o, afterUnknown: true } : o, seenOutcomeKeys, outcomes, out, true);
  const tracker = new UnconfCoverageTracker(env.admissions);

  for (const { index, range } of env.byRangeAll) {
    const entry = env.clients[index];
    if (!entry) continue;
    const step = visitRangeReachableCandidate(env, entry, range, tracker, push);
    if (step === "stop") return { profiles: [...out], outcomes, hasUnknown };
    if (step === "unknown") hasUnknown = true;
  }

  if (appendDefaultRangeReachable(env, tracker, hasUnknown, push)) hasUnknown = true;
  return { profiles: [...out], outcomes, hasUnknown };
}

function checkOwnedMacDirectNamed(
  m: string,
  namedName: string,
  namedProfile: string | null,
  namedRule: CompiledProfileAdmission | null,
  namedRuleOwnedSet: ReadonlySet<string> | null,
): PathOutcome | "unknown" | null {
  if (!namedProfile || !namedRule || namedRule.kind === "none") return null;
  const admitted = namedRuleOwnedSet ? namedRuleOwnedSet.has(m) : ruleHasMac(namedRule, m);
  if (admitted) return { profile: namedProfile, through: { kind: "mac_entry", entry: namedName } };
  return namedRule.hasUnknownNetworks ? "unknown" : null;
}

function buildNamedRuleOwnedSet(
  namedRule: CompiledProfileAdmission | null,
  ownedNamedMacs: readonly string[],
): Set<string> | null {
  if (!namedRule || namedRule.kind !== "rules" || namedRule.macPieces.length <= 8) return null;
  if (ownedNamedMacs.length * namedRule.macPieces.length <= namedRule.macUpperBound) return null;
  const ownedSet = new Set(ownedNamedMacs);
  const result = new Set<string>();
  for (const piece of namedRule.macPieces) {
    for (const m of piece) {
      if (ownedSet.has(m)) result.add(m);
    }
  }
  return result;
}

function resolveFallthroughOwnedMac(env: ChooserEnv, m: string, table: FallthroughTable): PathOutcome | "unknown" {
  const ft = table.macFallthroughWinner.get(m);
  if (ft) {
    return {
      profile: ft.profile,
      through: ft.pos < env.byRangeAll.length ? { kind: "range_entry", entry: ft.entry, range: ft.range } : { kind: "default" },
    };
  }
  if (table.firstUnknownPos < table.ipWinnerPos) return "unknown";
  if (table.ipFallbackProfile !== null) {
    return { profile: table.ipFallbackProfile, through: table.ipFallbackThrough };
  }
  if (table.defaultUnknownOnIp) return "unknown";
  return { profile: null, through: { kind: "none" } };
}

function collectOwnedNamedMacProfiles(env: ChooserEnv): { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean } {
  if (!env.named || env.ownedNamedMacs.length === 0) return { profiles: [], outcomes: [], hasUnknown: false };
  const out = new Set<string>();
  const outcomes: PathOutcome[] = [];
  const seenOutcomeKeys = new Set<string>();
  const push = (o: PathOutcome) => pushUniqueOutcome(o, seenOutcomeKeys, outcomes, out, false);
  let hasUnknown = false;

  const namedName = env.named.name ?? "";
  const namedProfile = env.named.profile && !env.admissions.isMissing(env.named.profile) ? env.named.profile : null;
  const namedRule = namedProfile ? env.admissions.getRuleInfo(namedProfile) : null;
  if (namedProfile && namedRule && namedRule.kind !== "none" && ruleAdmitsIpOrAll(env, namedRule)) {
    push({ profile: namedProfile, through: { kind: "mac_entry", entry: namedName } });
    return { profiles: [...out], outcomes, hasUnknown: false };
  }

  const namedRuleOwnedSet = buildNamedRuleOwnedSet(namedRule, env.ownedNamedMacs);
  let table: FallthroughTable | null = null;
  for (const m of env.ownedNamedMacs) {
    const direct = checkOwnedMacDirectNamed(m, namedName, namedProfile, namedRule, namedRuleOwnedSet);
    if (direct === "unknown") {
      hasUnknown = true;
      continue;
    }
    if (direct !== null) {
      push(direct);
      continue;
    }
    table ??= getFallthroughTable(env);
    const resolved = resolveFallthroughOwnedMac(env, m, table);
    if (resolved === "unknown") hasUnknown = true;
    else push(resolved);
  }
  return { profiles: [...out], outcomes, hasUnknown };
}

function pushClientPassedOver(admissions: CompiledAdmissions, c: ClientDef, out: PassedOver[]): void {
  if (!c.profile) out.push({ entry: c.name ?? "", why: "no_profile" });
  else if (admissions.isMissing(c.profile)) out.push({ entry: c.name ?? "", why: "profile_missing", profile: c.profile });
  else out.push({ entry: c.name ?? "", why: "not_admitted", profile: c.profile });
}

function buildMacConflictPassedOver(env: ChooserEnv, ownerIdx: number, stopPos: number): PassedOver[] {
  if (stopPos < 0) return [];
  const out: PassedOver[] = [];
  const owner = env.compiled.clients[ownerIdx];
  if (owner) pushClientPassedOver(env.admissions, owner, out);
  const limit = Math.min(stopPos, env.byRangeAll.length);
  for (let k = 0; k < limit; k++) {
    const match = env.byRangeAll[k];
    if (!match || match.index === ownerIdx) continue;
    const c = env.compiled.clients[match.index];
    if (c) pushClientPassedOver(env.admissions, c, out);
  }
  return out;
}

function filterRedundantRangeOverrides(
  overrides: readonly { profile: string; entry: string; macClient: string }[],
  rangeOutcomes: readonly PathOutcome[],
): { profile: string; entry: string; macClient: string }[] {
  return overrides.filter(
    (o) =>
      !(
        o.macClient !== o.entry &&
        rangeOutcomes.some(
          (ro) =>
            !ro.byUnconfiguredMac &&
            !ro.afterUnknown &&
            ro.profile === o.profile &&
            ((ro.through.kind === "range_entry" && ro.through.entry === o.entry) ||
              (ro.through.kind === "default" && o.entry === "")),
        )
      ),
  );
}

function finishHistoricalConflictChoice(
  env: ChooserEnv,
  conflict: NonNullable<ReturnType<typeof analyzeHiddenConfiguredMacs>["conflict"]>,
  hidden: ReturnType<typeof analyzeHiddenConfiguredMacs>,
  rangeReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  feasibleProfiles: string[],
  hasUnknownFeasible: boolean,
): ProfileChoice {
  const macPathPassed = buildMacConflictPassedOver(env, conflict.ownerIdx, conflict.stopPos);
  const hasPathDiff = hidden.unconditionalPassedOver.length !== hidden.annotatedPassedOver.length || macPathPassed.length > 0;
  return {
    profileId: null,
    through: { kind: "none" },
    passedOver: hidden.unconditionalPassedOver,
    ...(hasPathDiff ? { pathPassedOver: { mac: macPathPassed, range: hidden.annotatedPassedOver } } : {}),
    rangeOutcomes: rangeReach.outcomes,
    ...(hidden.possibleMacOverrides.length > 0 ? { possibleMacOverrides: hidden.possibleMacOverrides } : {}),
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

function finishDependsOnMacHiddenChoice(
  choice: ProfileChoice,
  hidden: ReturnType<typeof analyzeHiddenConfiguredMacs>,
  rangeReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  ownMacReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  feasibleProfiles: string[],
  hasUnknownFeasible: boolean,
): ProfileChoice {
  const filteredOverrides = filterRedundantRangeOverrides(hidden.possibleMacOverrides, rangeReach.outcomes);
  const out: ProfileChoice = {
    ...choice,
    passedOver: hidden.annotatedPassedOver,
    rangeOutcomes: rangeReach.outcomes,
    feasibleProfiles,
  };
  if (ownMacReach.outcomes.length > 0) out.ownedMacOutcomes = ownMacReach.outcomes;
  if (filteredOverrides.length > 0) {
    out.possibleMacOverride = filteredOverrides[0];
    out.possibleMacOverrides = filteredOverrides;
  }
  if (hasUnknownFeasible) out.hasUnknownFeasibleProfile = true;
  if (choice.profileId === null && !choice.dependsOnMac && ownMacReach.hasUnknown) out.macPathUnknown = true;
  return out;
}

function finishChoiceWithHiddenMacs(
  env: ChooserEnv,
  choice: ProfileChoice,
  rangeReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  ownMacReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  baseUnknown: boolean,
): ProfileChoice {
  const skipOwnerIdx = !env.historicalClientName && env.namedIdx >= 0 ? env.namedIdx : undefined;
  const hidden = analyzeHiddenConfiguredMacs(env, choice.profileId, choice.through, skipOwnerIdx, choice.passedOver);
  const hasUnknownFeasible = baseUnknown || hidden.hasUnknown;
  const feasibleProfiles = mergeFeasible(
    choice.profileId ? [choice.profileId] : undefined,
    ownMacReach.profiles,
    rangeReach.profiles,
    hidden.allConfiguredMacProfiles,
  );
  if (choice.dependsOnMac) {
    return finishDependsOnMacHiddenChoice(choice, hidden, rangeReach, ownMacReach, feasibleProfiles, hasUnknownFeasible);
  }
  if (env.historicalClientName && hidden.conflict) {
    return finishHistoricalConflictChoice(env, hidden.conflict, hidden, rangeReach, feasibleProfiles, hasUnknownFeasible);
  }
  const out: ProfileChoice = { ...choice, passedOver: hidden.annotatedPassedOver, feasibleProfiles };
  if (hasUnknownFeasible) out.hasUnknownFeasibleProfile = true;
  if (choice.profileId === null && Boolean(choice.hasUnknownFeasibleProfile)) {
    out.rangePathUnknown = true;
  }
  if (!env.historicalClientName && hidden.conflict) {
    out.possibleMacOverride = { profile: hidden.conflict.profile, entry: hidden.conflict.entry, macClient: hidden.conflict.macClient };
    out.possibleMacOverrides = hidden.possibleMacOverrides;
  } else if (hidden.alternateMacAttribution) {
    out.alternateMacAttribution = hidden.alternateMacAttribution;
  }
  return out;
}

function finishChoiceWithoutConfiguredMacs(
  choice: ProfileChoice,
  rangeReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  ownMacReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  baseUnknown: boolean,
): ProfileChoice {
  const out: ProfileChoice = {
    ...choice,
    feasibleProfiles: mergeFeasible(choice.profileId ? [choice.profileId] : undefined, ownMacReach.profiles, rangeReach.profiles),
  };
  if (choice.dependsOnMac) {
    if (ownMacReach.outcomes.length > 0) out.ownedMacOutcomes = ownMacReach.outcomes;
    out.rangeOutcomes = rangeReach.outcomes;
  }
  if (baseUnknown) out.hasUnknownFeasibleProfile = true;
  return out;
}

function finishChoice(env: ChooserEnv, choice: ProfileChoice): ProfileChoice {
  if (!env.hasClientName) {
    return { ...choice, feasibleProfiles: choice.profileId ? [choice.profileId] : [] };
  }
  if (env.macIdx !== undefined) return choice;

  const rangeReach = collectRangeReachableProfiles(env);
  const ownMacReach = env.macOrRangeAmbiguous
    ? collectOwnedNamedMacProfiles(env)
    : { profiles: [], outcomes: [] as PathOutcome[], hasUnknown: false };
  const baseUnknown = Boolean(choice.hasUnknownFeasibleProfile) || rangeReach.hasUnknown || ownMacReach.hasUnknown;

  if (env.compiled.macOwner.size === 0) {
    return finishChoiceWithoutConfiguredMacs(choice, rangeReach, ownMacReach, baseUnknown);
  }
  return finishChoiceWithHiddenMacs(env, choice, rangeReach, ownMacReach, baseUnknown);
}

function evalMacLessDefaultFallback(
  env: ChooserEnv,
  entryNameForUncertain: string,
  rangePassed: PassedOver[],
): NonNullable<ProfileChoice["possibleRangeFallback"]> & { hasUnknown?: boolean } {
  if (!env.defaultProfile) return { profile: null, through: { kind: "none" }, passedOver: rangePassed };
  if (env.admissions.isMissing(env.defaultProfile)) {
    return { profile: null, through: { kind: "none" }, passedOver: rangePassed, defaultPassedOver: "profile_missing" };
  }
  const a = env.macLessChecker(env.defaultProfile);
  if (a.status === "admitted") return { profile: env.defaultProfile, through: { kind: "default" }, passedOver: rangePassed };
  if (a.status === "unknown") return { profile: null, through: { kind: "none" }, passedOver: rangePassed, hasUnknown: true };
  if (a.status === "depends_on_mac" && a.reason === "unconfigured_mac") {
    return {
      profile: null,
      through: { kind: "none" },
      passedOver: rangePassed,
      dependsOnMac: { profile: env.defaultProfile, entry: entryNameForUncertain, reason: "unconfigured_mac" },
      ...(a.hasUnknownNetworks ? { hasUnknown: true } : {}),
    };
  }
  return { profile: null, through: { kind: "none" }, passedOver: rangePassed, defaultPassedOver: "not_admitted" };
}

function evalMacLessRangePath(
  env: ChooserEnv,
  entryNameForUncertain: string,
): NonNullable<ProfileChoice["possibleRangeFallback"]> & { hasUnknown?: boolean } {
  const rangePassed: PassedOver[] = [];
  for (const { index, range } of env.byRangeAll) {
    const entry = env.clients[index];
    if (!entry) continue;
    const t = tryProfileCandidate(env.admissions, env.macLessChecker, entry, rangePassed);
    if (!t) continue;
    if ("profile" in t) {
      return { profile: t.profile, through: { kind: "range_entry", entry: entry.name ?? "", range }, passedOver: rangePassed };
    }
    if ("unknown" in t) {
      return { profile: null, through: { kind: "none" }, passedOver: rangePassed, hasUnknown: true };
    }
    return {
      profile: null,
      through: { kind: "none" },
      passedOver: rangePassed,
      dependsOnMac: { profile: t.dependsOnMac, entry: entryNameForUncertain, reason: "unconfigured_mac" },
      ...(t.hasUnknownNetworks ? { hasUnknown: true } : {}),
    };
  }
  return evalMacLessDefaultFallback(env, entryNameForUncertain, rangePassed);
}

function qualifyMacPathPassedOver(
  admissions: CompiledAdmissions,
  list: readonly PassedOver[],
  macEntryWasPassedOver: boolean,
): PassedOver[] {
  const tracker = new UnconfCoverageTracker(admissions);
  let earlierUnconfStop = false;
  return list.map((p, idx) => {
    if (idx === 0 && macEntryWasPassedOver) {
      return { ...p, conditionalOnMac: true, conditionalReason: "mac_entry_only" as const };
    }
    const rule = p.why === "not_admitted" && p.profile ? admissions.getRuleInfo(p.profile) : null;
    if (rule && tracker.hasUncovered(rule)) {
      earlierUnconfStop = true;
      return { ...p, conditionalOnMac: true, conditionalReason: "mac_admits" as const };
    }
    if (earlierUnconfStop && !p.conditionalOnMac) {
      return { ...p, conditionalOnMac: true, conditionalReason: "bypassed_by_mac" as const };
    }
    return p;
  });
}

function resolveOwnMacReachForChoice(
  env: ChooserEnv,
  choice: ProfileChoice,
): { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean } {
  if (choice.dependsOnMac) return collectOwnedNamedMacProfiles(env);
  const isUnreadStop = choice.profileId === null && Boolean(choice.hasUnknownFeasibleProfile);
  const outcomes: PathOutcome[] =
    choice.through.kind === "mac_or_shadowed_range_entry" || isUnreadStop
      ? []
      : [{ profile: choice.profileId, through: choice.through }];
  return {
    profiles: choice.profileId ? [choice.profileId] : [],
    outcomes,
    hasUnknown: Boolean(choice.hasUnknownFeasibleProfile),
  };
}

function collectHistoricalOtherMacs(
  env: ChooserEnv,
  choice: ProfileChoice,
  rawFallback: NonNullable<ProfileChoice["possibleRangeFallback"]>,
  rangeReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  macEntryWasPassedOver: boolean,
) {
  const hidden = analyzeHiddenConfiguredMacs(env, choice.profileId, choice.through, env.namedIdx, choice.passedOver);
  const annotatedChoicePassed = qualifyMacPathPassedOver(env.admissions, hidden.annotatedPassedOver, macEntryWasPassedOver);
  const fallbackPassed = rawFallback.passedOver.length > 0 ? hidden.annotatePassedOver(rawFallback.passedOver) : rawFallback.passedOver;
  let macConflict: { profile: string; entry: string; macClient: string } | null = null;
  let macOverrides: { profile: string; entry: string; macClient: string }[] = [];
  let altMacAttr: { entry: string; macClient: string } | undefined;
  if (hidden.conflict) {
    const filtered = choice.dependsOnMac
      ? filterRedundantRangeOverrides(hidden.possibleMacOverrides, rangeReach.outcomes)
      : hidden.possibleMacOverrides;
    if (filtered.length > 0) {
      macConflict = filtered[0] ?? null;
      macOverrides = filtered;
    }
  } else {
    altMacAttr = hidden.alternateMacAttribution;
  }
  return {
    annotatedChoicePassed,
    fallbackPassed,
    macConflict,
    macOverrides,
    altMacAttr,
    allConfiguredMacProfiles: hidden.allConfiguredMacProfiles,
    hasUnknown: hidden.hasUnknown,
  };
}

function doesRangeFallbackDiffer(
  choice: ProfileChoice,
  fallback: NonNullable<ProfileChoice["possibleRangeFallback"]>,
  ownMacOutcomes: readonly PathOutcome[],
): boolean {
  if (fallback.dependsOnMac !== undefined) return true;
  if (choice.dependsOnMac) {
    return fallback.profile !== null || !ownMacOutcomes.some((o) => o.profile === null);
  }
  const choiceUnknown = choice.profileId === null && Boolean(choice.hasUnknownFeasibleProfile);
  const fallbackUnknown = fallback.profile === null && Boolean(fallback.hasUnknown);
  if (choiceUnknown !== fallbackUnknown) return true;
  if (fallback.profile !== choice.profileId) return true;
  return choice.through.kind !== "mac_or_shadowed_range_entry" && !sameSingleThrough(choice.through, fallback.through);
}

function buildHistoricalFallbackResult(
  choice: ProfileChoice,
  annotatedChoicePassed: PassedOver[],
  annotatedFallback: NonNullable<ProfileChoice["possibleRangeFallback"]>,
  ownMacReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  rangeReach: { profiles: string[]; outcomes: PathOutcome[]; hasUnknown: boolean },
  otherMacs: ReturnType<typeof collectHistoricalOtherMacs> | null,
  hasUnknownFeasible: boolean,
): ProfileChoice {
  const out: ProfileChoice = {
    ...choice,
    passedOver: annotatedChoicePassed,
    feasibleProfiles: mergeFeasible(ownMacReach.profiles, rangeReach.profiles, otherMacs?.allConfiguredMacProfiles),
  };
  if (!samePassedList(annotatedChoicePassed, annotatedFallback.passedOver)) {
    out.pathPassedOver = { mac: annotatedChoicePassed, range: annotatedFallback.passedOver };
  }
  if (choice.dependsOnMac && ownMacReach.outcomes.length > 0) out.ownedMacOutcomes = ownMacReach.outcomes;
  if (doesRangeFallbackDiffer(choice, annotatedFallback, ownMacReach.outcomes)) {
    out.possibleRangeFallback = annotatedFallback;
  }
  const macConflict = otherMacs?.macConflict ?? null;
  if (macConflict) {
    out.possibleMacOverride = macConflict;
    out.possibleMacOverrides = otherMacs?.macOverrides;
  } else if (otherMacs?.altMacAttr) {
    out.alternateMacAttribution = otherMacs.altMacAttr;
  }
  if (hasUnknownFeasible) out.hasUnknownFeasibleProfile = true;
  if (choice.profileId === null && !choice.dependsOnMac && ownMacReach.hasUnknown) out.macPathUnknown = true;
  return out;
}

function attachHistoricalRangeFallback(
  env: ChooserEnv,
  choice: ProfileChoice,
  macEntryWasPassedOver: boolean,
): ProfileChoice {
  if (env.loggedMac !== null) {
    return { ...choice, feasibleProfiles: choice.profileId ? [choice.profileId] : [] };
  }
  if (!env.macEntry || choice.through.kind === "mac_or_shadowed_range_entry") return choice;

  const { hasUnknown: fallbackUnknown, ...rawFallback } = evalMacLessRangePath(env, env.macEntry.name ?? "");
  const rangeReach = collectRangeReachableProfiles(env);
  const ownMacReach = resolveOwnMacReachForChoice(env, choice);
  const otherMacs =
    env.compiled.macOwner.size > env.ownedNamedMacs.length
      ? collectHistoricalOtherMacs(env, choice, rawFallback, rangeReach, macEntryWasPassedOver)
      : null;

  const annotatedChoicePassed = otherMacs
    ? otherMacs.annotatedChoicePassed
    : qualifyMacPathPassedOver(env.admissions, choice.passedOver, macEntryWasPassedOver);
  const annotatedFallback: NonNullable<ProfileChoice["possibleRangeFallback"]> = {
    ...rawFallback,
    passedOver: otherMacs ? otherMacs.fallbackPassed : rawFallback.passedOver,
    reachableProfiles: rangeReach.profiles,
    outcomes: rangeReach.outcomes,
    ...(fallbackUnknown ? { hasUnknown: true } : {}),
  };
  const hasUnknownFeasible =
    Boolean(choice.hasUnknownFeasibleProfile) ||
    Boolean(fallbackUnknown) ||
    rangeReach.hasUnknown ||
    ownMacReach.hasUnknown ||
    Boolean(otherMacs?.hasUnknown);

  return buildHistoricalFallbackResult(
    choice,
    annotatedChoicePassed,
    annotatedFallback,
    ownMacReach,
    rangeReach,
    otherMacs,
    hasUnknownFeasible,
  );
}

type PathChoice = Omit<ProfileChoice, "through"> & { through: SingleThrough };

function evalShadowedPathDefault(
  env: ChooserEnv,
  pathChecker: (profileId: string) => CandidateCheckResult,
  pathPassed: PassedOver[],
  namedClientName: string,
  macOwnerName: string,
): PathChoice {
  if (!env.defaultProfile) return { profileId: null, through: { kind: "none" }, passedOver: pathPassed };
  if (env.admissions.isMissing(env.defaultProfile)) {
    return { profileId: null, through: { kind: "none" }, passedOver: pathPassed, defaultPassedOver: "profile_missing" };
  }
  const a = pathChecker(env.defaultProfile);
  if (a.status === "admitted") return { profileId: env.defaultProfile, through: { kind: "default" }, passedOver: pathPassed };
  if (a.status === "unknown") {
    return { profileId: null, through: { kind: "none" }, passedOver: pathPassed, hasUnknownFeasibleProfile: true };
  }
  if (a.status === "depends_on_mac") {
    const dependsEntry = a.reason === "unconfigured_mac" ? namedClientName : macOwnerName || namedClientName;
    return {
      profileId: null,
      through: { kind: "none" },
      passedOver: pathPassed,
      dependsOnMac: {
        profile: env.defaultProfile,
        entry: dependsEntry,
        reason: a.reason,
        ...(a.hasUnknownNetworks && a.reason === "partial_macs" ? { otherMacsUnknown: true } : {}),
      },
      ...(a.hasUnknownNetworks ? { hasUnknownFeasibleProfile: true } : {}),
    };
  }
  return { profileId: null, through: { kind: "none" }, passedOver: pathPassed, defaultPassedOver: "not_admitted" };
}

function outcomeFromTryResult(
  t: NonNullable<TryEntryResult>,
  through: SingleThrough,
  dependsEntry: string,
  pathPassed: PassedOver[],
): PathChoice {
  if ("profile" in t) return { profileId: t.profile, through, passedOver: pathPassed };
  if ("unknown" in t) return { profileId: null, through: { kind: "none" }, passedOver: pathPassed, hasUnknownFeasibleProfile: true };
  return {
    profileId: null,
    through: { kind: "none" },
    passedOver: pathPassed,
    dependsOnMac: {
      profile: t.dependsOnMac,
      entry: dependsEntry,
      reason: t.reason,
      ...(t.hasUnknownNetworks && t.reason === "partial_macs" ? { otherMacsUnknown: true } : {}),
    },
    ...(t.hasUnknownNetworks ? { hasUnknownFeasibleProfile: true } : {}),
  };
}

function evalShadowedPath(
  env: ChooserEnv,
  namedClient: ClientDef,
  pathMacs: readonly string[],
  pathAllowUnconf: boolean,
  firstMacEntry: ClientDef | undefined,
): PathChoice {
  const pathPassed: PassedOver[] = [];
  const namedClientName = namedClient.name ?? "";
  const macOwnerName = firstMacEntry?.name ?? "";
  const pathChecker =
    pathMacs.length === 0 && pathAllowUnconf
      ? env.macLessChecker
      : makeCandidateChecker(env, pathMacs, false, pathAllowUnconf);

  if (firstMacEntry) {
    const t = tryProfileCandidate(env.admissions, pathChecker, firstMacEntry, pathPassed);
    if (t) return outcomeFromTryResult(t, { kind: "mac_entry", entry: macOwnerName }, macOwnerName, pathPassed);
  }
  const rangesToWalk = firstMacEntry ? env.byRangeAll.filter((x) => x.index !== env.namedIdx) : env.byRangeAll;
  for (const { index, range } of rangesToWalk) {
    const entry = env.clients[index];
    if (!entry) continue;
    const t = tryProfileCandidate(env.admissions, pathChecker, entry, pathPassed);
    if (!t) continue;
    const dependsEntry = "dependsOnMac" in t && t.reason === "unconfigured_mac" ? namedClientName : macOwnerName || namedClientName;
    return outcomeFromTryResult(t, { kind: "range_entry", entry: entry.name ?? "", range }, dependsEntry, pathPassed);
  }
  return evalShadowedPathDefault(env, pathChecker, pathPassed, namedClientName, macOwnerName);
}

function isOutcomeListUnknown(
  outcomes: readonly PathOutcome[],
  reachHasUnknown: boolean,
  choice: PathChoice,
): boolean {
  return outcomes.length === 0 && (reachHasUnknown || (choice.profileId === null && Boolean(choice.hasUnknownFeasibleProfile)));
}

function buildShadowedRangeSharedMeta(
  env: ChooserEnv,
  macChoice: PathChoice,
  rangeChoice: PathChoice,
  commonPassed: PassedOver[],
  pathPassedOver: { mac: PassedOver[]; range: PassedOver[] } | undefined,
) {
  const rangeReach = collectRangeReachableProfiles(env);
  const ownMacReach = resolveOwnMacReachForChoice(env, macChoice);
  const hidden =
    env.compiled.macOwner.size > env.ownedNamedMacs.length
      ? analyzeHiddenConfiguredMacs(env, null, { kind: "none" }, env.namedIdx, commonPassed)
      : null;
  const hasUnknownFeasible =
    Boolean(macChoice.hasUnknownFeasibleProfile) ||
    Boolean(rangeChoice.hasUnknownFeasibleProfile) ||
    rangeReach.hasUnknown ||
    ownMacReach.hasUnknown ||
    Boolean(hidden?.hasUnknown);
  const extraOverrides = hidden ? filterRedundantRangeOverrides(hidden.possibleMacOverrides, rangeReach.outcomes) : [];
  const rangeOutcomesUnknown = isOutcomeListUnknown(rangeReach.outcomes, rangeReach.hasUnknown, rangeChoice);
  const ownedMacOutcomesUnknown = isOutcomeListUnknown(ownMacReach.outcomes, ownMacReach.hasUnknown, macChoice);
  return {
    hasUnknownFeasible,
    sharedMeta: {
      passedOver: hidden ? hidden.annotatedPassedOver : commonPassed,
      ...(pathPassedOver ? { pathPassedOver } : {}),
      ownedMacOutcomes: ownMacReach.outcomes,
      ...(ownedMacOutcomesUnknown ? { ownedMacOutcomesUnknown: true } : {}),
      rangeOutcomes: rangeReach.outcomes,
      ...(rangeOutcomesUnknown ? { rangeOutcomesUnknown: true } : {}),
      ...(extraOverrides.length > 0 ? { possibleMacOverride: extraOverrides[0], possibleMacOverrides: extraOverrides } : {}),
      feasibleProfiles: mergeFeasible(ownMacReach.profiles, rangeReach.profiles, hidden?.allConfiguredMacProfiles),
      ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
    },
  };
}

function buildShadowedDependsChoice(
  namedClient: ClientDef,
  macChoice: PathChoice,
  rangeChoice: PathChoice,
  sharedMeta: ReturnType<typeof buildShadowedRangeSharedMeta>["sharedMeta"],
  macUnknown: boolean,
  altUnknown: boolean,
): ProfileChoice {
  const rangeEntryName = rangeChoice.through.kind === "range_entry" ? rangeChoice.through.entry : "";
  return {
    profileId: null,
    through: { kind: "none" },
    ...sharedMeta,
    dependsOnMac: {
      profile: macChoice.profileId ?? "",
      entry: namedClient.name ?? "",
      reason: "mac_or_shadowed_range",
      altProfile: rangeChoice.profileId,
      altEntry: rangeEntryName,
      ...(macUnknown ? { macUnknown: true } : {}),
      ...(altUnknown ? { altUnknown: true } : {}),
    },
  };
}

function chooseShadowedRangePath(env: ChooserEnv, namedClient: ClientDef): ProfileChoice {
  const macChoice = evalShadowedPath(env, namedClient, env.ownedNamedMacs, false, namedClient);
  const rangeChoice = evalShadowedPath(env, namedClient, [], true, undefined);
  const commonPassed = macChoice.passedOver.filter((x) => rangeChoice.passedOver.some((y) => samePassedOver(x, y)));
  const pathPassedOver = samePassedList(macChoice.passedOver, rangeChoice.passedOver)
    ? undefined
    : { mac: macChoice.passedOver, range: rangeChoice.passedOver };
  const { hasUnknownFeasible, sharedMeta } = buildShadowedRangeSharedMeta(env, macChoice, rangeChoice, commonPassed, pathPassedOver);

  if (macChoice.dependsOnMac) return { ...macChoice, ...sharedMeta };
  if (rangeChoice.dependsOnMac) return { ...rangeChoice, ...sharedMeta };
  const macUnknown = macChoice.profileId === null && Boolean(macChoice.hasUnknownFeasibleProfile);
  const altUnknown = rangeChoice.profileId === null && Boolean(rangeChoice.hasUnknownFeasibleProfile);
  if (macChoice.profileId !== rangeChoice.profileId || macUnknown || altUnknown) {
    return buildShadowedDependsChoice(namedClient, macChoice, rangeChoice, sharedMeta, macUnknown, altUnknown);
  }
  const combinedThrough: ProfileChoice["through"] = sameSingleThrough(macChoice.through, rangeChoice.through)
    ? rangeChoice.through
    : { kind: "mac_or_shadowed_range_entry", macThrough: macChoice.through, rangeThrough: rangeChoice.through };
  return finishChoice(env, {
    ...rangeChoice,
    through: combinedThrough,
    passedOver: commonPassed,
    ...(pathPassedOver ? { pathPassedOver } : {}),
    ...(hasUnknownFeasible ? { hasUnknownFeasibleProfile: true } : {}),
  });
}

function resolveDependsEntryName(
  macOrRangeAmbiguous: boolean,
  named: ClientDef | undefined,
  macEntry: ClientDef | undefined,
  hasClientName: boolean,
  device: string | null | undefined,
): string {
  const explicit = macOrRangeAmbiguous ? named?.name : macEntry?.name;
  if (explicit) return explicit;
  return hasClientName ? (device ?? "") : "";
}

function namedCoversParsedIp(
  loggedMac: string | null,
  named: ClientDef | undefined,
  namedIdx: number,
  compiled: CompiledClients,
  parsedIp: ParsedIp | null,
  byRangeAll: readonly RangeMatch[],
): boolean {
  if (loggedMac !== null || named === undefined || parsedIp === null) return false;
  if (byRangeAll.some((x) => x.index === namedIdx)) return true;
  const namedRanges = compiled.membersByName.get(named.name ?? "")?.ranges ?? [];
  return namedRanges.some((r) => rangeContains(r, parsedIp));
}

function resolveSourceIdentity(
  device: string | null | undefined,
  clients: readonly ClientDef[],
  compiled: CompiledClients,
  parsedIp: ParsedIp | null,
  byRangeAll: readonly RangeMatch[],
) {
  const loggedMac = device ? normalizeMacKey(device) : null;
  const namedIdx = device && !loggedMac ? clients.findIndex((c) => c.name === device) : -1;
  const named = namedIdx >= 0 ? clients[namedIdx] : undefined;
  const ownedNamedMacs = collectOwnedNamedMacs(named, namedIdx, compiled.macOwner);
  const namedCoversIp = namedCoversParsedIp(loggedMac, named, namedIdx, compiled, parsedIp, byRangeAll);
  const winningRange = byRangeAll[0];
  const hasOwnedMacs = loggedMac === null && named !== undefined && ownedNamedMacs.length > 0;
  const macOrRangeAmbiguous = hasOwnedMacs && winningRange?.index === namedIdx;
  const macOrShadowedRange = hasOwnedMacs && namedCoversIp && winningRange?.index !== namedIdx;
  const macIdx = resolveMacIdx(loggedMac, named, namedIdx, ownedNamedMacs, namedCoversIp, compiled.macOwner);
  const macEntry = macIdx !== undefined ? clients[macIdx] : undefined;
  const isLoggedIp = Boolean(device) && loggedMac === null && named === undefined && parseIpExact(device ?? "") !== null;
  const hasClientName = Boolean(device) && loggedMac === null && !isLoggedIp;
  const historicalClientName =
    hasClientName && (named === undefined || (ownedNamedMacs.length === 0 && winningRange?.index !== namedIdx));
  return {
    loggedMac,
    namedIdx,
    named,
    ownedNamedMacs,
    macOrRangeAmbiguous,
    macOrShadowedRange,
    macIdx,
    macEntry,
    hasClientName,
    historicalClientName,
  };
}

function createChooserEnv(
  source: { device: string | null | undefined; address: string },
  clients: readonly ClientDef[],
  profiles: readonly ProfileDef[],
  defaultProfile: string | null | undefined,
  networks?: readonly NetworkDef[],
): ChooserEnv {
  const compiled = compileClients(clients);
  const admissions = new CompiledAdmissions(compiled, { profiles, networks });
  const parsedIp = parseIp(source.address);
  const byRangeAll = parsedIp ? rangeMatchesForIp(compiled, parsedIp) : [];
  const id = resolveSourceIdentity(source.device, clients, compiled, parsedIp, byRangeAll);
  const allowUnconfiguredMac = id.hasClientName && id.macIdx === undefined;
  const candidateMacs = resolveCandidateMacs(id.loggedMac, id.macIdx, id.macOrRangeAmbiguous, id.ownedNamedMacs);
  const dependsEntryName = resolveDependsEntryName(
    id.macOrRangeAmbiguous,
    id.named,
    id.macEntry,
    id.hasClientName,
    source.device,
  );

  const env: ChooserEnv = {
    clients,
    compiled,
    admissions,
    defaultProfile,
    parsedIp,
    byRangeAll,
    loggedMac: id.loggedMac,
    namedIdx: id.namedIdx,
    named: id.named,
    ownedNamedMacs: id.ownedNamedMacs,
    macOrRangeAmbiguous: id.macOrRangeAmbiguous,
    macOrShadowedRange: id.macOrShadowedRange,
    macIdx: id.macIdx,
    macEntry: id.macEntry,
    hasClientName: id.hasClientName,
    historicalClientName: id.historicalClientName,
    allowUnconfiguredMac,
    candidateMacs,
    dependsEntryName,
    ipAdmittedByRule: new Map(),
    v4PieceHit: new Map(),
    v6PieceHit: new Map(),
    mainChecker: () => ({ status: "denied" }),
    macLessChecker: () => ({ status: "denied" }),
    cachedFallthroughTable: null,
  };
  env.mainChecker = makeCandidateChecker(env, candidateMacs, id.macOrRangeAmbiguous, allowUnconfiguredMac);
  env.macLessChecker = makeCandidateChecker(env, [], false, true);
  return env;
}

function chooseDefaultChoice(env: ChooserEnv, passedOver: PassedOver[]): ProfileChoice {
  if (!env.defaultProfile) return finishChoice(env, { profileId: null, through: { kind: "none" }, passedOver });
  if (env.admissions.isMissing(env.defaultProfile)) {
    return finishChoice(env, { profileId: null, through: { kind: "none" }, passedOver, defaultPassedOver: "profile_missing" });
  }
  const a = env.mainChecker(env.defaultProfile);
  if (a.status === "admitted") return finishChoice(env, { profileId: env.defaultProfile, through: { kind: "default" }, passedOver });
  if (a.status === "unknown") {
    return finishChoice(env, { profileId: null, through: { kind: "none" }, passedOver, hasUnknownFeasibleProfile: true });
  }
  if (a.status === "depends_on_mac") {
    return finishChoice(env, {
      profileId: null,
      through: { kind: "none" },
      passedOver,
      dependsOnMac: {
        profile: env.defaultProfile,
        entry: env.dependsEntryName,
        reason: a.reason,
        ...(a.hasUnknownNetworks && a.reason === "partial_macs" ? { otherMacsUnknown: true } : {}),
      },
      ...(a.hasUnknownNetworks ? { hasUnknownFeasibleProfile: true } : {}),
    });
  }
  return finishChoice(env, { profileId: null, through: { kind: "none" }, passedOver, defaultPassedOver: "not_admitted" });
}

function chooseRangeCandidate(env: ChooserEnv, passedOver: PassedOver[]): ProfileChoice | null {
  const byRange = env.macIdx !== undefined ? env.byRangeAll.filter((x) => x.index !== env.macIdx) : env.byRangeAll;
  for (const { index, range } of byRange) {
    const entry = env.clients[index];
    if (!entry) continue;
    const t = tryProfileCandidate(env.admissions, env.mainChecker, entry, passedOver);
    if (!t) continue;
    const through: SingleThrough =
      env.macOrRangeAmbiguous && index === env.namedIdx
        ? { kind: "mac_or_range_entry", entry: entry.name ?? "", range }
        : { kind: "range_entry", entry: entry.name ?? "", range };
    return finishChoice(env, outcomeFromTryResult(t, through, env.dependsEntryName || (entry.name ?? ""), passedOver));
  }
  return null;
}

export function chooseProfile(
  source: { /** The record's `device`: a client entry's name, a MAC, or nothing. */ device: string | null | undefined; /** The record's source address. */ address: string },
  clients: ClientDef[],
  profiles: ProfileDef[],
  defaultProfile: string | null | undefined,
  /** The networks a profile's admitted sources name: they are expanded as core expands them for the edge. */
  networks?: NetworkDef[],
): ProfileChoice {
  const env = createChooserEnv(source, clients, profiles, defaultProfile, networks);
  if (env.macOrShadowedRange && env.named) return chooseShadowedRangePath(env, env.named);

  const passedOver: PassedOver[] = [];
  let macEntryWasPassedOver = false;
  if (env.macEntry) {
    const t = tryProfileCandidate(env.admissions, env.mainChecker, env.macEntry, passedOver);
    if (t) {
      const name = env.macEntry.name ?? "";
      return attachHistoricalRangeFallback(env, outcomeFromTryResult(t, { kind: "mac_entry", entry: name }, name, passedOver), false);
    }
    macEntryWasPassedOver = passedOver.length > 0;
  }

  const rangeChoice = chooseRangeCandidate(env, passedOver);
  if (rangeChoice) return attachHistoricalRangeFallback(env, rangeChoice, macEntryWasPassedOver);
  return attachHistoricalRangeFallback(env, chooseDefaultChoice(env, passedOver), macEntryWasPassedOver);
}
