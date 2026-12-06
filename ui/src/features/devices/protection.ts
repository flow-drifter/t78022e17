import type { ClientDef, NetworkDef, ProfileDef, SeenDevice } from "@/api/types";
import {
  appendDisjointV4Intervals,
  appendDisjointV6Intervals,
  excludeMappedV6,
  inRange,
  normalizeMac,
  parseIp,
  parseRange,
  v4SplitIntervals,
  v4SplitPieces,
  v4UnionSorted,
  v6SplitIntervals,
  v6SplitPieces,
  v6UnionSorted,
  type ParsedIp,
  type ParsedRange,
  type V4Interval,
  type V6Interval,
} from "@/lib/net";
import {
  CompiledAdmissions,
  buildRangePrefixIndex,
  canonicalDeviceIps,
  clientEntryFor,
  compileClients,
  configuredSelection,
  deviceMac,
  evaluateAt,
  getPrefixForest,
  lastIpOf,
  mayCarryUnconfiguredMac,
  namingForCompiled,
  rangeMatchesForIp,
  rangesIntersect,
  type CompiledClients,
  type CompiledProfileAdmission,
  type SelectionContext,
  type SelectionOutcome,
  type UnknownCause,
} from "./selection";

// Which protection a device gets (DESIGN §4; #123 "effective protection"), as core states it
// (API-NEEDS A-4): each seen device's `configured` (the profile a plain request gets by the
// configuration now, and why: its client entry by MAC or by range, the default, or none), and a
// device's own page reads `GET /devices/{key}/protection` for what its records show, with how
// the edge chose each profile (a listener endpoint included). The client the query log last
// attributed the device to is evidence beside it, never the answer. The local matcher stays for
// what core cannot know: which devices an unsaved client entry or pending edit would reach or
// drop, following edge/core's MAC, longest-prefix, first-owner tie, admission and fallthrough rules.

export {
  CompiledAdmissions,
  canonicalDeviceIps,
  clientEntryFor,
  compileClients,
  configuredSelection,
  deviceMac,
  evaluateAt,
  inRange,
  lastIpOf,
  mayCarryUnconfiguredMac,
  namingForCompiled,
  parseIp,
  parseRange,
  rangeMatchesForIp,
  rangesIntersect,
  type CompiledClients,
  type SelectionContext,
  type SelectionOutcome,
  type UnknownCause,
};

export type ProfileSource = "client" | "default" | "none";

export interface Protection {
  /** The client entry that gives the profile (or names the device when no entry supplies a profile), if any. */
  entry: ClientDef | null;
  /** How the entry was found. */
  matchedBy: "mac" | "source_range" | null;
  /** The profile the client list and the default give; null when queries are refused. */
  profileId: string | null;
  profile: ProfileDef | null;
  source: ProfileSource;
  /** The client the query log last attributed the device's queries to (evidence, not configuration). */
  loggedClient: string | null;
  /** Whether that agrees with `entry`. False after an edit the device's queries have not met yet, or when core matched differently. */
  agrees: boolean;
}

type DeviceLike = Pick<SeenDevice, "key" | "mac" | "addresses" | "client">;
export type Configured = SeenDevice["configured"];

function protectionOfMaps(
  c: Configured,
  loggedClient: string | null,
  clientByName: ReadonlyMap<string, ClientDef>,
  profileById: ReadonlyMap<string, ProfileDef>,
  namingEntry?: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null,
): Protection {
  const byEntry = c.reason === "client_mac" || c.reason === "client_range";
  const configuredEntry = c.client ? (clientByName.get(c.client) ?? null) : null;
  const entry = configuredEntry ?? namingEntry?.entry ?? null;
  const matchedBy = c.reason === "client_mac" ? "mac" : c.reason === "client_range" ? "source_range" : (namingEntry?.matchedBy ?? null);
  const profileId = c.profile ?? null;
  return {
    entry,
    matchedBy,
    profileId,
    profile: profileId ? (profileById.get(profileId) ?? null) : null,
    source: byEntry ? "client" : c.reason === "default" ? "default" : "none",
    loggedClient,
    agrees: loggedClient === (entry?.name ?? null),
  };
}

/**
 * Core's answer (`configured`) as a protection, with the client entry and the profile it names.
 * Because core sets `configured.client` to null on `default` and `none`, `namingEntry` supplies
 * the names-only client entry when one exists so the UI can distinguish a named-only device from
 * an unnamed one.
 */
export function protectionOf(
  c: Configured,
  loggedClient: string | null,
  clients: ClientDef[],
  profiles: ProfileDef[],
  namingEntry?: { entry: ClientDef; matchedBy: "mac" | "source_range" } | null,
): Protection {
  const clientByName = new Map(clients.map((x) => [x.name ?? "", x]));
  const profileById = new Map(profiles.map((p) => [p.id ?? "", p]));
  return protectionOfMaps(c, loggedClient, clientByName, profileById, namingEntry);
}

function protectionForCompiled(
  device: DeviceLike & { configured?: Configured },
  compiled: CompiledClients,
  clientByName: ReadonlyMap<string, ClientDef>,
  profileById: ReadonlyMap<string, ProfileDef>,
  getAdmissions: () => CompiledAdmissions,
  defaultProfile: string | null | undefined,
): Protection {
  if (device.configured) {
    const naming = device.configured.client ? null : namingForCompiled(device, compiled);
    return protectionOfMaps(device.configured, device.client ?? null, clientByName, profileById, naming);
  }
  const out = evaluateAt(compiled, getAdmissions(), deviceMac(device), lastIpOf(device), defaultProfile ?? null);
  const effectiveEntry = out.profileClient ?? out.naming;
  const loggedClient = device.client ?? null;
  const source: ProfileSource = out.source === "client" ? "client" : out.source === "default" ? "default" : "none";
  return {
    entry: effectiveEntry?.entry ?? null,
    matchedBy: effectiveEntry?.matchedBy ?? null,
    profileId: out.profileId,
    profile: out.profileId ? (profileById.get(out.profileId) ?? null) : null,
    source,
    loggedClient,
    agrees: loggedClient === (effectiveEntry?.entry.name ?? null),
  };
}

/**
 * Computes protection for an entire list of seen devices, compiling client ranges and admission
 * rules once per list and evaluating each row once rather than per table cell.
 */
export function protectionMapFor(
  devices: readonly (DeviceLike & { configured?: Configured })[],
  clients: readonly ClientDef[],
  profiles: readonly ProfileDef[],
  defaultProfile: string | null | undefined,
  networks?: readonly NetworkDef[],
): Map<string, Protection> {
  const compiled = compileClients(clients);
  const clientByName = new Map(clients.map((x) => [x.name ?? "", x]));
  const profileById = new Map(profiles.map((p) => [p.id ?? "", p]));
  let admissions: CompiledAdmissions | null = null;
  const getAdmissions = () => {
    admissions ??= new CompiledAdmissions(compiled, {
      profiles: profiles.length > 0 ? profiles : undefined,
      networks,
      assumeAdmittedWithoutProfiles: profiles.length === 0,
    });
    return admissions;
  };
  const map = new Map<string, Protection>();
  for (const device of devices) {
    map.set(device.key, protectionForCompiled(device, compiled, clientByName, profileById, getAdmissions, defaultProfile));
  }
  return map;
}

/** A device's protection: core's `configured` when the device carries it, else worked out by edge/core selection rules at `last_ip`. */
export function protectionFor(
  device: DeviceLike & { configured?: Configured },
  clients: ClientDef[],
  profiles: ProfileDef[],
  defaultProfile: string | null | undefined,
  networks?: readonly NetworkDef[],
): Protection {
  const compiled = compileClients(clients);
  const clientByName = new Map(clients.map((x) => [x.name ?? "", x]));
  const profileById = new Map(profiles.map((p) => [p.id ?? "", p]));
  let admissions: CompiledAdmissions | null = null;
  const getAdmissions = () => {
    admissions ??= new CompiledAdmissions(compiled, {
      profiles: profiles.length > 0 ? profiles : undefined,
      networks,
      assumeAdmittedWithoutProfiles: profiles.length === 0,
    });
    return admissions;
  };
  return protectionForCompiled(device, compiled, clientByName, profileById, getAdmissions, defaultProfile);
}

export function devicesOf(entry: Pick<ClientDef, "name" | "macs" | "source_ips">, devices: SeenDevice[], clients: ClientDef[]): SeenDevice[] {
  const compiled = compileClients(clients);
  return devices.filter((d) => namingForCompiled(d, compiled)?.entry.name === entry.name);
}

/** The seen devices that get a profile through a client entry or as the default, as core says (`configured`). */
export function devicesUsingProfile<T extends { configured?: SeenDevice["configured"] | null }>(profileId: string, devices: T[]): T[] {
  return devices.filter((d) => d.configured?.profile === profileId);
}

/** Places `draft` in its intended list position: in place of `saved`, or appended when creating a new client. */
export function clientsWithDraft(
  clients: readonly ClientDef[],
  draft: ClientDef,
  saved?: ClientDef,
): { list: ClientDef[]; draftIndex: number } {
  if (saved !== undefined) {
    const idx = clients.findIndex((c) => c.name === saved.name);
    if (idx !== -1) {
      const list = clients.slice();
      list[idx] = draft;
      return { list, draftIndex: idx };
    }
    if (typeof saved.position === "number") {
      const at = Math.max(0, Math.min(saved.position, clients.length));
      const list = clients.slice();
      list.splice(at, 0, draft);
      return { list, draftIndex: at };
    }
  }
  return { list: [...clients, draft], draftIndex: clients.length };
}

export type ShadowReason = "mac" | "more_specific_range" | "earlier";

export interface AddressOutcome {
  /** Canonical IP string, or null when the device has no observed IP address. */
  address: string | null;
  matchedBy: "mac" | "source_range";
  outcome: SelectionOutcome;
  before: SelectionOutcome | null;
}

export interface DraftNamedDevice {
  device: SeenDevice;
  /** Per-address outcomes in deterministic canonical IP order (IPv4 ascending, then IPv6 ascending). */
  addresses: AddressOutcome[];
}

export interface DraftProfileOnlySlot {
  address: string | null;
  namedBy: ClientDef;
  outcome: SelectionOutcome;
  before: SelectionOutcome | null;
}

export interface DraftProfileOnlyDevice {
  device: SeenDevice;
  addresses: DraftProfileOnlySlot[];
}

export interface DraftLostSlot {
  address: string | null;
  leftNaming: boolean;
  leftProfile: boolean;
  before: SelectionOutcome;
  after: SelectionOutcome;
}

export interface DraftLostDevice {
  device: SeenDevice;
  addresses: DraftLostSlot[];
}

export interface DraftShadowedSlot {
  address: string | null;
  winner: ClientDef;
  reason: ShadowReason;
  outcome: SelectionOutcome;
}

export interface DraftShadowedDevice {
  device: SeenDevice;
  addresses: DraftShadowedSlot[];
}

export interface DraftIndirectSlot {
  address: string | null;
  before: SelectionOutcome;
  after: SelectionOutcome;
}

export interface DraftIndirectDevice {
  device: SeenDevice;
  addresses: DraftIndirectSlot[];
}

export interface DraftUnknownSlot {
  address: string | null;
  outcome: SelectionOutcome;
  /** True when the entry claims a formerly unconfigured MAC that may name this range-named device. */
  namingUncertainByMac?: boolean;
  /** True when both MAC and range paths are guaranteed to give the same profile through this draft entry itself. */
  alwaysProfiledByDraft?: boolean;
}

export interface DraftUnknownDevice {
  device: SeenDevice;
  addresses: DraftUnknownSlot[];
}

export type ProfileStatus =
  | { kind: "none" }
  | { kind: "admitted_all" }
  | { kind: "conditional" }
  | { kind: "denies_all" }
  | { kind: "missing" }
  | { kind: "unknown"; cause: UnknownCause };

export interface PossibleRangeFallthrough {
  /** Other profiled client entries whose owned source ranges can catch fallthrough from this names-only entry. */
  clients: string[];
  /** True when admission of one or more of those range clients is not known yet. */
  hasUnknown: boolean;
}

export interface ClientDraftImpact {
  draftIndex: number;
  /** Seen devices the draft names on one or more addresses (wins naming by MAC or most specific range). */
  named: DraftNamedDevice[];
  /** Seen devices named by another entry with no usable profile, where the draft supplies (or may supply) its profile via fallthrough. */
  profileOnly: DraftProfileOnlyDevice[];
  /** When editing an existing entry: seen devices/addresses that were named or profiled by `saved` and leave it after the edit. */
  lost: DraftLostDevice[];
  /** Seen devices/addresses whose effective protection changes indirectly (e.g. through a profile's client-referenced `admitted_sources`). */
  indirect: DraftIndirectDevice[];
  /** Seen devices/addresses matching the draft's valid MACs or ranges definitively beaten by another entry for both naming and profile. */
  shadowed: DraftShadowedDevice[];
  /** Seen devices/addresses matching the draft where an earlier entry's unread profiles/networks blocked a definite result. */
  unknown: DraftUnknownDevice[];
  /** Number of valid MACs and complete, valid source ranges on the draft. */
  validMatchers: number;
  /** Number of MACs and canonical prefixes actually owned by `draft` in the compiled list (0 when all are owned earlier). */
  ownedMatchers: number;
  /** True when `draft` has valid matchers, yet earlier entries permanently own every MAC and canonical prefix it lists. */
  permanentlyShadowed: boolean;
  /** Number of MACs and canonical prefixes owned by `saved` prior to this edit (0 when previously permanently shadowed). */
  savedOwnedMatchers: number;
  /** Known admission status of `draft.profile` itself (e.g. `denies_all` for empty `admitted_sources: []`, or `unknown` when unread). */
  draftProfileStatus: ProfileStatus;
  /** Known admission status of `saved?.profile` against the pre-edit configuration. */
  savedProfileStatus: ProfileStatus;
  /** Known status of `defaultProfile` after this edit (distinguishing `none`, `denies_all`, `missing`, and `unknown`). */
  defaultProfileStatus: ProfileStatus;
  /** Known status of `defaultProfile` against the saved, before-edit client list (for previous-assignment copy). */
  savedDefaultProfileStatus: ProfileStatus;
  /** When `draft` is names-only, other profiled range clients that future matches of `draft` can still fall through to. */
  possibleRangeFallthrough: PossibleRangeFallthrough;
  /** When `saved` was names-only, other profiled range clients that future matches of `saved` could fall through to. */
  savedPossibleRangeFallthrough: PossibleRangeFallthrough;
}

interface ForestNodeLike<T> {
  id: number;
  range: { index: number; net: ParsedRange };
  interval: T;
  parent: number;
  children: number[];
}

interface FamilyIntervalOps<T> {
  split(rem: readonly T[], sub: readonly T[]): { intersected: boolean; admitted: T[]; remaining: T[] };
  splitRule(rem: readonly T[], rule: CompiledProfileAdmission): { intersected: boolean; admitted: T[]; remaining: T[] };
  union(a: readonly T[], b: readonly T[]): T[];
  appendDisjoint(out: T[], src: readonly T[]): void;
  nativeOf(interval: T): T[];
}

const V4_OPS: FamilyIntervalOps<V4Interval> = {
  split: v4SplitIntervals,
  splitRule: (rem, rule) => v4SplitPieces(rem, rule.v4Pieces),
  union: v4UnionSorted,
  appendDisjoint: appendDisjointV4Intervals,
  nativeOf: (interval) => [interval],
};

const V6_OPS: FamilyIntervalOps<V6Interval> = {
  split: v6SplitIntervals,
  splitRule: (rem, rule) => v6SplitPieces(rem, rule.v6Pieces),
  union: v6UnionSorted,
  appendDisjoint: appendDisjointV6Intervals,
  nativeOf: (interval) => excludeMappedV6([interval]),
};

function findPossibleRangeFallthrough(
  compiled: CompiledClients,
  admissions: CompiledAdmissions,
  entryIndex: number,
  entry: ClientDef | undefined,
): PossibleRangeFallthrough {
  if (entryIndex < 0 || !entry || entry.profile) return { clients: [], hasUnknown: false };
  const entryOwnedMacSet = new Set<string>();
  for (const [m, owner] of compiled.macOwner) {
    if (owner === entryIndex) entryOwnedMacSet.add(m);
  }
  const entryOwnedRanges = compiled.ownedRangesByClient.get(entryIndex) ?? [];
  if (entryOwnedMacSet.size === 0 && entryOwnedRanges.length === 0) {
    return { clients: [], hasUnknown: false };
  }

  const combineStatus = (
    cur: "possible" | "unknown" | "no",
    nextStatus: "possible" | "unknown" | "no",
  ): "possible" | "unknown" | "no" => {
    if (nextStatus === "possible" || cur === "possible") return "possible";
    if (nextStatus === "unknown" || cur === "unknown") return "unknown";
    return "no";
  };
  const statusByClient = new Map<number, "possible" | "unknown">();
  const record = (idx: number, next: "possible" | "unknown" | "no") => {
    if (next === "no") return;
    const prev = statusByClient.get(idx) ?? "no";
    const merged = combineStatus(prev, next);
    if (merged !== "no") statusByClient.set(idx, merged);
  };

  // Deduplicate `entry`'s owned MACs by the set of non-universal range-client profiles whose
  // `admitted_sources` directly list each MAC. Profiles that admit *every* owned MAC behave like
  // unconditional base consumers for this draft and consume their subtrees in the base pass.
  let totalMacSignatures = 0;
  let hasEmptySignature = false;
  const universalMacProfiles = new Set<string>();
  const distinctNonEmptyMacSignatures: Set<string>[] = [];
  if (entryOwnedMacSet.size > 0) {
    if (!admissions.hasProfiles()) {
      totalMacSignatures = 1;
      hasEmptySignature = true;
    } else {
      const rangeProfileIds = new Set<string>();
      for (const [otherIdx] of compiled.ownedRangesByClient) {
        if (otherIdx === entryIndex) continue;
        const pid = compiled.clients[otherIdx]?.profile;
        if (pid) rangeProfileIds.add(pid);
      }
      const sortedRangeProfileIds = [...rangeProfileIds].sort();
      const macToProfiles = new Map<string, string[]>();
      for (const pid of sortedRangeProfileIds) {
        const rule = admissions.getRuleInfo(pid);
        if (!rule || rule.kind !== "rules" || rule.macs.size === 0) continue;
        if (rule.macs.size >= entryOwnedMacSet.size) {
          let allHit = true;
          for (const m of entryOwnedMacSet) {
            if (!rule.macs.has(m)) {
              allHit = false;
              break;
            }
          }
          if (allHit) {
            universalMacProfiles.add(pid);
            continue;
          }
        }
        if (rule.macs.size <= entryOwnedMacSet.size) {
          for (const m of rule.macs) {
            if (!entryOwnedMacSet.has(m)) continue;
            const list = macToProfiles.get(m);
            if (list) list.push(pid);
            else macToProfiles.set(m, [pid]);
          }
        } else {
          for (const m of entryOwnedMacSet) {
            if (!rule.macs.has(m)) continue;
            const list = macToProfiles.get(m);
            if (list) list.push(pid);
            else macToProfiles.set(m, [pid]);
          }
        }
      }
      hasEmptySignature = macToProfiles.size < entryOwnedMacSet.size;
      const seenKeys = new Set<string>();
      for (const list of macToProfiles.values()) {
        const key = list.join("\0");
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          distinctNonEmptyMacSignatures.push(new Set(list));
        }
      }
      // Order signatures to resolve both ends early: smallest active set first (maximizes ancestor
      // availability for base-reachable nodes), then descending size (resolves active profiles fastest).
      if (distinctNonEmptyMacSignatures.length > 2) {
        let minIdx = 0;
        let minSize = distinctNonEmptyMacSignatures[0]?.size ?? 0;
        for (let i = 1; i < distinctNonEmptyMacSignatures.length; i++) {
          const sz = distinctNonEmptyMacSignatures[i]?.size ?? 0;
          if (sz < minSize) {
            minSize = sz;
            minIdx = i;
          }
        }
        const [smallest] = distinctNonEmptyMacSignatures.splice(minIdx, 1);
        distinctNonEmptyMacSignatures.sort((a, b) => b.size - a.size);
        if (smallest) distinctNonEmptyMacSignatures.unshift(smallest);
      }
      totalMacSignatures = (hasEmptySignature ? 1 : 0) + distinctNonEmptyMacSignatures.length;
    }
  }

  const unconfMacCoverageCache = new Map<string, boolean>();
  const hasUncoveredUnconfMac = (prevProfileIds: readonly string[], curProfileId: string, curRule: CompiledProfileAdmission): boolean => {
    const key = `${prevProfileIds.join("\0")}\x01${curProfileId}`;
    const cached = unconfMacCoverageCache.get(key);
    if (cached !== undefined) return cached;
    const prevSets = prevProfileIds
      .map((pid) => admissions.getRuleInfo(pid))
      .filter((r): r is CompiledProfileAdmission => r !== null)
      .map((r) => admissions.getUnconfiguredMacs(r));
    let uncovered = false;
    for (const um of admissions.getUnconfiguredMacs(curRule)) {
      if (prevSets.every((s) => !s.has(um))) {
        uncovered = true;
        break;
      }
    }
    unconfMacCoverageCache.set(key, uncovered);
    return uncovered;
  };

  const analyzeFamily = <T,>(
    nodes: readonly ForestNodeLike<T>[],
    ownNodeIds: readonly number[],
    ops: FamilyIntervalOps<T>,
  ) => {
    if (nodes.length === 0) return;

    // 1) Owned MACs on `entry`: a query carrying an owned MAC can arrive from any IP and walks
    //    owned ranges in exact edge order (most specific prefix first; canonical prefixes are owned
    //    solely by their first client in list order). Compute the base IP-only bottom-up pass once
    //    in `O(R log R)`, then apply incremental updates only to nodes (and ancestors) matched by
    //    each distinct MAC-profile signature.
    if (totalMacSignatures > 0) {
      const baseAvail: T[][] = Array.from({ length: nodes.length }, () => []);
      const baseConsumed: T[][] = Array.from({ length: nodes.length }, () => []);
      const baseUnconsumed: T[][] = Array.from({ length: nodes.length }, () => []);
      const baseStatus: ("possible" | "unknown" | "no")[] = Array.from({ length: nodes.length }, () => "no");

      // `nodes` is in DFS preorder (`parent < child`), so reverse order is an exact post-order.
      for (let i = nodes.length - 1; i >= 0; i--) {
        const u = nodes[i];
        if (!u) continue;
        const uNative = ops.nativeOf(u.interval);
        if (uNative.length === 0) {
          baseAvail[i] = [];
          baseConsumed[i] = [];
          baseUnconsumed[i] = [];
          continue;
        }
        // Children are already sorted by `lo` and pairwise disjoint: append in O(total length)
        // without quadratic re-copying of `descConsumed`.
        const descConsumed: T[] = [];
        for (const childId of u.children) {
          const cc = baseConsumed[childId];
          if (cc && cc.length > 0) ops.appendDisjoint(descConsumed, cc);
        }
        const avail = descConsumed.length > 0 ? ops.split(uNative, descConsumed).remaining : uNative;
        baseAvail[i] = avail;
        if (avail.length === 0) {
          baseConsumed[i] = uNative;
          baseUnconsumed[i] = [];
          continue;
        }
        const other = compiled.clients[u.range.index];
        if (u.range.index === entryIndex || !other?.profile) {
          baseConsumed[i] = descConsumed;
          baseUnconsumed[i] = avail;
          continue;
        }
        if (!admissions.hasProfiles()) {
          baseStatus[i] = "unknown";
          baseConsumed[i] = descConsumed;
          baseUnconsumed[i] = avail;
          continue;
        }
        const rule = admissions.getRuleInfo(other.profile);
        if (rule === null || rule.kind === "none") {
          baseConsumed[i] = descConsumed;
          baseUnconsumed[i] = avail;
          continue;
        }
        if (rule.kind === "all" || universalMacProfiles.has(other.profile)) {
          baseStatus[i] = "possible";
          baseConsumed[i] = uNative;
          baseUnconsumed[i] = [];
          continue;
        }
        const sp = ops.splitRule(avail, rule);
        if (sp.intersected) {
          baseStatus[i] = "possible";
          baseConsumed[i] = sp.remaining.length === 0 ? uNative : ops.union(descConsumed, sp.admitted);
          baseUnconsumed[i] = sp.remaining;
        } else {
          baseStatus[i] = rule.hasUnknownNetworks ? "unknown" : "no";
          baseConsumed[i] = descConsumed;
          baseUnconsumed[i] = avail;
        }
      }

      // If at least one owned MAC matches zero non-universal MAC profiles, every base-reachable node
      // is immediately confirmed reachable under that empty signature.
      if (hasEmptySignature) {
        for (let i = 0; i < nodes.length; i++) {
          const st = baseStatus[i] ?? "no";
          const u = nodes[i];
          if (u && st !== "no") record(u.range.index, st);
        }
      }

      const markedCount = new Int32Array(nodes.length);
      if (distinctNonEmptyMacSignatures.length > 0) {
        const nodesByProfile = new Map<string, number[]>();
        const unresolvedBaseNodes = new Set<number>();
        for (let i = 0; i < nodes.length; i++) {
          const u = nodes[i];
          if (!u) continue;
          if (!hasEmptySignature && baseStatus[i] !== "no" && statusByClient.get(u.range.index) !== "possible") {
            unresolvedBaseNodes.add(i);
          }
          if (u.range.index === entryIndex) continue;
          const pid = compiled.clients[u.range.index]?.profile;
          if (!pid) continue;
          const list = nodesByProfile.get(pid);
          if (list) list.push(i);
          else nodesByProfile.set(pid, [i]);
        }
        // Track profiles that still own at least one node whose client is not yet `"possible"`,
        // plus unique parent IDs for leaf-only profiles so resolved leaf groups can skip in O(1).
        const unresolvedProfileNodes = new Map<string, number[]>();
        const leafParentsByProfile = new Map<string, number[]>();
        for (const [pid, ids] of nodesByProfile) {
          let allLeaves = true;
          const parentSet = new Set<number>();
          const unresolved: number[] = [];
          for (const id of ids) {
            const u = nodes[id];
            if (!u) continue;
            if (statusByClient.get(u.range.index) !== "possible") unresolved.push(id);
            if (u.children.length > 0) allLeaves = false;
            else if (u.parent >= 0) parentSet.add(u.parent);
          }
          if (unresolved.length > 0) unresolvedProfileNodes.set(pid, unresolved);
          if (allLeaves) leafParentsByProfile.set(pid, [...parentSet]);
        }
        const recordAndPrune = (idx: number, next: "possible" | "unknown" | "no") => {
          record(idx, next);
        };
        const pruneUnresolvedProfile = (pid: string): boolean => {
          const ids = unresolvedProfileNodes.get(pid);
          if (!ids) return false;
          let remaining: number[] | null = null;
          for (const id of ids) {
            const u = nodes[id];
            if (u && statusByClient.get(u.range.index) !== "possible") {
              if (!remaining) remaining = [];
              remaining.push(id);
            }
          }
          if (remaining) {
            unresolvedProfileNodes.set(pid, remaining);
            return true;
          }
          unresolvedProfileNodes.delete(pid);
          return false;
        };

        for (const activeProfiles of distinctNonEmptyMacSignatures) {
          // Prune base nodes whose owning client is already confirmed `"possible"`.
          for (const bId of unresolvedBaseNodes) {
            const bNode = nodes[bId];
            if (!bNode || statusByClient.get(bNode.range.index) === "possible") {
              unresolvedBaseNodes.delete(bId);
            }
          }
          if (unresolvedBaseNodes.size === 0 && unresolvedProfileNodes.size === 0) {
            break;
          }
          // If every base-reachable node's client AND every active profile's clients are already
          // confirmed `"possible"`, this signature cannot change `statusByClient`.
          if (unresolvedBaseNodes.size === 0) {
            let anyUnresolvedActive = false;
            for (const pid of activeProfiles) {
              if (pruneUnresolvedProfile(pid)) anyUnresolvedActive = true;
            }
            if (!anyUnresolvedActive) continue;
          }

          const markedSet = new Set<number>();
          const markedChildren = new Map<number, number[]>();
          for (const pid of activeProfiles) {
            // Skip an already-resolved leaf-only profile in O(1) when every parent of its leaves is
            // already resolved and either consumes all of its range in the base pass or is active here.
            const leafParents = leafParentsByProfile.get(pid);
            if (leafParents && !pruneUnresolvedProfile(pid)) {
              let canSkip = true;
              for (const pId of leafParents) {
                const pNode = nodes[pId];
                if (!pNode || statusByClient.get(pNode.range.index) !== "possible") {
                  canSkip = false;
                  break;
                }
                const pUnconsumed = baseUnconsumed[pId];
                if (pUnconsumed && pUnconsumed.length > 0) {
                  const pProf = pNode.range.index !== entryIndex ? compiled.clients[pNode.range.index]?.profile : null;
                  if (!pProf || (!activeProfiles.has(pProf) && !universalMacProfiles.has(pProf))) {
                    canSkip = false;
                    break;
                  }
                }
              }
              if (canSkip) continue;
            }
            for (const id of nodesByProfile.get(pid) ?? []) {
              let cur = id;
              while (cur >= 0 && !markedSet.has(cur)) {
                markedSet.add(cur);
                const parent = nodes[cur]?.parent ?? -1;
                if (parent >= 0) {
                  const list = markedChildren.get(parent);
                  if (list) list.push(cur);
                  else markedChildren.set(parent, [cur]);
                }
                cur = parent;
              }
            }
          }
          const markedList = [...markedSet].sort((a, b) => b - a);
          const deltaConsumed = new Map<number, T[]>();
          for (const id of markedList) {
            markedCount[id] = (markedCount[id] ?? 0) + 1;
            const u = nodes[id];
            if (!u) continue;
            const isRoot = u.parent < 0;
            const bUnconsumed = baseUnconsumed[id] ?? [];
            const clientResolved = statusByClient.get(u.range.index) === "possible";
            // A node whose client is already confirmed `"possible"` and that cannot add extra
            // consumption above itself (root or `bUnconsumed` empty) needs no further work.
            if (clientResolved && (isRoot || bUnconsumed.length === 0)) continue;
            const other = compiled.clients[u.range.index];
            const isActiveHere =
              u.range.index !== entryIndex &&
              Boolean(other?.profile && (activeProfiles.has(other.profile) || universalMacProfiles.has(other.profile)));
            // An active node whose client is already confirmed `"possible"` unconditionally consumes
            // its entire `bUnconsumed` regardless of child deltas: skip child merges and splits.
            if (clientResolved && isActiveHere) {
              if (!isRoot && bUnconsumed.length > 0) deltaConsumed.set(id, bUnconsumed);
              continue;
            }
            const mc = markedChildren.get(id);
            const extraFromChildren: T[] = [];
            if (mc) {
              if (mc.length > 1) mc.sort((a, b) => a - b);
              for (const childId of mc) {
                const dc = deltaConsumed.get(childId);
                if (dc && dc.length > 0) ops.appendDisjoint(extraFromChildren, dc);
              }
            }
            const bAvail = baseAvail[id] ?? [];
            const avail = extraFromChildren.length > 0 ? ops.split(bAvail, extraFromChildren).remaining : bAvail;
            if (avail.length === 0) {
              if (!isRoot && bUnconsumed.length > 0) deltaConsumed.set(id, bUnconsumed);
              continue;
            }
            if (u.range.index === entryIndex || !other?.profile) {
              if (!isRoot && extraFromChildren.length > 0) deltaConsumed.set(id, extraFromChildren);
              continue;
            }
            if (isActiveHere) {
              recordAndPrune(u.range.index, "possible");
              if (!isRoot && bUnconsumed.length > 0) deltaConsumed.set(id, bUnconsumed);
              continue;
            }
            if (!admissions.hasProfiles()) {
              recordAndPrune(u.range.index, "unknown");
            } else {
              const rule = admissions.getRuleInfo(other.profile);
              if (rule && rule.kind !== "none") {
                if (rule.kind === "all" || universalMacProfiles.has(other.profile)) {
                  recordAndPrune(u.range.index, "possible");
                } else {
                  const sp = ops.splitRule(avail, rule);
                  if (sp.intersected) recordAndPrune(u.range.index, "possible");
                  else if (rule.hasUnknownNetworks) recordAndPrune(u.range.index, "unknown");
                }
              }
            }
            if (!isRoot && extraFromChildren.length > 0 && bUnconsumed.length > 0) {
              const delta = ops.split(extraFromChildren, bUnconsumed).admitted;
              if (delta.length > 0) deltaConsumed.set(id, delta);
            }
          }
        }
      }

      if (!hasEmptySignature) {
        for (let i = 0; i < nodes.length; i++) {
          const st = baseStatus[i] ?? "no";
          const u = nodes[i];
          if (u && st !== "no" && (markedCount[i] ?? 0) < totalMacSignatures) {
            record(u.range.index, st);
          }
        }
      }
    }

    // 2) Owned ranges on `entry`: start with the exact reachable native IPs where each owned range
    //    is the winning (most specific) range — excluding mapped `::ffff:0:0/96` and strictly
    //    more-specific child ranges — then walk strictly enclosing ancestors in exact edge order
    //    (most specific prefix first), subtracting every IP region and unconfigured MAC already
    //    consumed by earlier enclosing admissions.
    for (const ownId of ownNodeIds) {
      const u = nodes[ownId];
      if (!u) continue;
      const uNative = ops.nativeOf(u.interval);
      if (uNative.length === 0) continue;
      const childIntervals: T[] = [];
      for (const childId of u.children) {
        const child = nodes[childId];
        if (child) ops.appendDisjoint(childIntervals, ops.nativeOf(child.interval));
      }
      let rem: T[] = childIntervals.length > 0 ? ops.split(uNative, childIntervals).remaining : uNative;
      if (rem.length === 0) continue;

      const macProfileIds: string[] = [];
      const macProfileSet = new Set<string>();
      let ancId = u.parent;
      while (ancId >= 0 && rem.length > 0) {
        const anc = nodes[ancId];
        if (!anc) break;
        ancId = anc.parent;
        const otherIdx = anc.range.index;
        if (otherIdx === entryIndex) continue;
        const other = compiled.clients[otherIdx];
        if (!other?.profile) continue;
        if (!admissions.hasProfiles()) {
          record(otherIdx, "unknown");
          continue;
        }
        const rule = admissions.getRuleInfo(other.profile);
        if (rule === null || rule.kind === "none") continue;
        if (rule.kind === "all") {
          record(otherIdx, "possible");
          break;
        }
        const sp = ops.splitRule(rem, rule);
        let matchedHere = sp.intersected;
        if (sp.intersected) {
          record(otherIdx, "possible");
        }
        if (admissions.hasUnconfiguredAdmittedMac(rule)) {
          const uncovered =
            macProfileIds.length === 0
              ? true
              : macProfileSet.has(other.profile)
                ? false
                : hasUncoveredUnconfMac(macProfileIds, other.profile, rule);
          if (uncovered) {
            matchedHere = true;
            record(otherIdx, "possible");
          }
          if (!macProfileSet.has(other.profile) && sp.remaining.length > 0) {
            macProfileSet.add(other.profile);
            macProfileIds.push(other.profile);
          }
        }
        if (!matchedHere && rule.hasUnknownNetworks) {
          record(otherIdx, "unknown");
        }
        rem = sp.remaining;
      }
    }
  };

  const forest = getPrefixForest(compiled);
  analyzeFamily(forest.v4Nodes, forest.v4NodesByClient.get(entryIndex) ?? [], V4_OPS);
  analyzeFamily(forest.v6Nodes, forest.v6NodesByClient.get(entryIndex) ?? [], V6_OPS);

  const clients: string[] = [];
  let hasUnknown = false;
  for (let i = 0; i < compiled.clients.length; i++) {
    const st = statusByClient.get(i);
    if (!st) continue;
    const name = compiled.clients[i]?.name;
    if (name) clients.push(name);
    if (st === "unknown") hasUnknown = true;
  }
  return { clients, hasUnknown };
}

function mayChangeAfterUnknown(
  mac: string | null,
  ip: ParsedIp | null,
  allowUnconfiguredMac: boolean,
  saved: ClientDef,
  next: ClientDef | null,
  savedIndex: number,
  nextIndex: number,
  beforeCompiled: CompiledClients,
  beforeAdmissions: CompiledAdmissions,
  afterCompiled: CompiledClients,
  afterAdmissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
): boolean {
  if (ip !== null) {
    const bf = evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile, { skipUnknownExceptIndex: savedIndex, allowUnconfiguredMac });
    const af = evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, { skipUnknownExceptIndex: nextIndex, allowUnconfiguredMac });
    return (
      outcomeChanged(bf, af) ||
      (savedIndex !== -1 && bf.source === "unknown" && bf.unknownClientIndex === savedIndex) ||
      (nextIndex !== -1 && af.source === "unknown" && af.unknownClientIndex === nextIndex)
    );
  }
  const macDefinitelyWins = (compiled: CompiledClients, admissions: CompiledAdmissions): boolean => {
    if (mac === null) return false;
    const idx = compiled.macOwner.get(mac);
    const c = idx !== undefined ? compiled.clients[idx] : undefined;
    return Boolean(c?.profile && admissions.check(c.profile, mac, null).status === "admitted");
  };
  if (macDefinitelyWins(beforeCompiled, beforeAdmissions) && macDefinitelyWins(afterCompiled, afterAdmissions)) {
    return false;
  }
  const beforeRanges = savedIndex >= 0 ? (beforeCompiled.ownedRangesByClient.get(savedIndex) ?? []) : [];
  const afterRanges = nextIndex >= 0 ? (afterCompiled.ownedRangesByClient.get(nextIndex) ?? []) : [];
  const sameRanges =
    beforeRanges.length === afterRanges.length &&
    beforeRanges.every((r, idx) => r.key === afterRanges[idx]?.key);
  if (next !== null && (saved.profile ?? null) === (next.profile ?? null) && sameRanges) return false;
  const beforeCould = Boolean(
    saved.profile && beforeRanges.length > 0 && beforeAdmissions.mayAdmitInRanges(saved.profile, mac, beforeRanges, { allowUnconfiguredMac }).status !== "no",
  );
  const afterCould = Boolean(
    next?.profile && afterRanges.length > 0 && afterAdmissions.mayAdmitInRanges(next.profile, mac, afterRanges, { allowUnconfiguredMac }).status !== "no",
  );
  return beforeCould || afterCould;
}

function countOwnedMatchers(compiled: CompiledClients, index: number): number {
  if (index < 0) return 0;
  let count = 0;
  for (const owner of compiled.macOwner.values()) {
    if (owner === index) count += 1;
  }
  for (const r of compiled.ranges) {
    if (r.index === index) count += 1;
  }
  return count;
}

function summarizeProfileStatus(
  profileId: string | null | undefined,
  admissions: CompiledAdmissions,
  missingCauseIfUndefined?: UnknownCause,
): ProfileStatus {
  if (profileId === undefined) {
    return missingCauseIfUndefined ? { kind: "unknown", cause: missingCauseIfUndefined } : { kind: "none" };
  }
  if (profileId === null || profileId === "") return { kind: "none" };
  if (admissions.isMissing(profileId)) return { kind: "missing" };
  if (admissions.deniesAll(profileId)) return { kind: "denies_all" };
  const probe = admissions.check(profileId, null, null);
  if (probe.status === "admitted") return { kind: "admitted_all" };
  if (admissions.hasUnknownNetworks(profileId)) return { kind: "unknown", cause: "networks" };
  if (probe.status === "unknown") {
    return probe.cause === "address" || probe.cause === "mac"
      ? { kind: "conditional" }
      : { kind: "unknown", cause: probe.cause ?? "profiles" };
  }
  return { kind: "conditional" };
}

interface NewlyOwnedMacProbeResult {
  /** Whether the draft claims at least one formerly unconfigured MAC that could name this range-named device. */
  namingMatch: boolean;
  /** True when the no-MAC path and every newly owned MAC path yield the exact same known effective profile (or all none). */
  sameGuaranteedProfile: boolean;
  /** True when every concrete path gets that guaranteed profile through `draft` itself. */
  alwaysProfiledByDraft: boolean;
  /** Alternative post-edit outcome under a newly owned MAC that differs in effective profile from `afterNoMac`. */
  diffProfileAfter: SelectionOutcome | null;
  /** True if there exists any newly owned MAC whose concrete pre-edit and post-edit outcomes differ. */
  anyConcreteChange: boolean;
}

function sameEffectiveProfile(a: SelectionOutcome, b: SelectionOutcome): boolean {
  return a.source !== "unknown" && b.source !== "unknown" && a.profileId === b.profileId;
}

function mergeHiddenMacAfter(
  rawAfter: SelectionOutcome,
  probe: NewlyOwnedMacProbeResult | null,
  draftIndex: number,
): SelectionOutcome {
  if (!probe || probe.sameGuaranteedProfile || !probe.diffProfileAfter) return rawAfter;
  return {
    naming: rawAfter.naming,
    profileId: null,
    source: "unknown",
    profileClient: null,
    unknownCause: "mac",
    unknownProfile: probe.diffProfileAfter.profileId ?? probe.diffProfileAfter.unknownProfile,
    unknownClientIndex:
      probe.diffProfileAfter.profileClient?.index ?? probe.diffProfileAfter.unknownClientIndex ?? draftIndex,
  };
}

/**
 * Lazily builds an equivalence-class probe over ALL formerly unconfigured MACs newly claimed by
 * `draftIndex`. Grouping newly claimed MACs by their exact membership vector across every
 * MAC-admitting profile in `before` and `after` (in canonical sorted MAC order) guarantees exact,
 * input-order-independent semantics while staying O(1) per slot for typical configs and zero-cost
 * when no range-named seen device is present.
 */
function buildNewlyOwnedMacProbe(
  beforeCompiled: CompiledClients,
  beforeAdmissions: CompiledAdmissions,
  afterCompiled: CompiledClients,
  afterAdmissions: CompiledAdmissions,
  draftIndex: number,
  draft: ClientDef | null,
  defaultProfile: string | null | undefined,
): ((ip: ParsedIp | null, afterNoMac: SelectionOutcome) => NewlyOwnedMacProbeResult) | null {
  if (draftIndex < 0 || draft === null) return null;
  const newlyOwnedMacs = new Set<string>();
  for (const [m, owner] of afterCompiled.macOwner) {
    if (owner === draftIndex && !beforeCompiled.macOwner.has(m)) {
      newlyOwnedMacs.add(m);
    }
  }
  if (newlyOwnedMacs.size === 0) return null;

  let repMacs: string[] | null = null;
  const getRepMacs = (): string[] => {
    if (repMacs !== null) return repMacs;
    const sortedNewMacs = [...newlyOwnedMacs].sort();
    if (sortedNewMacs.length <= 1) {
      repMacs = sortedNewMacs;
      return repMacs;
    }
    const profileIds = new Set<string>();
    for (const c of beforeCompiled.clients) {
      if (c.profile) profileIds.add(c.profile);
    }
    for (const c of afterCompiled.clients) {
      if (c.profile) profileIds.add(c.profile);
    }
    if (defaultProfile) profileIds.add(defaultProfile);
    const sortedProfileIds = [...profileIds].sort();

    const tagsByMac = new Map<string, string[]>();
    const markHits = (tag: string, ruleMacs: ReadonlySet<string>) => {
      if (ruleMacs.size <= newlyOwnedMacs.size) {
        for (const m of ruleMacs) {
          if (!newlyOwnedMacs.has(m)) continue;
          const list = tagsByMac.get(m);
          if (list) list.push(tag);
          else tagsByMac.set(m, [tag]);
        }
      } else {
        for (const m of newlyOwnedMacs) {
          if (!ruleMacs.has(m)) continue;
          const list = tagsByMac.get(m);
          if (list) list.push(tag);
          else tagsByMac.set(m, [tag]);
        }
      }
    };

    for (let i = 0; i < sortedProfileIds.length; i++) {
      const pid = sortedProfileIds[i];
      if (!pid) continue;
      if (beforeAdmissions.hasProfiles()) {
        const bRule = beforeAdmissions.getRuleInfo(pid);
        if (bRule && bRule.kind === "rules" && bRule.macs.size > 0) {
          markHits(`b${i}`, bRule.macs);
        }
      }
      if (afterAdmissions.hasProfiles()) {
        const aRule = afterAdmissions.getRuleInfo(pid);
        if (aRule && aRule.kind === "rules" && aRule.macs.size > 0) {
          markHits(`a${i}`, aRule.macs);
        }
      }
    }

    const seenSig = new Set<string>();
    const reps: string[] = [];
    for (const m of sortedNewMacs) {
      const sig = tagsByMac.get(m)?.join(",") ?? "";
      if (!seenSig.has(sig)) {
        seenSig.add(sig);
        reps.push(m);
      }
    }
    repMacs = reps;
    return repMacs;
  };

  const slotCache = new Map<string, NewlyOwnedMacProbeResult>();

  return (ip: ParsedIp | null, afterNoMac: SelectionOutcome): NewlyOwnedMacProbeResult => {
    const cacheKey = `${ip ? `${ip.family}:${ip.value}` : "null"}|${afterNoMac.source}|${afterNoMac.profileId ?? ""}|${afterNoMac.profileClient?.index ?? -1}|${afterNoMac.unknownCause ?? ""}|${afterNoMac.unknownProfile ?? ""}`;
    const cached = slotCache.get(cacheKey);
    if (cached) return cached;

    const reps = getRepMacs();
    let sameGuaranteedProfile = afterNoMac.source !== "unknown";
    let alwaysProfiledByDraft = afterNoMac.source === "client" && afterNoMac.profileClient?.index === draftIndex;
    let diffProfileAfter: SelectionOutcome | null = null;
    let anyConcreteChange = false;

    for (const m of reps) {
      const afterOut = evaluateAt(afterCompiled, afterAdmissions, m, ip, defaultProfile);
      const beforeOut = evaluateAt(beforeCompiled, beforeAdmissions, m, ip, defaultProfile);
      if (outcomeChanged(beforeOut, afterOut)) {
        anyConcreteChange = true;
      }
      if (!sameEffectiveProfile(afterNoMac, afterOut)) {
        sameGuaranteedProfile = false;
        const identicalNonMacUnknown =
          afterNoMac.source === "unknown" &&
          afterNoMac.unknownCause !== "mac" &&
          afterOut.source === "unknown" &&
          afterOut.unknownCause === afterNoMac.unknownCause &&
          afterOut.unknownProfile === afterNoMac.unknownProfile;
        if (!identicalNonMacUnknown) {
          if (diffProfileAfter === null || (diffProfileAfter.profileId === null && afterOut.profileId !== null)) {
            diffProfileAfter = afterOut;
          }
        }
      }
      if (!(afterOut.source === "client" && afterOut.profileClient?.index === draftIndex)) {
        alwaysProfiledByDraft = false;
      }
    }

    const result: NewlyOwnedMacProbeResult = {
      namingMatch: true,
      sameGuaranteedProfile,
      alwaysProfiledByDraft: sameGuaranteedProfile && alwaysProfiledByDraft,
      diffProfileAfter,
      anyConcreteChange,
    };
    slotCache.set(cacheKey, result);
    return result;
  };
}

/**
 * Evaluates an unsaved client draft in its intended list position against `devices`, using edge/core's
 * MAC precedence, longest-prefix matching, first-owner canonical prefix ties, profile admission and
 * fallthrough rules. Reports per-address outcomes in canonical IP order and tracks before/after losses
 * on edits. Unread `profiles`, `networks` or `settings` (`defaultProfile === undefined`) produce
 * explicit `unknown` outcomes rather than guessing protection or refusal.
 */
export function evaluateClientDraft(
  draft: ClientDef,
  saved: ClientDef | undefined,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
): ClientDraftImpact {
  const { list, draftIndex } = clientsWithDraft(clients, draft, saved);
  const afterCompiled = compileClients(list);
  const afterAdmissions = new CompiledAdmissions(afterCompiled, ctx);
  const savedIndex = saved !== undefined ? clients.findIndex((c) => c.name === saved.name) : -1;
  const beforeCompiled = compileClients(clients);
  const beforeAdmissions = new CompiledAdmissions(beforeCompiled, ctx);

  const draftMacs = new Set<string>();
  for (const m of draft.macs ?? []) {
    const norm = normalizeMac(m);
    if (norm) draftMacs.add(norm);
  }
  const draftRanges: ParsedRange[] = [];
  for (const r of draft.source_ips ?? []) {
    const net = parseRange(r);
    if (net) draftRanges.push(net);
  }
  const draftRangeIndex = buildRangePrefixIndex(draftRanges);
  const validMatchers = draftMacs.size + draftRanges.length;
  const ownedMatchers = countOwnedMatchers(afterCompiled, draftIndex);
  const permanentlyShadowed = validMatchers > 0 && ownedMatchers === 0;
  const savedOwnedMatchers = countOwnedMatchers(beforeCompiled, savedIndex);

  const draftProfileStatus = summarizeProfileStatus(draft.profile ?? null, afterAdmissions);
  const savedProfileStatus = summarizeProfileStatus(saved?.profile ?? null, beforeAdmissions);
  const defaultProfileStatus = summarizeProfileStatus(defaultProfile, afterAdmissions, "settings");
  const savedDefaultProfileStatus = summarizeProfileStatus(defaultProfile, beforeAdmissions, "settings");
  const possibleRangeFallthrough = findPossibleRangeFallthrough(afterCompiled, afterAdmissions, draftIndex, draft);
  const savedPossibleRangeFallthrough = findPossibleRangeFallthrough(beforeCompiled, beforeAdmissions, savedIndex, saved);

  const named: DraftNamedDevice[] = [];
  const profileOnly: DraftProfileOnlyDevice[] = [];
  const lost: DraftLostDevice[] = [];
  const indirect: DraftIndirectDevice[] = [];
  const shadowed: DraftShadowedDevice[] = [];
  const unknown: DraftUnknownDevice[] = [];

  if (validMatchers === 0 && saved === undefined) {
    return {
      draftIndex,
      named,
      profileOnly,
      lost,
      indirect,
      shadowed,
      unknown,
      validMatchers,
      ownedMatchers,
      permanentlyShadowed,
      savedOwnedMatchers,
      draftProfileStatus,
      savedProfileStatus,
      defaultProfileStatus,
      savedDefaultProfileStatus,
      possibleRangeFallthrough,
      savedPossibleRangeFallthrough,
    };
  }

  const probeNewMacs = buildNewlyOwnedMacProbe(
    beforeCompiled,
    beforeAdmissions,
    afterCompiled,
    afterAdmissions,
    draftIndex,
    draft,
    defaultProfile,
  );

  for (const device of devices) {
    const mac = deviceMac(device);
    const allowUnconfiguredMac = mayCarryUnconfiguredMac(device);
    const canonicalIps = canonicalDeviceIps(device);
    const evalSlots = canonicalIps.length > 0 ? canonicalIps : [null];

    const namedSlots: AddressOutcome[] = [];
    const profileOnlySlots: DraftProfileOnlySlot[] = [];
    const lostSlots: DraftLostSlot[] = [];
    const indirectSlots: DraftIndirectSlot[] = [];
    const shadowedSlots: DraftShadowedSlot[] = [];
    const unknownSlots: DraftUnknownSlot[] = [];

    const matchesByMac = mac !== null && draftMacs.has(mac);

    for (const slot of evalSlots) {
      const ip = slot?.ip ?? null;
      const address = slot?.label ?? null;
      const draftBest = ip !== null ? draftRangeIndex.bestPrefixLen(ip) : -1;
      const matchesByRange = draftBest >= 0;
      const draftMatchesSlot = matchesByMac || matchesByRange;

      const before = evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
      const rawAfter = evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
      const newMacAlt = allowUnconfiguredMac && probeNewMacs ? probeNewMacs(ip, rawAfter) : null;
      const after = mergeHiddenMacAfter(rawAfter, newMacAlt, draftIndex);
      const wasNamedBySaved = saved !== undefined && savedIndex !== -1 && before.naming?.index === savedIndex;
      const wasProfiledBySaved = saved !== undefined && savedIndex !== -1 && before.profileClient?.index === savedIndex;
      const wasUnknownOnSaved = saved !== undefined && savedIndex !== -1 && before.source === "unknown" && before.unknownClientIndex === savedIndex;
      const wasTouchedBefore = wasNamedBySaved || wasProfiledBySaved || wasUnknownOnSaved;
      const changedEffectively = outcomeChanged(before, after);
      const possibleFallthroughUnknown =
        !draftMatchesSlot &&
        !wasTouchedBefore &&
        !changedEffectively &&
        saved !== undefined &&
        (before.source === "unknown" || after.source === "unknown") &&
        mayChangeAfterUnknown(
          mac,
          ip,
          allowUnconfiguredMac,
          saved,
          draft,
          savedIndex,
          draftIndex,
          beforeCompiled,
          beforeAdmissions,
          afterCompiled,
          afterAdmissions,
          defaultProfile,
        );
      const hiddenMacReach = newMacAlt !== null && (newMacAlt.diffProfileAfter !== null || newMacAlt.namingMatch);

      if (!draftMatchesSlot && !wasTouchedBefore && !changedEffectively && !possibleFallthroughUnknown && !hiddenMacReach) continue;

      if (possibleFallthroughUnknown) {
        unknownSlots.push({ address, outcome: after.source === "unknown" ? after : before });
        continue;
      }

      if (after.naming?.index === draftIndex) {
        namedSlots.push({
          address,
          matchedBy: after.naming.matchedBy,
          outcome: after,
          before: saved !== undefined ? before : null,
        });
        continue;
      }

      if ((after.profileClient?.index === draftIndex || (after.source === "unknown" && after.unknownClientIndex === draftIndex)) && after.naming && !hiddenMacReach) {
        profileOnlySlots.push({
          address,
          namedBy: after.naming.entry,
          outcome: after,
          before: saved !== undefined ? before : null,
        });
        continue;
      }

      // A range-named seen device could carry a newly claimed formerly unknown MAC: keep it in
      // `unknown` rather than falsely asserting it leaves the entry or drops to refusal, while
      // preserving its known profile when both MAC and range paths select the exact same profile.
      if (hiddenMacReach) {
        unknownSlots.push({
          address,
          outcome: after,
          namingUncertainByMac: true,
          alwaysProfiledByDraft: newMacAlt.alwaysProfiledByDraft,
        });
        continue;
      }

      if (wasTouchedBefore) {
        lostSlots.push({
          address,
          leftNaming: wasNamedBySaved,
          leftProfile: wasProfiledBySaved || wasUnknownOnSaved,
          before,
          after,
        });
        continue;
      }

      // Effective protection changed without this entry naming or supplying the profile directly
      // (for example, narrowing/widening a client entry referenced by another profile's `admitted_sources`).
      if (changedEffectively) {
        indirectSlots.push({ address, before, after });
        continue;
      }

      if (!draftMatchesSlot) continue;

      if (after.source === "unknown") {
        // Use the same fallthrough reachability probe as `evaluateEntryChangeWithSubject`: only
        // report unknown reach if this draft (or `saved` on an edit) can actually be reached when
        // earlier unknown entries deny admission, not when an intermediate unconditional entry
        // (e.g. a /16 above an edited /8) definitely intercepts fallthrough first.
        const afterFallthrough = evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, {
          skipUnknownExceptIndex: draftIndex,
          allowUnconfiguredMac,
        });
        const draftReachableAfterUnknown =
          afterFallthrough.profileClient?.index === draftIndex ||
          (afterFallthrough.source === "unknown" && afterFallthrough.unknownClientIndex === draftIndex);
        const editChangesAfterUnknown =
          saved !== undefined &&
          mayChangeAfterUnknown(
            mac,
            ip,
            allowUnconfiguredMac,
            saved,
            draft,
            savedIndex,
            draftIndex,
            beforeCompiled,
            beforeAdmissions,
            afterCompiled,
            afterAdmissions,
            defaultProfile,
          );
        if (draftReachableAfterUnknown || editChangesAfterUnknown) {
          unknownSlots.push({ address, outcome: after });
          continue;
        }
      }

      const winner = after.naming;
      if (!winner) continue;
      let reason: ShadowReason;
      if (winner.matchedBy === "mac") {
        reason = matchesByMac ? "earlier" : "mac";
      } else {
        const winnerBest = ip ? (rangeMatchesForIp(afterCompiled, ip)[0]?.prefixLen ?? -1) : -1;
        reason = winnerBest > draftBest ? "more_specific_range" : "earlier";
      }
      shadowedSlots.push({ address, winner: winner.entry, reason, outcome: after });
    }

    if (namedSlots.length > 0) named.push({ device, addresses: namedSlots });
    if (profileOnlySlots.length > 0) profileOnly.push({ device, addresses: profileOnlySlots });
    if (lostSlots.length > 0) lost.push({ device, addresses: lostSlots });
    if (indirectSlots.length > 0) indirect.push({ device, addresses: indirectSlots });
    if (shadowedSlots.length > 0) shadowed.push({ device, addresses: shadowedSlots });
    if (unknownSlots.length > 0) unknown.push({ device, addresses: unknownSlots });
  }

  return {
    draftIndex,
    named,
    profileOnly,
    lost,
    indirect,
    shadowed,
    unknown,
    validMatchers,
    ownedMatchers,
    permanentlyShadowed,
    savedOwnedMatchers,
    draftProfileStatus,
    savedProfileStatus,
    defaultProfileStatus,
    savedDefaultProfileStatus,
    possibleRangeFallthrough,
    savedPossibleRangeFallthrough,
  };
}

export interface EntryAddressChange {
  address: string | null;
  before: SelectionOutcome;
  after: SelectionOutcome;
}

export interface EntryDeviceChange {
  device: SeenDevice;
  /** Per-address before/after outcomes in deterministic canonical IP order. */
  addresses: EntryAddressChange[];
}

export interface EntryChangeEvaluation {
  changes: EntryDeviceChange[];
  /** Every canonical address transition for the focus device (including unchanged addresses). */
  subject?: EntryAddressChange[];
  /** Seen devices (excluding `subjectDevice`) currently named by `saved`, whether or not their profile changes. */
  otherNamedCount: number;
}

export function outcomeChanged(before: SelectionOutcome, after: SelectionOutcome): boolean {
  return (
    before.source !== after.source ||
    before.profileId !== after.profileId ||
    before.profileClient?.entry.name !== after.profileClient?.entry.name ||
    before.unknownCause !== after.unknownCause ||
    before.unknownProfile !== after.unknownProfile
  );
}

function evaluateDeviceSlots(
  device: SeenDevice,
  beforeCompiled: CompiledClients,
  beforeAdmissions: CompiledAdmissions,
  afterCompiled: CompiledClients,
  afterAdmissions: CompiledAdmissions,
  defaultProfile: string | null | undefined,
  nextIndex: number,
  probeNewMacs: ((ip: ParsedIp | null, afterNoMac: SelectionOutcome) => NewlyOwnedMacProbeResult) | null,
): EntryAddressChange[] {
  const mac = deviceMac(device);
  const allowUnconfiguredMac = mayCarryUnconfiguredMac(device);
  const canonicalIps = canonicalDeviceIps(device);
  const evalSlots = canonicalIps.length > 0 ? canonicalIps : [null];
  return evalSlots.map((slot) => {
    const ip = slot?.ip ?? null;
    const address = slot?.label ?? null;
    const before = evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
    const rawAfter = evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
    const newMacAlt = allowUnconfiguredMac && probeNewMacs ? probeNewMacs(ip, rawAfter) : null;
    const after = mergeHiddenMacAfter(rawAfter, newMacAlt, nextIndex);
    return { address, before, after };
  });
}

/**
 * Evaluates replacing or deleting an existing client entry (`next === null` deletes it) once across
 * `devices`, optionally returning every canonical address transition (even unchanged) for `subjectDevice`.
 */
export function evaluateEntryChangeWithSubject(
  saved: ClientDef,
  next: ClientDef | null,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
  subjectDevice?: SeenDevice,
): EntryChangeEvaluation {
  const savedIndex = clients.findIndex((c) => c.name === saved.name);
  const beforeCompiled = compileClients(clients);
  const beforeAdmissions = new CompiledAdmissions(beforeCompiled, ctx);
  const nextRes = next === null ? null : clientsWithDraft(clients, next, saved);
  const afterList = nextRes === null ? clients.filter((c) => c.name !== saved.name) : nextRes.list;
  const nextIndex = nextRes === null ? -1 : nextRes.draftIndex;
  const afterCompiled = compileClients(afterList);
  const afterAdmissions = new CompiledAdmissions(afterCompiled, ctx);
  const probeNewMacs = buildNewlyOwnedMacProbe(
    beforeCompiled,
    beforeAdmissions,
    afterCompiled,
    afterAdmissions,
    nextIndex,
    next,
    defaultProfile,
  );
  const changes: EntryDeviceChange[] = [];
  let subject: EntryAddressChange[] | undefined;
  let otherNamedCount = 0;

  for (const device of devices) {
    const mac = deviceMac(device);
    const allowUnconfiguredMac = mayCarryUnconfiguredMac(device);
    const canonicalIps = canonicalDeviceIps(device);
    const evalSlots = canonicalIps.length > 0 ? canonicalIps : [null];
    const allSlotsWithIp = evalSlots.map((slot) => {
      const ip = slot?.ip ?? null;
      const address = slot?.label ?? null;
      const before = evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
      const rawAfter = evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile, { allowUnconfiguredMac });
      const newMacAlt = allowUnconfiguredMac && probeNewMacs ? probeNewMacs(ip, rawAfter) : null;
      const after = mergeHiddenMacAfter(rawAfter, newMacAlt, nextIndex);
      const hiddenMacChanged = newMacAlt?.anyConcreteChange === true;
      return {
        ip,
        hiddenMacChanged,
        entry: { address, before, after },
      };
    });
    const allSlots = allSlotsWithIp.map((s) => s.entry);
    if (subjectDevice && device.key === subjectDevice.key) {
      subject = allSlots;
    } else if (allSlots.some((s) => s.before.naming?.entry.name === saved.name)) {
      otherNamedCount += 1;
    }
    const addrChanges = allSlotsWithIp
      .filter(({ ip, hiddenMacChanged, entry: { before, after } }) => {
        if (hiddenMacChanged) return true;
        const direct =
          next === null
            ? before.naming?.entry.name === saved.name ||
              before.profileClient?.entry.name === saved.name ||
              (savedIndex !== -1 && before.source === "unknown" && before.unknownClientIndex === savedIndex) ||
              outcomeChanged(before, after)
            : outcomeChanged(before, after) ||
              (savedIndex !== -1 && before.source === "unknown" && before.unknownClientIndex === savedIndex) ||
              (nextIndex !== -1 && after.source === "unknown" && after.unknownClientIndex === nextIndex);
        if (direct) return true;
        if (before.source === "unknown" || after.source === "unknown") {
          return mayChangeAfterUnknown(
            mac,
            ip,
            allowUnconfiguredMac,
            saved,
            next,
            savedIndex,
            nextIndex,
            beforeCompiled,
            beforeAdmissions,
            afterCompiled,
            afterAdmissions,
            defaultProfile,
          );
        }
        return false;
      })
      .map((s) => s.entry);
    if (addrChanges.length > 0) {
      changes.push({ device, addresses: addrChanges });
    }
  }
  if (subjectDevice && subject === undefined) {
    subject = evaluateDeviceSlots(
      subjectDevice,
      beforeCompiled,
      beforeAdmissions,
      afterCompiled,
      afterAdmissions,
      defaultProfile,
      nextIndex,
      probeNewMacs,
    );
  }
  return { changes, subject, otherNamedCount };
}

/**
 * Computes which seen devices/addresses are affected by replacing or deleting an existing client
 * entry (`next === null` deletes it), comparing actual before/after selection across every observed
 * address in deterministic canonical order (including profile fallthrough and unknown dependencies).
 */
export function evaluateEntryChange(
  saved: ClientDef,
  next: ClientDef | null,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  defaultProfile: string | null | undefined,
  ctx?: SelectionContext,
): EntryDeviceChange[] {
  return evaluateEntryChangeWithSubject(saved, next, clients, devices, defaultProfile, ctx).changes;
}

export interface DefaultDeviceChange extends EntryDeviceChange {
  /** Unchanged canonical addresses on the same device (e.g. an IPv4 address keeping its client profile while IPv6 loses default). */
  retained: EntryAddressChange[];
  /** Canonical addresses on the same device whose before/after outcome is unknown. */
  unknownAddresses: EntryAddressChange[];
}

export interface DefaultChangeImpact {
  /** Seen devices whose effective protection definitely changes on one or more addresses when the default profile changes. */
  changed: DefaultDeviceChange[];
  /** Seen devices with no definite address change whose admission/fallback depends on unread settings, profiles, networks, or missing addresses. */
  unknown: DefaultDeviceChange[];
}

/**
 * Computes which seen devices change protection (or have unknown impact due to unread settings,
 * profiles, admission networks, or missing addresses) when the default profile changes from
 * `currentDefault` (`undefined` when settings are unavailable) to `nextDefault`, compiling client
 * ranges and admissions once for the entire device list.
 */
export function evaluateDefaultChange(
  currentDefault: string | null | undefined,
  nextDefault: string | null,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  ctx?: SelectionContext,
): DefaultChangeImpact {
  const compiled = compileClients(clients);
  const admissions = new CompiledAdmissions(compiled, ctx);
  const changed: DefaultDeviceChange[] = [];
  const unknown: DefaultDeviceChange[] = [];
  for (const device of devices) {
    const mac = deviceMac(device);
    const allowUnconfiguredMac = mayCarryUnconfiguredMac(device);
    const canonicalIps = canonicalDeviceIps(device);
    const evalSlots = canonicalIps.length > 0 ? canonicalIps : [null];
    const addrChanges: EntryAddressChange[] = [];
    const addrUnknown: EntryAddressChange[] = [];
    const addrRetained: EntryAddressChange[] = [];
    for (const slot of evalSlots) {
      const ip = slot?.ip ?? null;
      const address = slot?.label ?? null;
      const before = evaluateAt(compiled, admissions, mac, ip, currentDefault, { allowUnconfiguredMac });
      const after = evaluateAt(compiled, admissions, mac, ip, nextDefault, { allowUnconfiguredMac });
      if (before.source === "unknown" || after.source === "unknown") {
        addrUnknown.push({ address, before, after });
      } else if (outcomeChanged(before, after)) {
        addrChanges.push({ address, before, after });
      } else {
        addrRetained.push({ address, before, after });
      }
    }
    if (addrChanges.length > 0) {
      changed.push({ device, addresses: addrChanges, retained: addrRetained, unknownAddresses: addrUnknown });
    } else if (addrUnknown.length > 0) {
      unknown.push({ device, addresses: addrUnknown, retained: addrRetained, unknownAddresses: addrUnknown });
    }
  }
  return { changed, unknown };
}
