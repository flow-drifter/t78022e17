import type { ClientDef, NetworkDef, ProfileDef, SeenDevice } from "@/api/types";
import { inRange, normalizeMac, parseIp, parseRange, rangeContains, type ParsedRange } from "@/lib/net";
import {
  CompiledAdmissions,
  canonicalDeviceIps,
  clientEntryFor,
  compileClients,
  configuredSelection,
  deviceMac,
  evaluateAt,
  lastIpOf,
  namingForCompiled,
  rangeMatchesForIp,
  type CompiledClients,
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
  inRange,
  namingForCompiled,
  parseIp,
  parseRange,
  rangeMatchesForIp,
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
  /** Known status of `defaultProfile` (distinguishing `none`, `denies_all`, `missing`, and `unknown` when settings/profiles/networks are unread). */
  defaultProfileStatus: ProfileStatus;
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
  if (probe.status === "unknown") {
    return probe.cause === "address" ? { kind: "conditional" } : { kind: "unknown", cause: probe.cause ?? "profiles" };
  }
  return { kind: "conditional" };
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
  const validMatchers = draftMacs.size + draftRanges.length;
  const ownedMatchers = countOwnedMatchers(afterCompiled, draftIndex);
  const permanentlyShadowed = validMatchers > 0 && ownedMatchers === 0;
  const savedOwnedMatchers = countOwnedMatchers(beforeCompiled, savedIndex);

  const draftProfileStatus = summarizeProfileStatus(draft.profile ?? null, afterAdmissions);
  const savedProfileStatus = summarizeProfileStatus(saved?.profile ?? null, beforeAdmissions);
  const defaultProfileStatus = summarizeProfileStatus(defaultProfile, afterAdmissions, "settings");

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
    };
  }

  for (const device of devices) {
    const mac = deviceMac(device);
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
      const matchesByRange = ip !== null && draftRanges.some((r) => rangeContains(r, ip));
      const draftMatchesSlot = matchesByMac || matchesByRange;

      const before = evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile);
      const after = evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile);
      const wasNamedBySaved = saved !== undefined && savedIndex !== -1 && before.naming?.index === savedIndex;
      const wasProfiledBySaved = saved !== undefined && savedIndex !== -1 && before.profileClient?.index === savedIndex;
      const wasUnknownOnSaved = saved !== undefined && savedIndex !== -1 && before.source === "unknown" && before.unknownClientIndex === savedIndex;
      const wasTouchedBefore = wasNamedBySaved || wasProfiledBySaved || wasUnknownOnSaved;
      const changedEffectively = outcomeChanged(before, after);

      if (!draftMatchesSlot && !wasTouchedBefore && !changedEffectively) continue;

      if (after.naming?.index === draftIndex) {
        namedSlots.push({
          address,
          matchedBy: after.naming.matchedBy,
          outcome: after,
          before: saved !== undefined ? before : null,
        });
        continue;
      }

      if ((after.profileClient?.index === draftIndex || (after.source === "unknown" && after.unknownClientIndex === draftIndex)) && after.naming) {
        profileOnlySlots.push({
          address,
          namedBy: after.naming.entry,
          outcome: after,
          before: saved !== undefined ? before : null,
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
        unknownSlots.push({ address, outcome: after });
        continue;
      }

      const winner = after.naming;
      if (!winner) continue;
      let reason: ShadowReason;
      if (winner.matchedBy === "mac") {
        reason = matchesByMac ? "earlier" : "mac";
      } else {
        const draftBest = ip ? Math.max(...draftRanges.filter((r) => rangeContains(r, ip)).map((r) => r.prefixLen)) : -1;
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
): EntryAddressChange[] {
  const mac = deviceMac(device);
  const canonicalIps = canonicalDeviceIps(device);
  const evalSlots = canonicalIps.length > 0 ? canonicalIps : [null];
  return evalSlots.map((slot) => {
    const ip = slot?.ip ?? null;
    const address = slot?.label ?? null;
    return {
      address,
      before: evaluateAt(beforeCompiled, beforeAdmissions, mac, ip, defaultProfile),
      after: evaluateAt(afterCompiled, afterAdmissions, mac, ip, defaultProfile),
    };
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
  const afterList = next === null ? clients.filter((c) => c.name !== saved.name) : clientsWithDraft(clients, next, saved).list;
  const afterCompiled = compileClients(afterList);
  const afterAdmissions = new CompiledAdmissions(afterCompiled, ctx);
  const changes: EntryDeviceChange[] = [];
  let subject: EntryAddressChange[] | undefined;
  let otherNamedCount = 0;

  for (const device of devices) {
    const allSlots = evaluateDeviceSlots(device, beforeCompiled, beforeAdmissions, afterCompiled, afterAdmissions, defaultProfile);
    if (subjectDevice && device.key === subjectDevice.key) {
      subject = allSlots;
    } else if (allSlots.some((s) => s.before.naming?.entry.name === saved.name)) {
      otherNamedCount += 1;
    }
    const addrChanges = allSlots.filter(({ before, after }) =>
      next === null
        ? before.naming?.entry.name === saved.name ||
          before.profileClient?.entry.name === saved.name ||
          (savedIndex !== -1 && before.source === "unknown" && before.unknownClientIndex === savedIndex) ||
          outcomeChanged(before, after)
        : outcomeChanged(before, after) ||
          (savedIndex !== -1 &&
            ((before.source === "unknown" && before.unknownClientIndex === savedIndex) ||
              (after.source === "unknown" && after.unknownClientIndex === savedIndex))),
    );
    if (addrChanges.length > 0) {
      changes.push({ device, addresses: addrChanges });
    }
  }
  if (subjectDevice && subject === undefined) {
    subject = evaluateDeviceSlots(subjectDevice, beforeCompiled, beforeAdmissions, afterCompiled, afterAdmissions, defaultProfile);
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

export interface DefaultChangeImpact {
  /** Seen devices whose effective protection definitely changes when the default profile changes. */
  changed: EntryDeviceChange[];
  /** Seen devices whose admission/fallback depends on unread profiles, networks, or missing addresses. */
  unknown: EntryDeviceChange[];
}

/**
 * Computes which seen devices change protection (or have unknown impact due to unread profiles or
 * admission networks) when the default profile changes from `currentDefault` to `nextDefault`,
 * compiling client ranges and admissions once for the entire device list.
 */
export function evaluateDefaultChange(
  currentDefault: string | null,
  nextDefault: string | null,
  clients: readonly ClientDef[],
  devices: readonly SeenDevice[],
  ctx?: SelectionContext,
): DefaultChangeImpact {
  const compiled = compileClients(clients);
  const admissions = new CompiledAdmissions(compiled, ctx);
  const changed: EntryDeviceChange[] = [];
  const unknown: EntryDeviceChange[] = [];
  for (const device of devices) {
    const mac = deviceMac(device);
    const canonicalIps = canonicalDeviceIps(device);
    const evalSlots = canonicalIps.length > 0 ? canonicalIps : [null];
    const addrChanges: EntryAddressChange[] = [];
    const addrUnknown: EntryAddressChange[] = [];
    for (const slot of evalSlots) {
      const ip = slot?.ip ?? null;
      const address = slot?.label ?? null;
      const before = evaluateAt(compiled, admissions, mac, ip, currentDefault);
      const after = evaluateAt(compiled, admissions, mac, ip, nextDefault);
      if (before.source === "unknown" || after.source === "unknown") {
        addrUnknown.push({ address, before, after });
      } else if (outcomeChanged(before, after)) {
        addrChanges.push({ address, before, after });
      }
    }
    if (addrChanges.length > 0) changed.push({ device, addresses: addrChanges });
    else if (addrUnknown.length > 0) unknown.push({ device, addresses: addrUnknown });
  }
  return { changed, unknown };
}
