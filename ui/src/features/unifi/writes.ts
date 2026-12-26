import type { ProfileDef, UnifiEdgeStatus, WriteOp, WriteView } from "@/api/types";
import { keyRefused, NEW_KEY } from "./reasons";

/** Matches `picket_api::unifi::MAX_TEXT` (128 UTF-8 bytes without control characters). */
export const MAX_UNIFI_NAME_BYTES = 128;

/** Matches `apps/picket-core/src/unifi/api.rs::MAX_WRITES_LISTED`. */
export const MAX_WRITES_LISTED = 200;

/** Matches `apps/picket-core/src/unifi/mod.rs::WRITE_TTL_S` (15 minutes). */
export const WRITE_POLL_MAX_AGE_MS = 15 * 60_000;

export type WriteLifecycleKind =
  | "queued"
  | "accepted"
  | "readback"
  | "awaiting_activation"
  | "active"
  | "not_active"
  | "superseded"
  | "expired"
  | "rejected"
  | "archived";

export interface ClassifiedUnifiWrite {
  kind: WriteLifecycleKind;
  label: string;
  tone: "green" | "amber" | "red" | "gray";
  severity?: "warning";
  detail: string;
  /** True while Core or the UniFi controller has not finished processing the write yet. */
  inFlight: boolean;
  /** True when a complete controller inventory read has confirmed this write (even if later superseded/inactive). */
  confirmedOnController: boolean;
}

const utf8Encoder = new TextEncoder();

export function hasControlCharacters(value: string): boolean {
  for (const ch of value) {
    const code = ch.codePointAt(0) ?? 0;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

export function validateUnifiName(value: string): string | null {
  if (hasControlCharacters(value)) {
    return "Name cannot contain control characters.";
  }
  if (utf8Encoder.encode(value).length > MAX_UNIFI_NAME_BYTES) {
    return `Name must be at most ${MAX_UNIFI_NAME_BYTES} bytes.`;
  }
  return null;
}

export function normalizeAllowedProfiles(profile: string | null, allowed: readonly string[]): string[] {
  const unique = new Set<string>();
  for (const id of allowed) {
    if (id && id !== "none" && id !== profile) unique.add(id);
  }
  return [...unique].sort((a, b) => a.localeCompare(b));
}

export function writeOpMac(op: WriteOp): string | null {
  if ("set_profiles" in op) return op.set_profiles.mac.toLowerCase();
  if ("rename_client" in op) return op.rename_client.mac.toLowerCase();
  if ("rename_device" in op) return op.rename_device.mac.toLowerCase();
  if ("remove_member" in op) return op.remove_member.mac.toLowerCase();
  return null;
}

export function writeTargetKey(edge: string, op: WriteOp): string {
  if ("set_profiles" in op) return `set_profiles:${edge}:${op.set_profiles.mac.toLowerCase()}`;
  if ("rename_client" in op) return `rename_client:${edge}:${op.rename_client.mac.toLowerCase()}`;
  if ("rename_device" in op) return `rename_device:${edge}:${op.rename_device.mac.toLowerCase()}`;
  if ("remove_member" in op) return `remove_member:${edge}:${op.remove_member.mac.toLowerCase()}:${op.remove_member.group}`;
  if ("create_group" in op) return `group:${edge}:${op.create_group.kind}:${op.create_group.name}`;
  if ("merge_groups" in op) return `group:${edge}:${op.merge_groups.kind}:${op.merge_groups.name}`;
  return `group:${edge}:${op.delete_group.kind}:${op.delete_group.name}`;
}

export function writeMatchesDevice(write: WriteView, edge: string, mac: string | null | undefined): boolean {
  if (!mac || write.edge !== edge) return false;
  return writeOpMac(write.op) === mac.toLowerCase();
}

export function writeMatchesMember(write: WriteView, edge: string, mac: string, group: string): boolean {
  if (write.edge !== edge || !("remove_member" in write.op)) return false;
  return write.op.remove_member.mac.toLowerCase() === mac.toLowerCase() && write.op.remove_member.group === group;
}

export function filterEdgeDeviceWrites(
  writes: readonly WriteView[] | undefined,
  edge: string | undefined,
  mac: string | null | undefined,
): WriteView[] {
  if (!edge || !mac || !writes) return [];
  return writes.filter((w) => writeMatchesDevice(w, edge, mac));
}

export function writeOpsEqual(a: WriteOp, b: WriteOp): boolean {
  if ("set_profiles" in a && "set_profiles" in b) {
    const aProfile = a.set_profiles.profile ?? null;
    const bProfile = b.set_profiles.profile ?? null;
    const aAllowed = normalizeAllowedProfiles(aProfile, a.set_profiles.allowed ?? []);
    const bAllowed = normalizeAllowedProfiles(bProfile, b.set_profiles.allowed ?? []);
    return (
      a.set_profiles.mac.toLowerCase() === b.set_profiles.mac.toLowerCase() &&
      aProfile === bProfile &&
      aAllowed.length === bAllowed.length &&
      aAllowed.every((id, i) => id === bAllowed[i])
    );
  }
  if ("rename_client" in a && "rename_client" in b) {
    return (
      a.rename_client.mac.toLowerCase() === b.rename_client.mac.toLowerCase() &&
      a.rename_client.name === b.rename_client.name
    );
  }
  if ("rename_device" in a && "rename_device" in b) {
    return (
      a.rename_device.mac.toLowerCase() === b.rename_device.mac.toLowerCase() &&
      a.rename_device.name === b.rename_device.name
    );
  }
  if ("remove_member" in a && "remove_member" in b) {
    return (
      a.remove_member.mac.toLowerCase() === b.remove_member.mac.toLowerCase() &&
      a.remove_member.group === b.remove_member.group
    );
  }
  return false;
}

/** True once Core has confirmed the write in a complete inventory read. */
export function isWriteConfirmedByCompleteRead(write: WriteView): boolean {
  return write.state === "verified" && Boolean(write.verified_read);
}

/** True after targeted controller readback while still waiting for Core's next complete inventory read. */
export function isWritePendingCompleteRead(write: WriteView): boolean {
  return write.state === "verified" && !write.verified_read;
}

export function isWriteActiveOnEdge(write: WriteView): boolean {
  return (
    isWriteConfirmedByCompleteRead(write) &&
    write.activation.length > 0 &&
    write.activation.every((a) => a.active)
  );
}

export function isUnifiWritePending(
  write: WriteView,
  allWrites: readonly WriteView[] = [],
  opts?: { edgeUnifi?: UnifiEdgeStatus; agedOut?: boolean; edgeOnline?: boolean },
): boolean {
  return classifyUnifiWrite(write, allWrites, opts).inFlight;
}

function parseOptionalTimeMs(value: string | null | undefined): number {
  if (!value) return Number.NaN;
  return Date.parse(value);
}

function latestEdgeServerTimeMs(
  edge: string,
  edgeUnifi: UnifiEdgeStatus | undefined,
  writes: readonly WriteView[],
): number {
  let latest = Number.NaN;
  const consider = (value: string | null | undefined) => {
    const ms = parseOptionalTimeMs(value);
    if (Number.isFinite(ms) && (!Number.isFinite(latest) || ms > latest)) {
      latest = ms;
    }
  };
  consider(edgeUnifi?.last_complete_read?.received_at);
  consider(edgeUnifi?.last_complete_read?.observed_at);
  consider(edgeUnifi?.last_read?.received_at);
  consider(edgeUnifi?.last_read?.observed_at);
  for (const w of writes) {
    if (w.edge === edge) {
      consider(w.requested_at);
      consider(w.reported_at);
    }
  }
  return latest;
}

function writePollBoundMs(edgeUnifi: UnifiEdgeStatus | undefined): number {
  return Math.max(WRITE_POLL_MAX_AGE_MS, (edgeUnifi?.controller.refresh_s ?? 0) * 2_000);
}

function isUnconfirmedWritePastPollBound(
  write: WriteView,
  edgeUnifi: UnifiEdgeStatus | undefined,
  writes: readonly WriteView[],
  opts?: Readonly<{ observedSince?: ReadonlyMap<string, number>; nowMs?: number }>,
): boolean {
  const boundMs = writePollBoundMs(edgeUnifi);
  const firstObservedMs = opts?.observedSince?.get(write.id);
  if (firstObservedMs !== undefined && opts?.nowMs !== undefined && opts.nowMs - firstObservedMs >= boundMs) {
    return true;
  }
  const writeAtMs = parseOptionalTimeMs(write.reported_at ?? write.requested_at);
  if (!Number.isFinite(writeAtMs)) return false;
  const latestServerMs = latestEdgeServerTimeMs(write.edge, edgeUnifi, writes);
  if (!Number.isFinite(latestServerMs)) return false;
  return latestServerMs - writeAtMs >= boundMs;
}

/**
 * True while any controller write still needs fast 3 s polling: requested, accepted, or
 * read back on the controller without a confirming complete read yet, excluding offline gateways,
 * superseded writes, older controller generations, and long-unconfirmed writes past the poll bound.
 */
export function hasPendingUnifiWrites(
  writes: readonly WriteView[] | undefined,
  edges?: readonly UnifiEdgeStatus[],
  opts?: Readonly<{
    offlineEdges?: ReadonlySet<string>;
    observedSince?: ReadonlyMap<string, number>;
    nowMs?: number;
  }>,
): boolean {
  if (!writes || writes.length === 0) return false;
  const edgeMap = new Map<string, UnifiEdgeStatus>();
  for (const e of edges ?? []) {
    edgeMap.set(e.edge, e);
  }
  for (const write of writes) {
    if (opts?.offlineEdges?.has(write.edge)) continue;
    const edgeUnifi = edgeMap.get(write.edge);
    if (!isUnifiWritePending(write, writes, { edgeUnifi })) continue;
    if (write.state === "requested") return true;
    if (!isUnconfirmedWritePastPollBound(write, edgeUnifi, writes, opts)) return true;
  }
  return false;
}

function isWriteNewer(
  candidate: WriteView,
  than: WriteView,
  allWrites: readonly WriteView[],
  agedOut = false,
): boolean {
  if (candidate.id === than.id) return false;
  const candidateMs = Date.parse(candidate.requested_at);
  const thanMs = Date.parse(than.requested_at);
  if (Number.isFinite(candidateMs) && Number.isFinite(thanMs) && candidateMs !== thanMs) {
    return candidateMs > thanMs;
  }
  const ci = allWrites.findIndex((w) => w.id === candidate.id);
  const ti = allWrites.findIndex((w) => w.id === than.id);
  if (ci >= 0 && ti >= 0) return ci < ti;
  return agedOut && ci >= 0 && ti < 0;
}

export function findSupersedingWrite(
  write: WriteView,
  allWrites: readonly WriteView[],
  agedOut = false,
): WriteView | undefined {
  const target = writeTargetKey(write.edge, write.op);
  const active = isWriteActiveOnEdge(write);
  return allWrites.find(
    (other) =>
      other.edge === write.edge &&
      isWriteConfirmedByCompleteRead(other) &&
      writeTargetKey(other.edge, other.op) === target &&
      isWriteNewer(other, write, allWrites, agedOut) &&
      (!active || !writeOpsEqual(write.op, other.op)),
  );
}

function formatRejectedDetail(write: WriteView): string {
  const base = write.error?.detail || write.error?.code || "The UniFi controller rejected this change.";
  return keyRefused(write.error) ? `${base} ${NEW_KEY}` : base;
}

function classifyVerifiedWrite(
  write: WriteView,
  opts?: { edgeUnifi?: UnifiEdgeStatus; edgeOnline?: boolean },
): ClassifiedUnifiWrite {
  if (isWritePendingCompleteRead(write)) {
    return {
      kind: "readback",
      label: "Read back on controller",
      tone: "amber",
      detail:
        "Read back on the UniFi controller; waiting for the next complete inventory read to confirm and apply it.",
      inFlight: true,
      confirmedOnController: false,
    };
  }
  if (isWriteActiveOnEdge(write)) {
    return {
      kind: "active",
      label: "Active on gateway",
      tone: "green",
      detail: "Confirmed on the UniFi controller and active on the gateway.",
      inFlight: false,
      confirmedOnController: true,
    };
  }
  if (opts?.edgeUnifi?.state === "pending" || (!opts?.edgeUnifi && opts?.edgeOnline !== false)) {
    return {
      kind: "awaiting_activation",
      label: "Awaiting gateway activation",
      tone: "amber",
      detail: "Confirmed on the UniFi controller; waiting for the gateway to activate the updated assignment.",
      inFlight: false,
      confirmedOnController: true,
    };
  }
  if (opts.edgeUnifi?.state === "expired") {
    return {
      kind: "not_active",
      label: "Not active on gateway",
      tone: "amber",
      severity: "warning",
      detail: "Confirmed on the UniFi controller, but the gateway’s assignment lease has expired.",
      inFlight: false,
      confirmedOnController: true,
    };
  }
  return {
    kind: "not_active",
    label: "Not active on gateway",
    tone: "amber",
    severity: "warning",
    detail: "Confirmed on the UniFi controller, but not currently active on the gateway.",
    inFlight: false,
    confirmedOnController: true,
  };
}

export function classifyUnifiWrite(
  write: WriteView,
  allWrites: readonly WriteView[],
  opts?: { edgeUnifi?: UnifiEdgeStatus; agedOut?: boolean; edgeOnline?: boolean },
): ClassifiedUnifiWrite {
  if (write.state === "failed") {
    return {
      kind: "rejected",
      label: "Rejected",
      tone: "red",
      severity: "warning",
      detail: formatRejectedDetail(write),
      inFlight: false,
      confirmedOnController: false,
    };
  }
  if (write.state === "expired") {
    return {
      kind: "expired",
      label: "Expired",
      tone: "amber",
      severity: "warning",
      detail: "Expired before the gateway took this request. Submit again if still needed.",
      inFlight: false,
      confirmedOnController: false,
    };
  }
  const confirmed = isWriteConfirmedByCompleteRead(write);
  const currentGen = opts?.edgeUnifi?.controller.generation;
  if (currentGen && write.generation !== currentGen) {
    return {
      kind: "superseded",
      label: "Superseded",
      tone: "gray",
      detail: "Superseded by a newer controller generation.",
      inFlight: false,
      confirmedOnController: confirmed,
    };
  }
  if (findSupersedingWrite(write, allWrites, opts?.agedOut)) {
    return {
      kind: "superseded",
      label: "Superseded",
      tone: "gray",
      detail: "Superseded by a newer confirmed change on this controller.",
      inFlight: false,
      confirmedOnController: confirmed,
    };
  }
  if (opts?.agedOut) {
    return {
      kind: "archived",
      label: "Outside recent history",
      tone: "gray",
      detail: confirmed
        ? `Confirmed on the controller earlier; no longer in the latest ${MAX_WRITES_LISTED} writes, so current gateway activation cannot be confirmed from write history.`
        : `No longer in the latest ${MAX_WRITES_LISTED} controller writes. Check current inventory before submitting again.`,
      inFlight: false,
      confirmedOnController: confirmed,
    };
  }
  if (write.state === "requested") {
    return {
      kind: "queued",
      label: "Queued for gateway",
      tone: "amber",
      detail:
        write.waits_for === "state_not_saved"
          ? "The gateway can't store its state, so this change waits until it can. Its alert says what to do. The request expires after 15 minutes."
          : "Queued for the gateway to send to the UniFi controller.",
      inFlight: true,
      confirmedOnController: false,
    };
  }
  if (write.state === "accepted") {
    return {
      kind: "accepted",
      label: "Accepted by controller",
      tone: "amber",
      detail: "Accepted by the UniFi controller; awaiting a complete read-back to confirm.",
      inFlight: true,
      confirmedOnController: false,
    };
  }
  return classifyVerifiedWrite(write, opts);
}

function profileLabel(id: string | null | undefined, kind: "client_group" | "device_tag", profiles?: readonly ProfileDef[]): string {
  if (!id) return kind === "device_tag" ? "No default tag" : "Network default";
  if (id === "none") return "None";
  return profiles?.find((p) => p.id === id)?.name || id;
}

export function describeWriteOp(op: WriteOp, profiles?: readonly ProfileDef[]): string {
  if ("rename_client" in op) {
    return op.rename_client.name ? `Rename client to "${op.rename_client.name}"` : "Clear client alias";
  }
  if ("rename_device" in op) {
    return op.rename_device.name ? `Rename device to "${op.rename_device.name}"` : "Clear device name";
  }
  if ("remove_member" in op) {
    return `Remove ${op.remove_member.mac} from group ${op.remove_member.group}`;
  }
  if ("set_profiles" in op) {
    const def = profileLabel(op.set_profiles.profile, op.set_profiles.kind, profiles);
    const extras = (op.set_profiles.allowed ?? []).map((id) => profileLabel(id, op.set_profiles.kind, profiles));
    return extras.length > 0 ? `Set profile to ${def} (+${extras.join(", ")})` : `Set profile to ${def}`;
  }
  if ("create_group" in op) return `Create ${op.create_group.name}`;
  if ("merge_groups" in op) return `Merge duplicates of ${op.merge_groups.name}`;
  return `Delete ${op.delete_group.name}`;
}
