import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useQueryClient, type Query, type QueryClient } from "@tanstack/react-query";
import {
  isUnifiInventoryQueryKey,
  useControllerStatus,
  usePostUnifiWrite,
  useUnifiWrites,
} from "@/api/queries/unifi";
import type {
  Alert,
  EdgeView,
  ProfileDef,
  UnifiClientView,
  UnifiDeviceView,
  UnifiEdgeStatus,
  WriteBody,
  WriteView,
} from "@/api/types";
import {
  classifyUnifiWrite,
  describeWriteOp,
  isWriteConfirmedByCompleteRead,
  MAX_UNIFI_NAME_BYTES,
  MAX_WRITES_LISTED,
  normalizeAllowedProfiles,
  validateUnifiName,
  writeMatchesMember,
  type ClassifiedUnifiWrite,
} from "@/features/unifi/writes";
import { escapeControl } from "@/lib/text";
import { Action, Choice, type ChoiceOption, InheritedField, InlineEdit, Note, MultiChoice, PanelScope, Section, SettingInput, State } from "../../console/primitives";
import { relativeTime } from "../../console/time";
import { Field } from "./field";
import type { Rename } from "./inspector-shell";
import { sameStringList } from "./helpers";
import { nameIn } from "./entity-name";
import { NONE_PROFILE, NONE_PROFILE_LABEL } from "./network-model";
import { profileChoice, ProfileLabel, ProfileName, ProfileNames } from "./profile-label";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import { mapWriteError } from "./write-feedback";

const CONFLICT_PROFILE = "__conflict__";
const DEFAULT_HISTORY_LIMIT = 5;

export const GATEWAY_OWN_TRAFFIC_SCOPE = "Edge-verified gateway-originated traffic only";
export const GATEWAY_OWN_TRAFFIC_NOTE =
  "This gateway’s tag profile applies only to DNS queries the gateway verifies as its own traffic (not client traffic or shared resolvers).";

interface TrackedReceipt {
  initial: WriteView;
  lastObserved: WriteView;
  seenInList: boolean;
  lastProcessedList: readonly WriteView[] | undefined;
  agedOut: boolean;
}

export interface ResolvedWriteReceipt {
  write: WriteView;
  classified: ClassifiedUnifiWrite;
  agedOut: boolean;
}

function listAllNewerThan(writes: readonly WriteView[], write: WriteView): boolean {
  if (writes.length < MAX_WRITES_LISTED) return false;
  const oldest = writes.at(-1);
  if (!oldest) return false;
  const oldestMs = Date.parse(oldest.requested_at);
  const initialMs = Date.parse(write.requested_at);
  return Number.isFinite(oldestMs) && Number.isFinite(initialMs) && oldestMs > initialMs;
}

function reconcileTrackedReceipt(
  tracked: TrackedReceipt,
  writes: readonly WriteView[] | undefined,
): TrackedReceipt {
  if (writes === tracked.lastProcessedList) return tracked;
  if (writes === undefined) {
    return { ...tracked, lastProcessedList: writes };
  }
  const found = writes.find((w) => w.id === tracked.initial.id);
  if (found) {
    return {
      ...tracked,
      lastObserved: found,
      seenInList: true,
      agedOut: false,
      lastProcessedList: writes,
    };
  }
  // Only treat the write as aged out once it has been observed in the list (or a full 200-item
  // list of strictly newer writes proves it fell off), so a pre-POST poll landing after the 202
  // never flashes "Outside recent history".
  const postSubmitAgedOut = tracked.seenInList || listAllNewerThan(writes, tracked.initial);
  return {
    ...tracked,
    agedOut: tracked.agedOut || postSubmitAgedOut,
    lastProcessedList: writes,
  };
}

interface RefreshState {
  key: string | null;
  status: "idle" | "refreshing" | "succeeded" | "failed";
  error: unknown;
  attempt: number;
}

const IDLE_REFRESH: RefreshState = { key: null, status: "idle", error: null, attempt: 0 };

function inventoryRefreshFilter(edge: string) {
  const edges = new Set([edge]);
  return {
    predicate: (q: Query) =>
      (q.queryKey[0] === "unifi" && q.queryKey[1] === "status") ||
      isUnifiInventoryQueryKey(q.queryKey, edges),
  };
}

function findErroredActiveInventoryQuery(qc: QueryClient, edge: string): unknown {
  const activeQueries = qc.getQueryCache().findAll({ ...inventoryRefreshFilter(edge), type: "active" });
  const failed = activeQueries.find((q) => q.state.status === "error");
  if (!failed) return null;
  return failed.state.error ?? new Error("Failed to refresh controller inventory.");
}

async function settleActivePromises(queries: readonly Query[]): Promise<void> {
  for (let pass = 0; pass < 2; pass += 1) {
    const pending = queries
      .map((q) => q.promise)
      .filter((p): p is Promise<unknown> => p !== undefined);
    if (pending.length === 0) return;
    await Promise.allSettled(pending);
  }
}

async function refreshConfirmedInventory(qc: QueryClient, edge: string): Promise<unknown> {
  const filter = inventoryRefreshFilter(edge);
  await qc.cancelQueries(filter, { silent: true });
  await qc.invalidateQueries({ ...filter, refetchType: "none" });
  const activeQueries = qc.getQueryCache().findAll({ ...filter, type: "active" });
  await qc.refetchQueries({ ...filter, type: "active" });
  await settleActivePromises(activeQueries);
  const failed = activeQueries.find((q) => q.state.status === "error");
  if (!failed) return null;
  return failed.state.error ?? new Error("Failed to refresh controller inventory.");
}

function shouldAdoptObservedWrite(
  current: TrackedReceipt | null,
  observedInFlight: WriteView | undefined,
  writes: readonly WriteView[] | undefined,
  edgeUnifi: UnifiEdgeStatus | undefined,
  edgeOnline: boolean | undefined,
): boolean {
  if (!observedInFlight) return false;
  if (!current) return true;
  if (current.initial.id === observedInFlight.id) return false;
  const currentClassified = classifyUnifiWrite(current.lastObserved, writes ?? [], {
    edgeUnifi,
    agedOut: current.agedOut,
    edgeOnline,
  });
  return !currentClassified.inFlight;
}

function resolveRefreshTarget(resolved: ResolvedWriteReceipt | null): { edge: string; key: string } | null {
  if (!resolved) return null;
  if (!isWriteConfirmedByCompleteRead(resolved.write)) return null;
  if (resolved.classified.kind === "superseded") return null;
  if (!resolved.write.verified_read) return null;
  return {
    edge: resolved.write.edge,
    key: `${resolved.write.id}:${resolved.write.verified_read}`,
  };
}

export function useTrackedWriteReceipt(
  writes: readonly WriteView[] | undefined,
  edgeUnifi?: UnifiEdgeStatus,
  edgeOnline?: boolean,
  observedInFlight?: WriteView,
) {
  const qc = useQueryClient();
  const [tracked, setTracked] = useState<TrackedReceipt | null>(null);
  const [refreshState, setRefreshState] = useState<RefreshState>(IDLE_REFRESH);

  let current = tracked ? reconcileTrackedReceipt(tracked, writes) : null;
  if (shouldAdoptObservedWrite(current, observedInFlight, writes, edgeUnifi, edgeOnline) && observedInFlight) {
    current = {
      initial: observedInFlight,
      lastObserved: observedInFlight,
      seenInList: true,
      lastProcessedList: writes,
      agedOut: false,
    };
  }
  if (current !== tracked) {
    setTracked(current);
  }

  const resolved = useMemo<ResolvedWriteReceipt | null>(() => {
    if (!current) return null;
    const write = current.lastObserved;
    const classified = classifyUnifiWrite(write, writes ?? [], {
      edgeUnifi,
      agedOut: current.agedOut,
      edgeOnline,
    });
    return { write, classified, agedOut: current.agedOut };
  }, [current, writes, edgeUnifi, edgeOnline]);

  const target = resolveRefreshTarget(resolved);
  const refreshEdge = target?.edge ?? null;
  const refreshKey = target?.key ?? null;

  let activeRefresh = refreshState;
  if (refreshKey && refreshState.key !== refreshKey) {
    activeRefresh = { key: refreshKey, status: "refreshing", error: null, attempt: 1 };
    setRefreshState(activeRefresh);
  } else if (!refreshKey && refreshState.key !== null) {
    activeRefresh = IDLE_REFRESH;
    setRefreshState(IDLE_REFRESH);
  }

  useEffect(() => {
    if (!refreshEdge || !activeRefresh.key || activeRefresh.status !== "refreshing") return;
    let active = true;
    const key = activeRefresh.key;
    const attempt = activeRefresh.attempt;
    void refreshConfirmedInventory(qc, refreshEdge).then((error) => {
      if (!active) return;
      setRefreshState((prev) => {
        if (prev.key !== key || prev.attempt !== attempt) return prev;
        return error !== null
          ? { key, status: "failed", error, attempt }
          : { key, status: "succeeded", error: null, attempt };
      });
    });
    return () => {
      active = false;
    };
  }, [qc, refreshEdge, activeRefresh.key, activeRefresh.status, activeRefresh.attempt]);

  const refreshing = refreshKey !== null && activeRefresh.key === refreshKey && activeRefresh.status === "refreshing";
  const refreshError =
    refreshKey !== null && activeRefresh.key === refreshKey && activeRefresh.status === "failed"
      ? activeRefresh.error
      : null;

  const retryRefresh = useCallback(() => {
    setRefreshState((prev) =>
      prev.key && prev.status === "failed"
        ? { key: prev.key, status: "refreshing", error: null, attempt: prev.attempt + 1 }
        : prev,
    );
  }, []);

  const reconcileRefreshError = useCallback(() => {
    if (!refreshEdge || !refreshKey || activeRefresh.key !== refreshKey || activeRefresh.status !== "failed") {
      return;
    }
    if (findErroredActiveInventoryQuery(qc, refreshEdge) === null) {
      setRefreshState({ key: refreshKey, status: "succeeded", error: null, attempt: activeRefresh.attempt });
    }
  }, [qc, refreshEdge, refreshKey, activeRefresh.key, activeRefresh.status, activeRefresh.attempt]);

  function record(receipt: WriteView, listSnapshot: readonly WriteView[] | undefined) {
    setRefreshState(IDLE_REFRESH);
    setTracked({
      initial: receipt,
      lastObserved: receipt,
      seenInList: false,
      lastProcessedList: listSnapshot,
      agedOut: false,
    });
  }

  const forget = useCallback(() => {
    setTracked(null);
    setRefreshState(IDLE_REFRESH);
  }, []);

  return { resolved, record, forget, refreshing, refreshError, retryRefresh, reconcileRefreshError };
}

function pickActiveReceipt(
  tracked: ResolvedWriteReceipt | null,
  fallbackWrite: WriteView | undefined,
  allWrites: readonly WriteView[] | undefined,
  edgeUnifi: UnifiEdgeStatus | undefined,
  edgeOnline: boolean | undefined,
): ResolvedWriteReceipt | null {
  if (tracked?.classified.inFlight) return tracked;
  if (fallbackWrite) {
    const classified = classifyUnifiWrite(fallbackWrite, allWrites ?? [], { edgeUnifi, edgeOnline });
    if (classified.inFlight || !tracked) {
      return { write: fallbackWrite, classified, agedOut: false };
    }
  }
  return tracked;
}

export interface WriteGuard {
  blocked: boolean;
  reason: string | null;
  /** Identifies which prerequisite read failed, when a dedicated Retry banner is already shown. */
  errorSource?: "status" | "writes" | "profiles";
  /** Only a first read is missing, so there is nothing to warn about yet. */
  loading?: boolean;
}

function checkCapabilityGuard(
  edgeUnifi: UnifiEdgeStatus,
  capability: "groups" | "tags",
): WriteGuard | null {
  const caps = edgeUnifi.last_complete_read?.capabilities;
  const noun = capability === "tags" ? "device tags" : "client groups";
  if (!caps) {
    return {
      blocked: true,
      reason: `Controller ${noun} support was not reported on the last complete read. Refresh controller status before making changes.`,
    };
  }
  if (!caps[capability]) {
    return {
      blocked: true,
      reason: `This UniFi controller did not report ${noun} support on its last complete read.`,
    };
  }
  return null;
}

export function checkWriteGuard(opts: {
  edgeUnifi?: UnifiEdgeStatus;
  statusLoading?: boolean;
  statusError?: unknown;
  writesLoading?: boolean;
  writesError?: unknown;
  profilesLoading?: boolean;
  profilesError?: unknown;
  generation: string;
  capability?: "groups" | "tags";
}): WriteGuard {
  if (opts.statusError) {
    return {
      blocked: true,
      reason: "Cannot verify controller status right now. Retry before making UniFi changes.",
      errorSource: "status",
    };
  }
  if (opts.writesError) {
    return {
      blocked: true,
      reason: "Cannot verify recent UniFi writes right now. Retry before making UniFi changes.",
      errorSource: "writes",
    };
  }
  if (opts.profilesError) {
    return {
      blocked: true,
      reason: "Cannot verify available profiles right now. Retry before making profile changes.",
      errorSource: "profiles",
    };
  }
  const { edgeUnifi } = opts;
  if (!edgeUnifi && opts.statusLoading) {
    return { blocked: true, reason: "Loading the controller status before enabling changes…", loading: true };
  }
  if (!edgeUnifi?.ready) {
    return { blocked: true, reason: "Changes are off until Picket has a recent complete read of this controller." };
  }
  if (opts.writesLoading) {
    return { blocked: true, reason: "Loading recent UniFi writes before enabling changes…", loading: true };
  }
  if (opts.profilesLoading) {
    return { blocked: true, reason: "Loading available profiles before enabling changes…", loading: true };
  }
  if (edgeUnifi.controller.generation !== opts.generation) {
    return {
      blocked: true,
      reason: "The UniFi controller generation changed. Wait for fresh inventory before sending changes.",
    };
  }
  if (opts.capability) {
    const capGuard = checkCapabilityGuard(edgeUnifi, opts.capability);
    if (capGuard) return capGuard;
  }
  return { blocked: false, reason: null };
}

export function UnifiWriteStatusNote({
  write,
  classified,
  profiles,
}: Readonly<{
  write: WriteView;
  classified: ClassifiedUnifiWrite;
  profiles?: readonly ProfileDef[];
}>) {
  const opText = describeWriteOp(write.op, profiles);
  return (
    <Note severity={classified.severity} title={escapeControl(opText)}>
      <p>
        <State tone={classified.tone}>{classified.label}</State> · Requested {relativeTime(write.requested_at)}
        {write.verified_read && write.verified_at ? <> · Confirmed {relativeTime(write.verified_at)}</> : null}
      </p>
      <p>{escapeControl(classified.detail)}</p>
    </Note>
  );
}

export function UnifiWriteHistorySection({
  title = "Controller writes",
  writes,
  allWrites,
  edgeUnifi,
  edgeOnline,
  profiles,
}: Readonly<{
  title?: string;
  writes: readonly WriteView[];
  allWrites: readonly WriteView[];
  edgeUnifi?: UnifiEdgeStatus;
  edgeOnline?: boolean;
  profiles?: readonly ProfileDef[];
}>) {
  const [expanded, setExpanded] = useState(false);

  if (writes.length === 0) return null;
  const visible = expanded ? writes : writes.slice(0, DEFAULT_HISTORY_LIMIT);

  return (
    <Section title={title}>
      {visible.map((w) => {
        const classified = classifyUnifiWrite(w, allWrites, { edgeUnifi, edgeOnline });
        return <UnifiWriteStatusNote key={w.id} write={w} classified={classified} profiles={profiles} />;
      })}
      {writes.length > DEFAULT_HISTORY_LIMIT && (
        <button
          type="button"
          className="text-link"
          onClick={() => setExpanded((prev) => !prev)}
        >
          {expanded ? "Show fewer writes" : `Show all ${writes.length} writes`}
        </button>
      )}
    </Section>
  );
}

function isReceiptSuppressing(kind: ClassifiedUnifiWrite["kind"]): boolean {
  return (
    kind === "queued" ||
    kind === "accepted" ||
    kind === "readback" ||
    kind === "awaiting_activation" ||
    kind === "active"
  );
}

function InventoryRefreshErrorNote({
  error,
  retrying,
  onRetry,
}: Readonly<{
  error: unknown;
  retrying: boolean;
  onRetry: () => void;
}>) {
  if (!error) return null;
  // The outcome of a change: it stays beside a notice that Core can't be reached.
  return (
    <PanelScope>
      <ReadErrorNote
        title="Could not refresh controller inventory"
        prefix="The change was confirmed on the controller, but refreshing inventory failed: "
        error={error}
        retrying={retrying}
        onRetry={onRetry}
      />
    </PanelScope>
  );
}

export interface ClientNetworkInheritanceContext {
  defaultProfile: string | null;
  additionalProfiles: readonly string[];
  loading?: boolean;
  error?: unknown;
  retrying?: boolean;
  onRetry?: () => void;
}

interface ProfileDraft {
  profile: string;
  allowed: string[];
}

interface AcceptedProfileTarget {
  generation: string;
  profile: string;
  allowed: string[];
}

const PROFILE_COPY = {
  device: {
    capability: "tags",
    noun: "device",
    collection: "tags",
    noneDefaultLabel: NONE_PROFILE_LABEL,
    help: "None refuses its DNS, except for an additional profile it asks for by name. Stored in UniFi as the tag Picket:Default:<id>. A change applies once UniFi confirms it and the gateway uses it.",
    conflictError: "Choose a single default profile, or None, to resolve the conflict before saving.",
    queuedNotice: "Profile change queued for UniFi controller",
  },
  client: {
    capability: "groups",
    noun: "client",
    collection: "groups",
    noneDefaultLabel: "Network default",
    help: "Choosing a profile or None replaces the network’s default and additional profiles. Stored in UniFi as the group Picket:Default:<id>. A change applies once UniFi confirms it and the gateway uses it.",
    conflictError: "Choose a single default profile, None or Network default to resolve the conflict before saving.",
    queuedNotice: "Client profile change queued for UniFi controller",
  },
} as const;

const RENAME_COPY = {
  device: {
    title: "Device settings",
    accessibleName: "UniFi device name",
    placeholder: "Model name",
    queuedNotice: "UniFi device rename queued",
    help: "The device’s name in UniFi. Clear it to use the model name. A new name may re-provision the device briefly.",
  },
  client: {
    title: "Client settings",
    accessibleName: "Client name",
    placeholder: "No name in UniFi",
    queuedNotice: "UniFi client rename queued",
    help: "The client’s name in UniFi. Clear it to use the name the client reports.",
  },
} as const;

function resolveProfileDefault(value: string): string | null {
  return value === CONFLICT_PROFILE || !value ? null : value;
}

function findInFlightProfileWrite(
  writes: readonly WriteView[] | undefined,
  edge: string,
  generation: string,
  mac: string | null | undefined,
  edgeUnifi: UnifiEdgeStatus | undefined,
  edgeOnline: boolean | undefined,
): WriteView | undefined {
  if (!mac || !writes) return undefined;
  const lower = mac.toLowerCase();
  return writes.find(
    (w) =>
      w.edge === edge &&
      w.generation === generation &&
      "set_profiles" in w.op &&
      w.op.set_profiles.mac.toLowerCase() === lower &&
      classifyUnifiWrite(w, writes, { edgeUnifi, edgeOnline }).inFlight,
  );
}

function resolveProfileBaseline(
  savedDefault: string,
  savedAllowedNorm: string[],
  accepted: AcceptedProfileTarget | null,
  acceptedActive: boolean,
  existingInFlight: WriteView | undefined,
  refreshingWrite: WriteView | undefined,
): { profile: string; allowed: string[] } {
  if (acceptedActive && accepted) {
    return { profile: accepted.profile, allowed: accepted.allowed };
  }
  const activeWrite = existingInFlight ?? refreshingWrite;
  if (activeWrite && "set_profiles" in activeWrite.op) {
    const profile = activeWrite.op.set_profiles.profile ?? "";
    return {
      profile,
      allowed: normalizeAllowedProfiles(
        activeWrite.op.set_profiles.profile ?? null,
        activeWrite.op.set_profiles.allowed ?? [],
      ),
    };
  }
  return { profile: savedDefault, allowed: savedAllowedNorm };
}

function buildProfileOptions(
  kind: "client" | "device",
  selectedProfile: string,
  profiles: readonly ProfileDef[],
): ChoiceOption[] {
  const options: ChoiceOption[] = [];
  if (selectedProfile === CONFLICT_PROFILE) {
    options.push({ value: CONFLICT_PROFILE, label: "Conflicting defaults (choose one)" });
  }
  if (kind === "client") options.push({ value: "", label: PROFILE_COPY.client.noneDefaultLabel });
  // A UniFi device has no network's profile to fall back on: without one of its own it is refused, as with None.
  const none = kind === "device" && selectedProfile !== NONE_PROFILE ? "" : NONE_PROFILE;
  options.push({ value: none, label: NONE_PROFILE_LABEL });
  for (const p of profiles) {
    if (p.id && p.id !== NONE_PROFILE) {
      options.push(profileChoice(p));
    }
  }
  return options;
}

function findInFlightRenameWrite(
  writes: readonly WriteView[] | undefined,
  kind: "client" | "device",
  edge: string,
  generation: string,
  mac: string | null | undefined,
  edgeUnifi: UnifiEdgeStatus | undefined,
  edgeOnline: boolean | undefined,
): WriteView | undefined {
  if (!mac || !writes) return undefined;
  const lower = mac.toLowerCase();
  return writes.find((w) => {
    if (w.edge !== edge || w.generation !== generation) return false;
    const matches =
      kind === "device"
        ? "rename_device" in w.op && w.op.rename_device.mac.toLowerCase() === lower
        : "rename_client" in w.op && w.op.rename_client.mac.toLowerCase() === lower;
    return matches && classifyUnifiWrite(w, writes, { edgeUnifi, edgeOnline }).inFlight;
  });
}

function resolveRenameBaseline(
  savedName: string,
  accepted: AcceptedRenameTarget | null,
  acceptedActive: boolean,
  existingInFlight: WriteView | undefined,
  refreshingWrite: WriteView | undefined,
): string {
  if (acceptedActive && accepted) return accepted.name;
  const activeWrite = existingInFlight ?? refreshingWrite;
  if (!activeWrite) return savedName;
  if ("rename_device" in activeWrite.op) return activeWrite.op.rename_device.name;
  if ("rename_client" in activeWrite.op) return activeWrite.op.rename_client.name;
  return savedName;
}

/** Why a change can't be sent now. */
function writeRefusal(
  guard: WriteGuard,
  inFlight: boolean,
  inFlightMessage: string,
  refreshBlocked = false,
): string | undefined {
  if (guard.blocked && guard.reason) return guard.reason;
  if (inFlight) return inFlightMessage;
  return refreshBlocked ? "Refresh controller inventory before submitting another change." : undefined;
}

function assertWriteReady(
  guard: WriteGuard,
  inFlight: boolean,
  inFlightMessage: string,
  refreshBlocked = false,
  splitSnapshotBlocked = false,
): void {
  const refusal = writeRefusal(guard, inFlight, inFlightMessage, refreshBlocked);
  if (refusal) throw new Error(refusal);
  if (splitSnapshotBlocked) {
    throw new Error("Refresh inventory and profiles before changing assignments.");
  }
}

function useInventoryChangeSync(opts: {
  sourceKey: string;
  matchesAccepted: boolean;
  hasDraft: boolean;
  inFlight: boolean;
  acceptedGeneration: string | undefined;
  generation: string;
  changedNotice: string;
  onMatched: () => void;
  onDraftReset: (notice: string) => void;
  onClearAccepted: () => void;
}) {
  const [prevSource, setPrevSource] = useState(opts.sourceKey);
  if (opts.sourceKey === prevSource) return;
  const prevGeneration = prevSource.slice(0, prevSource.indexOf("|"));
  const generationChanged = prevGeneration !== opts.generation;
  setPrevSource(opts.sourceKey);
  if (opts.matchesAccepted) {
    opts.onMatched();
    return;
  }
  if (opts.hasDraft && (generationChanged || !opts.inFlight)) {
    opts.onDraftReset(opts.changedNotice);
  }
  if (
    opts.acceptedGeneration &&
    (opts.acceptedGeneration !== opts.generation || !opts.inFlight)
  ) {
    opts.onClearAccepted();
  }
}

function buildProfileWriteBody(opts: {
  edge: string;
  generation: string;
  mac: string;
  selectedProfile: string;
  selectedAllowed: readonly string[];
  conflictError: string;
}): { body: WriteBody; desiredAllowed: string[] } {
  if (opts.selectedProfile === CONFLICT_PROFILE) {
    throw new Error(opts.conflictError);
  }
  const desiredProfile = opts.selectedProfile || null;
  const desiredAllowed = normalizeAllowedProfiles(desiredProfile, opts.selectedAllowed);
  return {
    desiredAllowed,
    body: {
      edge: opts.edge,
      generation: opts.generation,
      op: {
        set_profiles: {
          mac: opts.mac,
          profile: desiredProfile,
          allowed: desiredAllowed,
        },
      },
    },
  };
}

function buildRenameWriteBody(opts: {
  kind: "client" | "device";
  edge: string;
  generation: string;
  mac: string;
  name: string;
}): WriteBody {
  return {
    edge: opts.edge,
    generation: opts.generation,
    op:
      opts.kind === "device"
        ? { rename_device: { mac: opts.mac, name: opts.name } }
        : { rename_client: { mac: opts.mac, name: opts.name } },
  };
}

function formatProfileDisplayName(profiles: readonly ProfileDef[], id: string | null | undefined): string {
  if (!id) return "Unassigned";
  if (id === NONE_PROFILE) return "None";
  return escapeControl(profiles.find((p) => p.id === id)?.name || id);
}

function findMissingProfileIds(
  savedProfiles: readonly string[],
  savedAllowed: readonly string[],
  profiles: readonly ProfileDef[],
  checkEnabled: boolean,
): string[] {
  if (!checkEnabled) return [];
  const known = new Set<string>();
  for (const p of profiles) {
    if (p.id) known.add(p.id);
  }
  const missing = new Set<string>();
  for (const id of [...savedProfiles, ...savedAllowed]) {
    if (id && id !== NONE_PROFILE && !known.has(id)) {
      missing.add(id);
    }
  }
  return [...missing].sort((a, b) => a.localeCompare(b));
}

function PrerequisiteReadNotices({
  statusError,
  statusRetrying = false,
  onRetryStatus,
  writesError,
  writesRetrying = false,
  onRetryWrites,
  profilesError,
  profilesRetrying = false,
  onRetryProfiles,
}: Readonly<{
  statusError?: unknown;
  statusRetrying?: boolean;
  onRetryStatus?: () => void;
  writesError?: unknown;
  writesRetrying?: boolean;
  onRetryWrites?: () => void;
  profilesError?: unknown;
  profilesRetrying?: boolean;
  onRetryProfiles?: () => void;
}>) {
  return (
    <>
      {Boolean(statusError) && onRetryStatus && (
        <ReadErrorNote
          title="Could not verify controller status"
          prefix="UniFi changes are disabled until controller status can be read: "
          error={statusError}
          retrying={statusRetrying}
          onRetry={onRetryStatus}
        />
      )}
      {Boolean(writesError) && onRetryWrites && (
        <ReadErrorNote
          title="Could not read recent UniFi writes"
          prefix="Changes are disabled until pending write history can be checked: "
          error={writesError}
          retrying={writesRetrying}
          onRetry={onRetryWrites}
        />
      )}
      {Boolean(profilesError) && onRetryProfiles && (
        <ReadErrorNote
          title="Could not load profile catalogue"
          prefix="Profile changes are disabled until available profiles can be read: "
          error={profilesError}
          retrying={profilesRetrying}
          onRetry={onRetryProfiles}
        />
      )}
    </>
  );
}

function SplitSnapshotNotice({
  missingIds,
  noun,
  refreshing,
  onRefresh,
}: Readonly<{
  missingIds: readonly string[];
  noun: string;
  refreshing: boolean;
  onRefresh: () => void;
}>) {
  if (missingIds.length === 0) return null;
  return (
    <Note severity="warning" title="Profile catalogue and controller inventory are out of sync">
      <p>
        This {noun} currently references profile{" "}
        {missingIds.length === 1 ? "ID" : "IDs"} not present in the loaded profile list (
        {missingIds.map((id) => escapeControl(id)).join(", ")}). Refresh inventory and profiles before saving so
        unknown memberships are not silently submitted or dropped.
      </p>
      <div className="live-banner-actions">
        <button type="button" className="action secondary" disabled={refreshing} onClick={onRefresh}>
          {refreshing ? "Refreshing…" : "Refresh inventory and profiles"}
        </button>
      </div>
    </Note>
  );
}

/** What a client without a default profile of its own gets. Nothing is claimed until the network’s profiles are known. */
function inheritedProfiles(context: ClientNetworkInheritanceContext | undefined, profiles: readonly ProfileDef[]) {
  if (!context || context.loading || context.error) return undefined;
  const id = context.defaultProfile;
  const profile = profiles.find((p) => p.id === id);
  return {
    name: formatProfileDisplayName(profiles, id),
    label: profile && <ProfileLabel profile={profile} />,
    additional: context.additionalProfiles,
  };
}

function DefaultProfileField({
  kind,
  isGateway,
  value,
  options,
  inherited,
  disabled,
  onChange,
}: Readonly<{
  kind: "client" | "device";
  isGateway: boolean;
  value: string;
  options: readonly ChoiceOption[];
  inherited: ReturnType<typeof inheritedProfiles>;
  disabled: boolean;
  onChange: (next: string) => void;
}>) {
  const label = "Default profile";
  const choice = (
    <Choice
      label={label}
      value={value}
      options={options}
      inherited={
        inherited && (
          <>
            {inherited.label ?? inherited.name} <small className="muted">from the network</small>
          </>
        )
      }
      disabled={disabled}
      onChange={onChange}
    />
  );
  const { help, noneDefaultLabel } = PROFILE_COPY[kind];
  if (kind === "device") {
    return (
      <Field label={label} help={isGateway ? `${GATEWAY_OWN_TRAFFIC_NOTE} ${help}` : help}>
        {choice}
      </Field>
    );
  }
  return (
    <InheritedField
      label={label}
      help={help}
      source={value && disabled ? "Overridden" : noneDefaultLabel}
      baseline={inherited?.name}
      reset={value && !disabled ? () => onChange("") : undefined}
    >
      {choice}
    </InheritedField>
  );
}

function WriteGuardAndInventoryNotices({
  guard,
  guardTitle,
  inventoryNotice,
  hideGuardForErrorNote = false,
}: Readonly<{
  guard: WriteGuard;
  guardTitle: string;
  inventoryNotice: string;
  hideGuardForErrorNote?: boolean;
}>) {
  return (
    <>
      {guard.blocked && guard.reason && !guard.loading && !hideGuardForErrorNote && (
        <Note severity="warning" title={guardTitle}>
          <p>{guard.reason}</p>
        </Note>
      )}
      {inventoryNotice && (
        <Note title="Inventory updated">
          <p>{inventoryNotice}</p>
        </Note>
      )}
    </>
  );
}

function ProfileAllowedChoice({
  profiles,
  selectedProfile,
  selectedAllowed,
  inherited,
  canEdit,
  onChange,
}: Readonly<{
  profiles: readonly ProfileDef[];
  selectedProfile: string;
  selectedAllowed: readonly string[];
  /** The network’s own, which also apply while the default profile is the network’s. */
  inherited: readonly string[];
  canEdit: boolean;
  onChange: (nextAllowed: string[]) => void;
}>) {
  const label = "Additional profiles";
  const options = profiles
    .filter((p) => p.id && p.id !== NONE_PROFILE && p.id !== selectedProfile)
    .map(profileChoice);
  return (
    <Field
      label={label}
      help="Other profiles this device can request by name, in the DoH URL or the DoT server name. The default profile stays the same."
    >
      <MultiChoice
        noun="profiles"
        label={label}
        value={selectedAllowed}
        options={options}
        disabled={!canEdit || options.length === 0}
        onChange={onChange}
      />
      {inherited.length > 0 && (
        <small className="muted">
          Also from the network: <ProfileNames ids={inherited} profiles={profiles} />
        </small>
      )}
    </Field>
  );
}

function isProfileAcceptedMatch(
  accepted: AcceptedProfileTarget | null,
  generation: string,
  savedDefault: string,
  savedAllowedNorm: readonly string[],
): boolean {
  return (
    accepted?.generation === generation &&
    savedDefault === accepted.profile &&
    sameStringList(savedAllowedNorm, accepted.allowed)
  );
}

function isRenameAcceptedMatch(
  accepted: AcceptedRenameTarget | null,
  kind: "client" | "device",
  generation: string,
  savedName: string,
): boolean {
  if (accepted?.generation !== generation) return false;
  return savedName === accepted.name || (kind === "device" && accepted.name === "");
}

function isAcceptedReceiptActive(
  acceptedGeneration: string | undefined,
  generation: string,
  resolved: ResolvedWriteReceipt | null,
): boolean {
  return (
    acceptedGeneration === generation &&
    resolved !== null &&
    isReceiptSuppressing(resolved.classified.kind)
  );
}

function isProfileDraftDirty(
  draft: ProfileDraft | null,
  selectedProfile: string,
  selectedAllowed: readonly string[],
  baseline: { profile: string; allowed: readonly string[] },
): boolean {
  if (draft === null) return false;
  return selectedProfile !== baseline.profile || !sameStringList(selectedAllowed, baseline.allowed);
}

function ConflictingDefaultProfilesNote({
  savedProfiles,
  profiles,
  noun,
  collection,
  noneDefaultLabel,
}: Readonly<{
  savedProfiles: readonly string[];
  profiles: readonly ProfileDef[];
  noun: string;
  collection: string;
  noneDefaultLabel: string;
}>) {
  if (savedProfiles.length <= 1) return null;
  return (
    <Note severity="warning" title="Conflicting default profiles">
      <p>
        This {noun} currently belongs to multiple <code>Picket:Default:*</code> {collection} (
        {savedProfiles.map((p) => escapeControl(nameIn(profiles, p))).join(", ")}). Choose one default profile
        {noneDefaultLabel === NONE_PROFILE_LABEL ? " or None" : `, None or ${noneDefaultLabel}`} before saving changes.
      </p>
    </Note>
  );
}

function hasDedicatedErrorNote(
  guard: WriteGuard,
  handlers: { onRetryStatus?: () => void; onRetryWrites?: () => void; onRetryProfiles?: () => void },
): boolean {
  if (guard.errorSource === "status") return Boolean(handlers.onRetryStatus);
  if (guard.errorSource === "writes") return Boolean(handlers.onRetryWrites);
  if (guard.errorSource === "profiles") return Boolean(handlers.onRetryProfiles);
  return false;
}

function UnifiProfileAssignmentSection({
  kind,
  isGateway = false,
  edge,
  generation,
  mac,
  savedProfiles,
  savedAllowed,
  profiles,
  profilesLoaded = true,
  profilesLoading = false,
  profilesError,
  profilesRetrying = false,
  onRetryProfiles,
  writes,
  writesLoading = false,
  writesError,
  edgeUnifi,
  statusLoading,
  statusError,
  onRefreshInventory,
  inventoryRefreshing = false,
  edgeOnline,
  networkContext,
  note,
  shownReason,
}: Readonly<{
  kind: "client" | "device";
  isGateway?: boolean;
  edge: string;
  generation: string;
  mac: string | null | undefined;
  savedProfiles: readonly string[];
  savedAllowed: readonly string[];
  profiles: readonly ProfileDef[];
  profilesLoaded?: boolean;
  profilesLoading?: boolean;
  profilesError?: unknown;
  profilesRetrying?: boolean;
  onRetryProfiles?: () => void;
  writes: readonly WriteView[] | undefined;
  writesLoading?: boolean;
  writesError?: unknown;
  edgeUnifi?: UnifiEdgeStatus;
  statusLoading?: boolean;
  statusError?: unknown;
  onRefreshInventory?: () => void;
  inventoryRefreshing?: boolean;
  edgeOnline?: boolean;
  networkContext?: ClientNetworkInheritanceContext;
  /** Above the profiles. */
  note?: ReactNode;
  /** Why nothing can be changed, when the name’s section above already says so. */
  shownReason?: string | null;
}>) {
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  const postWrite = usePostUnifiWrite();
  const copy = PROFILE_COPY[kind];

  const hasDefaultConflict = savedProfiles.length > 1;
  const savedDefault = hasDefaultConflict ? CONFLICT_PROFILE : (savedProfiles[0] ?? "");
  const savedAllowedNorm = useMemo(
    () => normalizeAllowedProfiles(resolveProfileDefault(savedDefault), savedAllowed),
    [savedDefault, savedAllowed],
  );
  const sourceKey = `${generation}|${savedDefault}|${savedAllowedNorm.join(",")}`;

  const [draft, setDraft] = useState<ProfileDraft | null>(null);
  const [accepted, setAccepted] = useState<AcceptedProfileTarget | null>(null);
  const [inventoryNotice, setInventoryNotice] = useState("");

  const existingInFlight = useMemo(
    () => findInFlightProfileWrite(writes, edge, generation, mac, edgeUnifi, edgeOnline),
    [writes, edge, generation, mac, edgeUnifi, edgeOnline],
  );
  const tracked = useTrackedWriteReceipt(writes, edgeUnifi, edgeOnline, existingInFlight);
  const activeReceipt = pickActiveReceipt(tracked.resolved, existingInFlight, writes, edgeUnifi, edgeOnline);
  const inFlight = Boolean(activeReceipt?.classified.inFlight);

  useInventoryChangeSync({
    sourceKey,
    matchesAccepted: isProfileAcceptedMatch(accepted, generation, savedDefault, savedAllowedNorm),
    hasDraft: draft !== null,
    inFlight,
    acceptedGeneration: accepted?.generation,
    generation,
    changedNotice: "Controller inventory changed; fields were refreshed to the latest values.",
    onMatched: () => {
      setDraft(null);
      setAccepted(null);
      setInventoryNotice("");
      tracked.reconcileRefreshError();
    },
    onDraftReset: (notice) => {
      setDraft(null);
      setInventoryNotice(notice);
    },
    onClearAccepted: () => setAccepted(null),
  });

  const acceptedActive = isAcceptedReceiptActive(accepted?.generation, generation, tracked.resolved);
  const refreshingWrite = tracked.refreshing || tracked.refreshError ? tracked.resolved?.write : undefined;
  const baseline = resolveProfileBaseline(
    savedDefault,
    savedAllowedNorm,
    accepted,
    acceptedActive,
    existingInFlight,
    refreshingWrite,
  );
  const selectedProfile = draft?.profile ?? baseline.profile;
  const selectedAllowedRaw = draft?.allowed ?? baseline.allowed;
  const selectedAllowed = normalizeAllowedProfiles(resolveProfileDefault(selectedProfile), selectedAllowedRaw);

  const missingProfileIds = useMemo(
    () => findMissingProfileIds(savedProfiles, savedAllowedNorm, profiles, profilesLoaded && !profilesLoading && !profilesError),
    [savedProfiles, savedAllowedNorm, profiles, profilesLoaded, profilesLoading, profilesError],
  );
  const splitSnapshotBlocked = missingProfileIds.length > 0;

  const guard = checkWriteGuard({
    edgeUnifi,
    statusLoading,
    statusError,
    writesLoading,
    writesError,
    profilesLoading,
    profilesError,
    generation,
    capability: copy.capability,
  });
  const refreshBlocked = tracked.refreshing || Boolean(tracked.refreshError);
  const canEdit = Boolean(mac) && !guard.blocked && !inFlight && !refreshBlocked && !splitSnapshotBlocked;
  const dirty = isProfileDraftDirty(draft, selectedProfile, selectedAllowed, baseline);
  const profileOptions = buildProfileOptions(kind, selectedProfile, profiles);

  const inherited = inheritedProfiles(networkContext, profiles);

  function handleRefreshSync() {
    if (onRetryProfiles) onRetryProfiles();
    else void qc.invalidateQueries({ queryKey: ["config", "profiles"] });
    if (onRefreshInventory) onRefreshInventory();
    else void qc.invalidateQueries({ queryKey: ["unifi"] });
  }

  async function saveProfiles() {
    if (!mac) return;
    assertWriteReady(
      guard,
      inFlight,
      "A profile change is already waiting on the UniFi controller.",
      refreshBlocked,
      splitSnapshotBlocked,
    );
    const { body, desiredAllowed } = buildProfileWriteBody({
      edge,
      generation,
      mac,
      selectedProfile,
      selectedAllowed,
      conflictError: copy.conflictError,
    });
    const listSnapshot = writes;
    try {
      const receipt = await postWrite.mutateAsync(body);
      setInventoryNotice("");
      setAccepted({ generation, profile: selectedProfile, allowed: desiredAllowed });
      setDraft({ profile: selectedProfile, allowed: desiredAllowed });
      tracked.record(receipt, listSnapshot);
      notify(copy.queuedNotice);
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  function handleDefaultProfileChange(next: string) {
    if (!canEdit) return;
    setInventoryNotice("");
    setDraft({
      profile: next,
      allowed: normalizeAllowedProfiles(resolveProfileDefault(next), selectedAllowedRaw),
    });
  }

  function handleAllowedChange(nextAllowed: string[]) {
    setInventoryNotice("");
    setDraft({
      profile: selectedProfile,
      allowed: nextAllowed,
    });
  }

  return (
    <Section title={isGateway ? "Gateway’s own profiles" : "Profiles"}>
      {note}
      <ConflictingDefaultProfilesNote
        savedProfiles={savedProfiles}
        profiles={profiles}
        noun={copy.noun}
        collection={copy.collection}
        noneDefaultLabel={copy.noneDefaultLabel}
      />
      <PrerequisiteReadNotices
        profilesError={profilesError}
        profilesRetrying={profilesRetrying}
        onRetryProfiles={onRetryProfiles}
      />
      <SplitSnapshotNotice
        missingIds={missingProfileIds}
        noun={copy.noun}
        refreshing={profilesRetrying || inventoryRefreshing}
        onRefresh={handleRefreshSync}
      />
      <WriteGuardAndInventoryNotices
        guard={guard}
        guardTitle="UniFi changes unavailable"
        inventoryNotice={inventoryNotice}
        hideGuardForErrorNote={guard.reason === shownReason || hasDedicatedErrorNote(guard, { onRetryProfiles })}
      />
      {Boolean(networkContext?.error) && networkContext?.onRetry && (
        <ReadErrorNote
          title="Could not load inherited network profiles"
          error={networkContext.error}
          retrying={Boolean(networkContext.retrying)}
          onRetry={networkContext.onRetry}
        />
      )}
      {activeReceipt && (
        <UnifiWriteStatusNote
          write={activeReceipt.write}
          classified={activeReceipt.classified}
          profiles={profiles}
        />
      )}
      <InventoryRefreshErrorNote
        error={tracked.refreshError}
        retrying={tracked.refreshing}
        onRetry={tracked.retryRefresh}
      />
      <InlineEdit
        dirty={dirty}
        submitDisabled={!canEdit}
        saving={postWrite.isPending}
        cancel={() => {
          setDraft(null);
          setInventoryNotice("");
        }}
        apply={saveProfiles}
        submit="Queue UniFi change"
      >
        <fieldset disabled={!canEdit}>
          <DefaultProfileField
            kind={kind}
            isGateway={isGateway}
            value={selectedProfile}
            options={profileOptions}
            inherited={inherited}
            disabled={!canEdit}
            onChange={handleDefaultProfileChange}
          />
          <ProfileAllowedChoice
            profiles={profiles}
            selectedProfile={selectedProfile}
            selectedAllowed={selectedAllowed}
            inherited={selectedProfile === "" ? (inherited?.additional ?? []) : []}
            canEdit={canEdit}
            onChange={handleAllowedChange}
          />
        </fieldset>
      </InlineEdit>
    </Section>
  );
}

interface AcceptedRenameTarget {
  generation: string;
  name: string;
}

export type UnifiRename = ReturnType<typeof useUnifiRename>;

/**
 * Renaming one UniFi client or device. The inspector's title and its settings section share one of
 * these, so either one shows and respects a rename the other has queued.
 */
export function useUnifiRename({
  kind,
  target,
  shownName,
  writes,
  writesLoading = false,
  writesError,
  edgeUnifi,
  statusLoading,
  statusError,
  edgeOnline,
}: Readonly<{
  kind: "client" | "device";
  /** Undefined until its inventory record is loaded; nothing can be renamed then. */
  target: Pick<UnifiClientView | UnifiDeviceView, "edge" | "generation" | "mac" | "name"> | undefined;
  /** What the title shows for an object without a name of its own. */
  shownName?: string;
  writes: readonly WriteView[] | undefined;
  writesLoading?: boolean;
  writesError?: unknown;
  edgeUnifi?: UnifiEdgeStatus;
  statusLoading?: boolean;
  statusError?: unknown;
  edgeOnline?: boolean;
}>) {
  const { notify } = useLiveSession();
  const postWrite = usePostUnifiWrite();
  const edge = target?.edge ?? "";
  const generation = target?.generation ?? "";
  const mac = target?.mac;
  const savedName = target?.name ?? "";

  const scope = `${edge}:${mac ?? ""}`;
  const [prevScope, setPrevScope] = useState(scope);
  const [draftName, setDraftName] = useState<string | null>(null);
  const [accepted, setAccepted] = useState<AcceptedRenameTarget | null>(null);
  const [inventoryNotice, setInventoryNotice] = useState("");
  const [fieldError, setFieldError] = useState("");

  const existingInFlight = useMemo(
    () => findInFlightRenameWrite(writes, kind, edge, generation, mac, edgeUnifi, edgeOnline),
    [writes, kind, edge, generation, mac, edgeUnifi, edgeOnline],
  );
  const tracked = useTrackedWriteReceipt(writes, edgeUnifi, edgeOnline, existingInFlight);
  const activeReceipt = pickActiveReceipt(tracked.resolved, existingInFlight, writes, edgeUnifi, edgeOnline);
  const inFlight = Boolean(activeReceipt?.classified.inFlight);

  useInventoryChangeSync({
    sourceKey: `${generation}|${savedName}`,
    matchesAccepted: isRenameAcceptedMatch(accepted, kind, generation, savedName),
    hasDraft: draftName !== null,
    inFlight,
    acceptedGeneration: accepted?.generation,
    generation,
    changedNotice: "Controller inventory changed; name was refreshed to the latest value.",
    onMatched: () => {
      setDraftName(null);
      setAccepted(null);
      setInventoryNotice("");
      setFieldError("");
      tracked.reconcileRefreshError();
    },
    onDraftReset: (notice) => {
      setDraftName(null);
      setFieldError("");
      setInventoryNotice(notice);
    },
    onClearAccepted: () => setAccepted(null),
  });

  // The record can load later, or an address can move to another device: none of this applies to that one.
  if (scope !== prevScope) {
    setPrevScope(scope);
    setDraftName(null);
    setAccepted(null);
    setInventoryNotice("");
    setFieldError("");
    tracked.forget();
  }

  const acceptedActive = isAcceptedReceiptActive(accepted?.generation, generation, tracked.resolved);
  const refreshingWrite = tracked.refreshing || tracked.refreshError ? tracked.resolved?.write : undefined;
  const baselineName = resolveRenameBaseline(savedName, accepted, acceptedActive, existingInFlight, refreshingWrite);
  const value = draftName ?? baselineName;
  const guard = checkWriteGuard({ edgeUnifi, statusLoading, statusError, writesLoading, writesError, generation });
  const refreshBlocked = tracked.refreshing || Boolean(tracked.refreshError);
  const canEdit = Boolean(mac) && !guard.blocked && !inFlight && !refreshBlocked;
  const saving = postWrite.isPending;
  const refusal = writeRefusal(
    guard,
    inFlight || saving,
    "A rename request is already waiting on the UniFi controller.",
    refreshBlocked,
  );

  async function send(name: string, onFieldError: (message: string) => void = () => {}) {
    if (!mac) return;
    if (refusal) throw new Error(refusal);
    const validationError = validateUnifiName(name);
    if (validationError) {
      onFieldError(validationError);
      throw new Error(validationError);
    }
    const listSnapshot = writes;
    try {
      const receipt = await postWrite.mutateAsync(buildRenameWriteBody({ kind, edge, generation, mac, name }));
      setInventoryNotice("");
      setAccepted({ generation, name });
      setDraftName(name);
      tracked.record(receipt, listSnapshot);
      notify(RENAME_COPY[kind].queuedNotice);
    } catch (e) {
      const fb = mapWriteError(e);
      onFieldError(fb.fields["op.name"] ?? "");
      throw new Error(fb.message, { cause: e });
    }
  }

  const title: Rename | undefined = mac
    ? { id: scope, name: baselineName || shownName || "", save: (name) => send(name), queued: true, refusal }
    : undefined;

  return {
    kind,
    title,
    value,
    dirty: draftName !== null && value.trim() !== baselineName,
    canEdit,
    saving,
    inFlight,
    guard,
    activeReceipt,
    tracked,
    inventoryNotice,
    fieldError,
    change: (name: string) => {
      setInventoryNotice("");
      setFieldError("");
      setDraftName(name);
    },
    cancel: () => {
      setDraftName(null);
      setFieldError("");
      setInventoryNotice("");
    },
    submit: () => {
      setFieldError("");
      return send(value.trim(), setFieldError);
    },
  };
}

function UnifiRenameSection({
  rename,
  isGateway,
  writesError,
  writesRetrying,
  onRetryWrites,
  statusError,
  statusRetrying,
  onRetryStatus,
}: Readonly<{
  rename: UnifiRename;
  isGateway?: boolean;
  writesError?: unknown;
  writesRetrying?: boolean;
  onRetryWrites?: () => void;
  statusError?: unknown;
  statusRetrying?: boolean;
  onRetryStatus?: () => void;
}>) {
  const { guard, activeReceipt, tracked } = rename;
  const copy = RENAME_COPY[rename.kind];

  return (
    <Section title={isGateway ? "UniFi device" : copy.title}>
      <PrerequisiteReadNotices
        statusError={statusError}
        statusRetrying={statusRetrying}
        onRetryStatus={onRetryStatus}
        writesError={writesError}
        writesRetrying={writesRetrying}
        onRetryWrites={onRetryWrites}
      />
      <WriteGuardAndInventoryNotices
        guard={guard}
        guardTitle="UniFi changes unavailable"
        inventoryNotice={rename.inventoryNotice}
        hideGuardForErrorNote={hasDedicatedErrorNote(guard, { onRetryStatus, onRetryWrites })}
      />
      {activeReceipt && (
        <UnifiWriteStatusNote write={activeReceipt.write} classified={activeReceipt.classified} />
      )}
      <InventoryRefreshErrorNote
        error={tracked.refreshError}
        retrying={tracked.refreshing}
        onRetry={tracked.retryRefresh}
      />
      <InlineEdit
        dirty={rename.dirty}
        submitDisabled={!rename.canEdit}
        saving={rename.saving}
        cancel={rename.cancel}
        apply={rename.submit}
        submit="Rename in UniFi"
      >
        {/* A gateway has a name of its own in Picket, in the settings above. */}
        <Field label={isGateway ? copy.accessibleName : "Name"} help={copy.help} error={rename.fieldError}>
          <SettingInput
            aria-label={copy.accessibleName}
            value={rename.value}
            maxLength={MAX_UNIFI_NAME_BYTES}
            disabled={!rename.canEdit}
            placeholder={copy.placeholder}
            onChange={(e) => rename.change(e.target.value)}
          />
        </Field>
      </InlineEdit>
    </Section>
  );
}

/** The settings of one UniFi client or device: its name first, as on every other resource, then its profiles. */
export function UnifiMemberSettings({
  rename,
  member,
  writesRetrying,
  onRetryWrites,
  statusRetrying,
  onRetryStatus,
  ...reads
}: Readonly<
  {
    rename: UnifiRename;
    member: UnifiClientView | UnifiDeviceView;
    writesRetrying?: boolean;
    onRetryWrites?: () => void;
    statusRetrying?: boolean;
    onRetryStatus?: () => void;
  } & Omit<
    Parameters<typeof UnifiProfileAssignmentSection>[0],
    "kind" | "edge" | "generation" | "mac" | "savedProfiles" | "savedAllowed" | "shownReason"
  >
>) {
  return (
    <>
      <UnifiRenameSection
        rename={rename}
        isGateway={reads.isGateway}
        writesError={reads.writesError}
        writesRetrying={writesRetrying}
        onRetryWrites={onRetryWrites}
        statusError={reads.statusError}
        statusRetrying={statusRetrying}
        onRetryStatus={onRetryStatus}
      />
      <UnifiProfileAssignmentSection
        key={`${member.edge}:${member.mac ?? member.id ?? ""}`}
        {...reads}
        kind={rename.kind}
        edge={member.edge}
        generation={member.generation}
        mac={member.mac}
        savedProfiles={member.profiles}
        savedAllowed={member.allowed}
        shownReason={rename.guard.reason}
      />
    </>
  );
}

interface LeftBehindGroup {
  id: string;
  name: string;
  profile: string | null;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function nonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value ? value : null;
}

function parseLeftBehindGroup(item: unknown): LeftBehindGroup | null {
  const rec = asRecord(item);
  const id = nonEmptyString(rec?.id);
  if (!id) return null;
  return {
    id,
    name: nonEmptyString(rec?.name) ?? id,
    profile: nonEmptyString(rec?.profile),
  };
}

function parseLeftBehindDetails(alert: Alert): {
  edge: string;
  generation: string;
  mac: string;
  groups: LeftBehindGroup[];
} {
  const details = asRecord(alert.details);
  const rawGroups = Array.isArray(details?.groups) ? details.groups : [];
  return {
    edge: nonEmptyString(details?.edge) ?? alert.edge ?? "",
    generation: typeof details?.generation === "string" ? details.generation : "",
    mac: typeof details?.mac === "string" ? details.mac : "",
    groups: rawGroups.map(parseLeftBehindGroup).filter((g): g is LeftBehindGroup => g !== null),
  };
}

function LeftBehindGroupRow({
  edge,
  edgeLabel,
  generation,
  mac,
  group,
  alertOpen,
  guard,
  writes,
  edgeUnifi,
  edgeOnline,
}: Readonly<{
  edge: string;
  edgeLabel: string;
  generation: string;
  mac: string;
  group: LeftBehindGroup;
  alertOpen: boolean;
  guard: WriteGuard;
  writes: readonly WriteView[] | undefined;
  edgeUnifi?: UnifiEdgeStatus;
  edgeOnline?: boolean;
}>) {
  const { notify } = useLiveSession();
  const postWrite = usePostUnifiWrite();
  const matchingWrite = useMemo(
    () =>
      (writes ?? []).find(
        (w) => w.generation === generation && writeMatchesMember(w, edge, mac, group.id),
      ),
    [writes, generation, edge, mac, group.id],
  );
  const matchingInFlight =
    matchingWrite && classifyUnifiWrite(matchingWrite, writes ?? [], { edgeUnifi, edgeOnline }).inFlight
      ? matchingWrite
      : undefined;
  const tracked = useTrackedWriteReceipt(writes, edgeUnifi, edgeOnline, matchingInFlight);

  const activeReceipt = pickActiveReceipt(tracked.resolved, matchingWrite, writes, edgeUnifi, edgeOnline);

  // Block while a removal for this generation is in flight (including controller readback awaiting
  // a complete read), awaiting gateway activation, or currently active (confirmed absent in the
  // gateway's live snapshot). If a removed membership reappears and the alert reopens, Core marks
  // the old confirmed write inactive so the operator can remove it again.
  const alreadyQueuedOrActive =
    activeReceipt?.write.generation === generation &&
    isReceiptSuppressing(activeReceipt.classified.kind);
  const refreshBlocked = tracked.refreshing || Boolean(tracked.refreshError);
  // Keep <Action> mounted while postWrite is in flight so it can display rejection errors in its dialog.
  const blocked = !alertOpen || guard.blocked || alreadyQueuedOrActive || refreshBlocked;

  async function removeMember() {
    assertWriteReady(
      guard,
      Boolean(activeReceipt?.classified.inFlight),
      "A membership removal is already waiting on the UniFi controller.",
      refreshBlocked,
    );
    const listSnapshot = writes;
    try {
      const receipt = await postWrite.mutateAsync({
        edge,
        generation,
        op: { remove_member: { mac, group: group.id } },
      });
      tracked.record(receipt, listSnapshot);
      notify("Membership removal queued for UniFi controller");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <li className="live-card">
      <div className="row">
        <span>
          <strong>{escapeControl(group.name)}</strong> ·{" "}
          {group.profile ? (
            <ProfileName id={group.profile} />
          ) : (
            <span>No profile</span>
          )}
        </span>
        {blocked ? (
          <button type="button" className="action secondary" disabled>
            Remove from group
          </button>
        ) : (
          <Action
            label="Remove from group"
            title="Remove from group?"
            submit="Send to UniFi"
            apply={removeMember}
          >
            <p>
              Changes apply on the UniFi controller of gateway <strong>{escapeControl(edgeLabel)}</strong>, including
              other applications that use it.
            </p>
            <p>
              Remove client <code>{escapeControl(mac)}</code> from <strong>{escapeControl(group.name)}</strong>. Its
              other groups stay unchanged.
            </p>
          </Action>
        )}
      </div>
      {activeReceipt && (
        <UnifiWriteStatusNote write={activeReceipt.write} classified={activeReceipt.classified} />
      )}
      <InventoryRefreshErrorNote
        error={tracked.refreshError}
        retrying={tracked.refreshing}
        onRetry={tracked.retryRefresh}
      />
    </li>
  );
}

export function UnifiLeftBehindMemberships({
  alert,
  edges,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
}>) {
  const { edge, generation, mac, groups } = parseLeftBehindDetails(alert);
  const statusQuery = useControllerStatus();
  const writesQuery = useUnifiWrites(edge || undefined, { enabled: Boolean(edge) });
  const edgeUnifi = statusQuery.data?.edges.find((e) => e.edge === edge);
  const edgeInfo = edges?.find((e) => e.id === edge);
  const edgeLabel = edgeInfo?.name || edgeUnifi?.name || edge;
  const edgeOnline = edgeInfo?.status?.online;
  const alertOpen = alert.state === "open";
  const onRetryStatus = () => void statusQuery.refetch();
  const onRetryWrites = () => void writesQuery.refetch();

  const guard = checkWriteGuard({
    edgeUnifi,
    statusLoading: statusQuery.isPending,
    statusError: statusQuery.error,
    writesLoading: writesQuery.isPending,
    writesError: writesQuery.error,
    generation,
    capability: "groups",
  });

  if (!edge || !generation || !mac) {
    return (
      <Section title="Left-behind client memberships">
        <p>This alert does not include enough controller details to remove group memberships safely.</p>
      </Section>
    );
  }

  const showGenericGuard = alertOpen && guard.blocked && guard.reason && !guard.loading && !hasDedicatedErrorNote(guard, { onRetryStatus, onRetryWrites });

  return (
    <Section title="Left-behind client memberships">
      <p>
        Client <code>{escapeControl(mac)}</code> has no saved or active record on gateway{" "}
        <strong>{escapeControl(edgeLabel)}</strong>. Left-behind group memberships may still apply if the device
        reconnects.
      </p>
      {!alertOpen && (
        <Note title="Alert resolved">
          <p>Membership removals are disabled while this alert is resolved.</p>
        </Note>
      )}
      {alertOpen && (
        <PrerequisiteReadNotices
          statusError={statusQuery.error}
          statusRetrying={statusQuery.isFetching}
          onRetryStatus={onRetryStatus}
          writesError={writesQuery.error}
          writesRetrying={writesQuery.isFetching}
          onRetryWrites={onRetryWrites}
        />
      )}
      {showGenericGuard && (
        <Note severity="warning" title="UniFi removals unavailable">
          <p>{guard.reason}</p>
        </Note>
      )}
      {groups.length === 0 ? (
        <p>No left-behind client groups recorded on this alert.</p>
      ) : (
        <ul className="plain-list">
          {groups.map((g) => (
            <LeftBehindGroupRow
              key={g.id}
              edge={edge}
              edgeLabel={edgeLabel}
              generation={generation}
              mac={mac}
              group={g}
              alertOpen={alertOpen}
              guard={guard}
              writes={writesQuery.data}
              edgeUnifi={edgeUnifi}
              edgeOnline={edgeOnline}
            />
          ))}
        </ul>
      )}
    </Section>
  );
}
