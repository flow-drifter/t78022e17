import { useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useControllerStatus, usePostUnifiWrite, useUnifiWrites } from "@/api/queries/unifi";
import type { Alert, EdgeView, ProfileDef, UnifiEdgeStatus, WriteBody, WriteView } from "@/api/types";
import {
  classifyUnifiWrite,
  describeWriteOp,
  MAX_UNIFI_NAME_BYTES,
  MAX_WRITES_LISTED,
  normalizeAllowedProfiles,
  validateUnifiName,
  writeMatchesMember,
  type ClassifiedUnifiWrite,
} from "@/features/unifi/writes";
import { escapeControl } from "@/lib/text";
import { Action, Choice, InlineEdit, Note, Section, SettingInput, State } from "../../console/primitives";
import { relativeTime } from "../../console/time";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

const NONE_PROFILE = "none";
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
  const oldest = writes[writes.length - 1];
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

export function useTrackedWriteReceipt(
  writes: readonly WriteView[] | undefined,
  edgeUnifi?: UnifiEdgeStatus,
  edgeOnline?: boolean,
) {
  const qc = useQueryClient();
  const [tracked, setTracked] = useState<TrackedReceipt | null>(null);
  const invalidatedRef = useRef(new Set<string>());

  const current = tracked ? reconcileTrackedReceipt(tracked, writes) : null;
  if (current && current !== tracked) {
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

  useEffect(() => {
    if (!resolved || resolved.write.state !== "verified") return;
    if (invalidatedRef.current.has(resolved.write.id)) return;
    invalidatedRef.current.add(resolved.write.id);
    const nonWrites = { queryKey: ["unifi"], predicate: (q: { queryKey: readonly unknown[] }) => q.queryKey[1] !== "writes" };
    void qc.cancelQueries(nonWrites, { silent: true });
    void qc.invalidateQueries(nonWrites);
    void qc.invalidateQueries({ queryKey: ["alerts"] });
  }, [qc, resolved]);

  function record(receipt: WriteView, listSnapshot: readonly WriteView[] | undefined) {
    setTracked({
      initial: receipt,
      lastObserved: receipt,
      seenInList: false,
      lastProcessedList: listSnapshot,
      agedOut: false,
    });
  }

  return { resolved, record };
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
}

export function checkWriteGuard(opts: {
  edgeUnifi?: UnifiEdgeStatus;
  statusError?: unknown;
  generation: string;
  capability?: "groups" | "tags";
  requireStatus?: boolean;
}): WriteGuard {
  if (opts.statusError) {
    return { blocked: true, reason: "Cannot verify controller status right now. Retry before making UniFi changes." };
  }
  const { edgeUnifi } = opts;
  if (!edgeUnifi) {
    if (opts.requireStatus) {
      return { blocked: true, reason: "Changes are off until Picket has a recent complete read of this controller." };
    }
    return { blocked: false, reason: null };
  }
  if (!edgeUnifi.ready) {
    return { blocked: true, reason: "Changes are off until Picket has a recent complete read of this controller." };
  }
  if (edgeUnifi.controller.generation !== opts.generation) {
    return {
      blocked: true,
      reason: "The UniFi controller generation changed. Wait for fresh inventory before sending changes.",
    };
  }
  if (opts.capability) {
    const caps = edgeUnifi.last_complete_read?.capabilities;
    if (caps && !caps[opts.capability]) {
      const noun = opts.capability === "tags" ? "device tags" : "client groups";
      return {
        blocked: true,
        reason: `This UniFi controller did not report ${noun} support on its last complete read.`,
      };
    }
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
        {write.verified_at ? <> · Confirmed {relativeTime(write.verified_at)}</> : null}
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

function sameStringList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function isReceiptSuppressing(kind: ClassifiedUnifiWrite["kind"]): boolean {
  return kind === "queued" || kind === "accepted" || kind === "awaiting_activation" || kind === "active";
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

export function UnifiProfileAssignmentSection({
  kind,
  isGateway = false,
  edge,
  generation,
  mac,
  savedProfiles,
  savedAllowed,
  profiles,
  writes,
  edgeUnifi,
  statusError,
  edgeOnline,
}: Readonly<{
  kind: "client" | "device";
  isGateway?: boolean;
  edge: string;
  generation: string;
  mac: string | null | undefined;
  savedProfiles: readonly string[];
  savedAllowed: readonly string[];
  profiles: readonly ProfileDef[];
  writes: readonly WriteView[] | undefined;
  edgeUnifi?: UnifiEdgeStatus;
  statusError?: unknown;
  edgeOnline?: boolean;
}>) {
  const { notify } = useLiveSession();
  const postWrite = usePostUnifiWrite();
  const tracked = useTrackedWriteReceipt(writes, edgeUnifi, edgeOnline);

  const hasDefaultConflict = savedProfiles.length > 1;
  const savedDefault = hasDefaultConflict ? CONFLICT_PROFILE : (savedProfiles[0] ?? "");
  const savedAllowedNorm = useMemo(
    () => normalizeAllowedProfiles(savedDefault === CONFLICT_PROFILE ? null : savedDefault || null, savedAllowed),
    [savedDefault, savedAllowed],
  );
  const sourceKey = `${generation}|${savedDefault}|${savedAllowedNorm.join(",")}`;

  const [draft, setDraft] = useState<ProfileDraft | null>(null);
  const [accepted, setAccepted] = useState<AcceptedProfileTarget | null>(null);
  const [prevSource, setPrevSource] = useState(sourceKey);
  const [inventoryNotice, setInventoryNotice] = useState("");

  if (sourceKey !== prevSource) {
    setPrevSource(sourceKey);
    const matchesAccepted =
      accepted !== null &&
      accepted.generation === generation &&
      savedDefault === accepted.profile &&
      sameStringList(savedAllowedNorm, accepted.allowed);
    if (matchesAccepted) {
      setDraft(null);
      setAccepted(null);
      setInventoryNotice("");
    } else {
      if (draft !== null) {
        setDraft(null);
        setInventoryNotice("Controller inventory changed; fields were refreshed to the latest values.");
      }
      if (accepted !== null && accepted.generation !== generation) {
        setAccepted(null);
      }
    }
  }

  const existingInFlight = useMemo(() => {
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
  }, [writes, edge, generation, mac, edgeUnifi, edgeOnline]);

  const activeReceipt = pickActiveReceipt(tracked.resolved, existingInFlight, writes, edgeUnifi, edgeOnline);

  const acceptedActive =
    accepted !== null &&
    accepted.generation === generation &&
    tracked.resolved !== null &&
    isReceiptSuppressing(tracked.resolved.classified.kind);

  let baselineProfile = savedDefault;
  let baselineAllowed = savedAllowedNorm;
  if (acceptedActive) {
    baselineProfile = accepted.profile;
    baselineAllowed = accepted.allowed;
  } else if (existingInFlight && "set_profiles" in existingInFlight.op) {
    baselineProfile = existingInFlight.op.set_profiles.profile ?? "";
    baselineAllowed = normalizeAllowedProfiles(
      existingInFlight.op.set_profiles.profile ?? null,
      existingInFlight.op.set_profiles.allowed ?? [],
    );
  }

  const selectedProfile = draft?.profile ?? baselineProfile;
  const selectedAllowedRaw = draft?.allowed ?? baselineAllowed;
  const selectedAllowed = normalizeAllowedProfiles(
    selectedProfile === CONFLICT_PROFILE ? null : selectedProfile || null,
    selectedAllowedRaw,
  );

  const guard = checkWriteGuard({
    edgeUnifi,
    statusError,
    generation,
    capability: kind === "device" ? "tags" : "groups",
  });
  const inFlight = Boolean(activeReceipt?.classified.inFlight);
  const canEdit = Boolean(mac) && !guard.blocked && !inFlight;

  const dirty =
    draft !== null &&
    (selectedProfile !== baselineProfile || !sameStringList(selectedAllowed, baselineAllowed));

  const profileOptions = [
    ...(selectedProfile === CONFLICT_PROFILE
      ? [{ value: CONFLICT_PROFILE, label: "Conflicting defaults (choose one)" }]
      : []),
    { value: "", label: kind === "device" ? "No default tag" : "Network default (inherit)" },
    { value: NONE_PROFILE, label: "None (refuse ordinary DNS)" },
    ...profiles
      .filter((p) => p.id && p.id !== NONE_PROFILE)
      .map((p) => ({ value: p.id as string, label: p.name || (p.id as string) })),
  ];

  async function saveProfiles() {
    if (!mac) return;
    if (guard.blocked && guard.reason) {
      throw new Error(guard.reason);
    }
    if (inFlight) {
      throw new Error("A profile change is already waiting on the UniFi controller.");
    }
    if (selectedProfile === CONFLICT_PROFILE) {
      throw new Error(
        kind === "device"
          ? "Choose a single default profile (or none / no default tag) to resolve the conflict before saving."
          : "Choose a single default profile (or inherit/none) to resolve the conflict before saving.",
      );
    }
    const desiredProfile = selectedProfile || null;
    const desiredAllowed = normalizeAllowedProfiles(desiredProfile, selectedAllowed);
    const listSnapshot = writes;
    const body: WriteBody = {
      edge,
      generation,
      op: {
        set_profiles: {
          mac,
          profile: desiredProfile,
          allowed: desiredAllowed,
        },
      },
    };
    try {
      const receipt = await postWrite.mutateAsync(body);
      setInventoryNotice("");
      setAccepted({ generation, profile: selectedProfile, allowed: desiredAllowed });
      setDraft({ profile: selectedProfile, allowed: desiredAllowed });
      tracked.record(receipt, listSnapshot);
      notify(
        kind === "device"
          ? "Profile change queued for UniFi controller"
          : "Client profile change queued for UniFi controller",
      );
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  const title = isGateway
    ? "Gateway profile tags"
    : kind === "device"
      ? "Device profile tags"
      : "Client profile assignment";

  return (
    <Section title={title}>
      {hasDefaultConflict && (
        <Note severity="warning" title="Conflicting default profiles">
          <p>
            This {kind === "device" ? "device" : "client"} currently belongs to multiple{" "}
            <code>Picket:Default:*</code> {kind === "device" ? "tags" : "groups"} (
            {savedProfiles.map((p) => escapeControl(p)).join(", ")}). Choose one default profile, None, or{" "}
            {kind === "device" ? "No default tag" : "Network default"} before saving changes.
          </p>
        </Note>
      )}
      {guard.blocked && guard.reason && (
        <Note severity="warning" title="UniFi writes unavailable">
          <p>{guard.reason}</p>
        </Note>
      )}
      {inventoryNotice && (
        <Note title="Inventory updated">
          <p>{inventoryNotice}</p>
        </Note>
      )}
      {isGateway && <p>{GATEWAY_OWN_TRAFFIC_NOTE}</p>}
      <p>
        {kind === "device" ? (
          <>
            Assign <code>Picket:Default:&lt;id&gt;</code> and <code>Picket:Allow:&lt;id&gt;</code> tags on this
            gateway’s UniFi controller. Changes stay pending until confirmed by a complete read and activated on the
            gateway.
          </>
        ) : (
          <>
            Choosing a direct profile or <strong>None</strong> replaces the network’s inherited default and additional
            profiles with <code>Picket:Default:&lt;id&gt;</code> on this gateway’s controller. Changes stay pending
            until confirmed by the controller and activated on the gateway.
          </>
        )}
      </p>
      {activeReceipt && (
        <UnifiWriteStatusNote
          write={activeReceipt.write}
          classified={activeReceipt.classified}
          profiles={profiles}
        />
      )}
      <InlineEdit
        dirty={dirty}
        submitDisabled={!canEdit || postWrite.isPending}
        cancel={() => {
          setDraft(null);
          setInventoryNotice("");
        }}
        apply={saveProfiles}
        submit="Queue UniFi change"
      >
        <fieldset disabled={!canEdit}>
          <div className="field">
            Default profile
            <Choice
              label="Default profile"
              value={selectedProfile}
              options={profileOptions}
              disabled={!canEdit}
              onChange={(next) => {
                if (!canEdit) return;
                setInventoryNotice("");
                setDraft({
                  profile: next,
                  allowed: normalizeAllowedProfiles(next === CONFLICT_PROFILE ? null : next || null, selectedAllowedRaw),
                });
              }}
            />
          </div>
          <fieldset className="field">
            <legend>Additional named DoH / DoT profiles</legend>
            {profiles
              .filter((p) => p.id && p.id !== NONE_PROFILE && p.id !== selectedProfile)
              .map((p) => {
                const pid = p.id as string;
                const checked = selectedAllowed.includes(pid);
                return (
                  <label key={pid} className="row">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={!canEdit}
                      onChange={(e) => {
                        setInventoryNotice("");
                        setDraft({
                          profile: selectedProfile,
                          allowed: e.target.checked
                            ? [...selectedAllowed, pid]
                            : selectedAllowed.filter((x) => x !== pid),
                        });
                      }}
                    />
                    <span>
                      {escapeControl(p.name || pid)} (<code>Picket:Allow:{escapeControl(pid)}</code>)
                    </span>
                  </label>
                );
              })}
          </fieldset>
        </fieldset>
      </InlineEdit>
    </Section>
  );
}

interface AcceptedRenameTarget {
  generation: string;
  name: string;
}

export function UnifiRenameSection({
  kind,
  edge,
  generation,
  mac,
  savedName,
  writes,
  edgeUnifi,
  statusError,
  edgeOnline,
}: Readonly<{
  kind: "client" | "device";
  edge: string;
  generation: string;
  mac: string | null | undefined;
  savedName: string;
  writes: readonly WriteView[] | undefined;
  edgeUnifi?: UnifiEdgeStatus;
  statusError?: unknown;
  edgeOnline?: boolean;
}>) {
  const { notify } = useLiveSession();
  const postWrite = usePostUnifiWrite();
  const tracked = useTrackedWriteReceipt(writes, edgeUnifi, edgeOnline);

  const sourceKey = `${generation}|${savedName}`;
  const [draftName, setDraftName] = useState<string | null>(null);
  const [accepted, setAccepted] = useState<AcceptedRenameTarget | null>(null);
  const [prevSource, setPrevSource] = useState(sourceKey);
  const [inventoryNotice, setInventoryNotice] = useState("");
  const [fieldError, setFieldError] = useState("");

  if (sourceKey !== prevSource) {
    setPrevSource(sourceKey);
    const sameGen = accepted !== null && accepted.generation === generation;
    const matchesAccepted =
      sameGen && (savedName === accepted.name || (kind === "device" && accepted.name === ""));
    if (matchesAccepted) {
      setDraftName(null);
      setAccepted(null);
      setInventoryNotice("");
      setFieldError("");
    } else {
      if (draftName !== null) {
        setDraftName(null);
        setFieldError("");
        setInventoryNotice("Controller inventory changed; name was refreshed to the latest value.");
      }
      if (accepted !== null && accepted.generation !== generation) {
        setAccepted(null);
      }
    }
  }

  const existingInFlight = useMemo(() => {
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
  }, [writes, edge, generation, mac, kind, edgeUnifi, edgeOnline]);

  const activeReceipt = pickActiveReceipt(tracked.resolved, existingInFlight, writes, edgeUnifi, edgeOnline);

  const acceptedActive =
    accepted !== null &&
    accepted.generation === generation &&
    tracked.resolved !== null &&
    isReceiptSuppressing(tracked.resolved.classified.kind);

  let baselineName = savedName;
  if (acceptedActive) {
    baselineName = accepted.name;
  } else if (existingInFlight) {
    if ("rename_device" in existingInFlight.op) baselineName = existingInFlight.op.rename_device.name;
    else if ("rename_client" in existingInFlight.op) baselineName = existingInFlight.op.rename_client.name;
  }

  const value = draftName ?? baselineName;
  const trimmed = value.trim();
  const guard = checkWriteGuard({ edgeUnifi, statusError, generation });
  const inFlight = Boolean(activeReceipt?.classified.inFlight);
  const canEdit = Boolean(mac) && !guard.blocked && !inFlight;
  const dirty = draftName !== null && trimmed !== baselineName;

  async function submitRename() {
    setFieldError("");
    if (!mac) return;
    if (guard.blocked && guard.reason) {
      throw new Error(guard.reason);
    }
    if (inFlight) {
      throw new Error("A rename request is already waiting on the UniFi controller.");
    }
    const validationError = validateUnifiName(trimmed);
    if (validationError) {
      setFieldError(validationError);
      throw new Error(validationError);
    }
    const listSnapshot = writes;
    const body: WriteBody = {
      edge,
      generation,
      op:
        kind === "device"
          ? { rename_device: { mac, name: trimmed } }
          : { rename_client: { mac, name: trimmed } },
    };
    try {
      const receipt = await postWrite.mutateAsync(body);
      setInventoryNotice("");
      setAccepted({ generation, name: trimmed });
      setDraftName(trimmed);
      tracked.record(receipt, listSnapshot);
      notify(kind === "device" ? "UniFi device rename queued" : "UniFi client rename queued");
    } catch (e) {
      const fb = mapWriteError(e);
      if (fb.fields["op.name"]) setFieldError(fb.fields["op.name"]);
      throw new Error(fb.message, { cause: e });
    }
  }

  const label = kind === "device" ? "UniFi device name" : "UniFi client alias";
  const help =
    kind === "device"
      ? "Updates this device’s name on its gateway’s UniFi controller (leave blank to clear the custom name). The device may briefly re-provision."
      : "Updates this client’s alias on its gateway’s UniFi controller (leave blank to clear the alias).";

  return (
    <Section title={kind === "device" ? "UniFi device name" : "UniFi client alias"}>
      {guard.blocked && guard.reason && (
        <Note severity="warning" title="UniFi rename unavailable">
          <p>{guard.reason}</p>
        </Note>
      )}
      {inventoryNotice && (
        <Note title="Inventory updated">
          <p>{inventoryNotice}</p>
        </Note>
      )}
      <p>{help}</p>
      {activeReceipt && (
        <UnifiWriteStatusNote write={activeReceipt.write} classified={activeReceipt.classified} />
      )}
      <InlineEdit
        dirty={dirty}
        submitDisabled={!canEdit || postWrite.isPending}
        cancel={() => {
          setDraftName(null);
          setFieldError("");
          setInventoryNotice("");
        }}
        apply={submitRename}
        submit="Rename in UniFi"
      >
        <label className="field">
          {label}
          <SettingInput
            aria-label={label}
            value={value}
            maxLength={MAX_UNIFI_NAME_BYTES}
            disabled={!canEdit}
            placeholder={kind === "device" ? "Leave blank to use model name" : "Leave blank to clear alias"}
            onChange={(e) => {
              setInventoryNotice("");
              setFieldError("");
              setDraftName(e.target.value);
            }}
          />
          {fieldError && <span className="field-error">{fieldError}</span>}
        </label>
      </InlineEdit>
    </Section>
  );
}

interface LeftBehindGroup {
  id: string;
  name: string;
  profile: string | null;
}

function parseLeftBehindDetails(alert: Alert): {
  edge: string;
  generation: string;
  mac: string;
  groups: LeftBehindGroup[];
} {
  const details =
    alert.details && typeof alert.details === "object" && !Array.isArray(alert.details)
      ? (alert.details as Record<string, unknown>)
      : {};
  const edge = typeof details.edge === "string" && details.edge ? details.edge : (alert.edge ?? "");
  const generation = typeof details.generation === "string" ? details.generation : "";
  const mac = typeof details.mac === "string" ? details.mac : "";
  const rawGroups = Array.isArray(details.groups) ? details.groups : [];
  const groups: LeftBehindGroup[] = [];
  for (const item of rawGroups) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    if (typeof rec.id !== "string" || !rec.id) continue;
    groups.push({
      id: rec.id,
      name: typeof rec.name === "string" && rec.name ? rec.name : rec.id,
      profile: typeof rec.profile === "string" && rec.profile ? rec.profile : null,
    });
  }
  return { edge, generation, mac, groups };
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
  const tracked = useTrackedWriteReceipt(writes, edgeUnifi, edgeOnline);

  const matchingWrite = useMemo(
    () =>
      (writes ?? []).find(
        (w) => w.generation === generation && writeMatchesMember(w, edge, mac, group.id),
      ),
    [writes, generation, edge, mac, group.id],
  );

  const activeReceipt = pickActiveReceipt(tracked.resolved, matchingWrite, writes, edgeUnifi, edgeOnline);

  // Block only while a removal for this generation is in flight or currently active (confirmed
  // absent in the gateway's live snapshot). If a removed membership reappears and the alert
  // reopens, Core marks the old write inactive so the operator can remove it again.
  const alreadyQueuedOrActive = Boolean(
    activeReceipt &&
      activeReceipt.write.generation === generation &&
      (activeReceipt.classified.inFlight || activeReceipt.classified.kind === "active"),
  );
  // Keep <Action> mounted while postWrite is in flight so it can display rejection errors in its dialog.
  const blocked = !alertOpen || guard.blocked || alreadyQueuedOrActive;

  async function removeMember() {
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
            <State tone="gray">{escapeControl(group.profile)}</State>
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

  const guard = checkWriteGuard({
    edgeUnifi,
    statusError: statusQuery.error,
    generation,
    requireStatus: true,
  });

  if (!edge || !generation || !mac) {
    return (
      <Section title="Left-behind client memberships">
        <p>This alert does not include enough controller details to remove group memberships safely.</p>
      </Section>
    );
  }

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
      {alertOpen && guard.blocked && guard.reason && (
        <Note severity="warning" title="UniFi removals unavailable">
          <p>{guard.reason}</p>
        </Note>
      )}
      {groups.length === 0 ? (
        <p>No left-behind client groups recorded on this alert.</p>
      ) : (
        <ul>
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
