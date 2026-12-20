import type { Alert, EdgeStatusView } from "@/api/types";
import { REQUEST_RETIRED, ROLLOUT_REASON, SECRET_DELIVERY, label, term } from "@/lib/terms";
import { releaseNextWords, releaseOf, type Release } from "./facts";

type EdgeRequest = EdgeStatusView["requests"][number];
type RolloutItem = NonNullable<EdgeStatusView["rollout"]["config"]>;

const HELD_REASON_LABELS: Readonly<Record<string, string>> = {
  over_budget: "Memory budget exceeded",
  unsupported_release: "Gateway release unsupported",
  missing_module: "Required lookup module unavailable on gateway",
  too_large: "Configuration exceeds gateway size limit",
  cannot_seal: "Cannot encrypt secrets to gateway key",
};

const ACTIVATION_STATE_LABELS: Readonly<Record<string, string>> = {
  applied: "Applied",
  activating: "Activating",
  retrying: "Retrying activation",
  blocked: "Blocked",
  reverting: "Reverting failed activation",
};

export interface ReleaseGuidance {
  release: Release;
  nextText: string | null;
  unsupportedRelease: boolean;
  guidanceTitle: string | null;
  guidanceDetail: string | null;
  installRequest: EdgeRequest | null;
  retiredInstallReason: string | null;
  lastUpdate: EdgeStatusView["update"] | null;
}

export interface ActiveBundleSummary {
  bundle: string;
  active: string;
  mixed: boolean;
  previous: string | null;
  transition: string[];
}

export interface NotLoadedEntry {
  component: string;
  id: string;
  reason: string;
  label: string;
}

export interface RolloutExceptionItem {
  kind: string;
  target: string;
  label: string;
  state: RolloutItem["state"];
  published: string;
  applied: string | null;
  mixed: boolean;
  reasonLabel: string | null;
  reasonHelp: string | null;
  detail: string | null;
  pendingSince: string | null;
}

export interface DependencyGap {
  kind:
    | "missing_heads"
    | "missing_verdict_sets"
    | "missing_secrets"
    | "unavailable_secrets"
    | "secrets_waiting_for_key";
  label: string;
  items: string[];
  detail: string;
}

export interface RecoveryUnavailableSummary {
  reason: string | null;
  tries: number | null;
  target: string | null;
  at: string | null;
  alertId: number | null;
}

export interface EdgeRolloutSummary {
  hasReported: boolean;
  servedConfig: string | null;
  servedRevision: number | null;
  activeConfig: string | null;
  configMismatch: boolean;
  configHeld: { reason: string; reasonLabel: string; message: string } | null;
  activationState: string | null;
  activationLabel: string | null;
  activationTarget: string | null;
  activationSteps: { done: number; total: number } | null;
  revertingDetail: { subject: string; reason: string | null } | null;
  notLoaded: NotLoadedEntry[];
  activeBundles: ActiveBundleSummary[];
  rolloutState: EdgeStatusView["rollout"]["state"] | null;
  exceptions: RolloutExceptionItem[];
  allItems: RolloutExceptionItem[];
  dependencyGaps: DependencyGap[];
  recoveryUnavailable: RecoveryUnavailableSummary | null;
  isHealthy: boolean;
}

function shortId(value: string | null | undefined): string {
  if (!value) return "";
  return value.length > 16 ? value.slice(0, 16) : value;
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function nonEmptyString(v: unknown): string | null {
  return typeof v === "string" && v.trim() !== "" ? v : null;
}

function latestRequestOfKind(requests: readonly EdgeRequest[] | undefined, kind: string): EdgeRequest | null {
  if (!requests || requests.length === 0) return null;
  const matches = requests.filter((r) => r.kind === kind);
  if (matches.length === 0) return null;
  const pending = matches.find((r) => r.pending || r.state === "pending");
  if (pending) return pending;
  return matches.toSorted((a, b) => b.requested_at.localeCompare(a.requested_at))[0] ?? null;
}

function describeReleaseNextSteps(
  rel: Release,
  edgeId: string,
  held: EdgeStatusView["config_held"],
): { unsupportedRelease: boolean; guidanceTitle: string | null; guidanceDetail: string | null } {
  if (held?.reason === "unsupported_release") {
    const heldMsg = held.message.trim();
    return {
      unsupportedRelease: true,
      guidanceTitle: "Gateway release unsupported",
      guidanceDetail: `${heldMsg ? `${heldMsg} ` : ""}Core withdraws release offers and refuses install requests for releases below the upgrade floor. Install a supported release directly on the device.`,
    };
  }
  if (rel.next === "downgrade") {
    const running = rel.running ?? "a newer release";
    const offered = rel.offered ?? "an older release";
    return {
      unsupportedRelease: false,
      guidanceTitle: "Explicit Core downgrade required",
      guidanceDetail: `This gateway runs ${running}, newer than Core’s offered ${offered}. Core never downgrades gateways automatically, and there is no device-only downgrade command. Update Core, or authorize an explicit downgrade via Core API (POST /api/ui/v1/edges/${edgeId}/update with {"downgrade": true}).`,
    };
  }
  if (rel.next === "update") {
    return {
      unsupportedRelease: false,
      guidanceTitle: "Manual upgrade via CLI or Core API",
      guidanceDetail:
        "Automatic updates are off for this gateway. Run `picket-edge update --install` on the gateway, send an update request through the Core API, or enable Automatic updates in Settings.",
    };
  }
  if (rel.next === "updates_disabled") {
    return {
      unsupportedRelease: false,
      guidanceTitle: "Updates disabled on gateway",
      guidanceDetail:
        "The gateway’s local configuration disables updates (`updates_enabled: false`). Re-enable updates or install the target release directly on the device.",
    };
  }
  if (!rel.offered && rel.running) {
    return {
      unsupportedRelease: false,
      guidanceTitle: "No offered release available",
      guidanceDetail:
        "Core currently offers no verified release for this gateway’s architecture. Check release verification alerts if an archive failed verification.",
    };
  }
  return { unsupportedRelease: false, guidanceTitle: null, guidanceDetail: null };
}

/** Summarizes gateway release state, CLI/Core-downgrade next steps, install requests, and terminal update outcomes (#1225). */
export function summarizeReleaseGuidance(status: EdgeStatusView, edgeId: string): ReleaseGuidance {
  const release = releaseOf(status);
  const nextText = releaseNextWords(release);
  const steps = describeReleaseNextSteps(release, edgeId, status.config_held);
  const installRequest = latestRequestOfKind(status.requests, "install_now");
  const retiredInstallReason =
    installRequest?.state === "retired" && installRequest.retired_reason
      ? label(REQUEST_RETIRED, installRequest.retired_reason)
      : null;

  return {
    release,
    nextText,
    unsupportedRelease: steps.unsupportedRelease,
    guidanceTitle: steps.guidanceTitle,
    guidanceDetail: steps.guidanceDetail,
    installRequest,
    retiredInstallReason,
    lastUpdate: status.update ?? null,
  };
}

function summarizePreviousBundle(prev: unknown): string | null {
  if (typeof prev === "string" && prev) return shortId(prev);
  const obj = asRecord(prev);
  const head = nonEmptyString(obj?.head);
  return head ? `${shortId(head)} (mixed parts)` : null;
}

function addColdShardHeads(cold: Record<string, unknown> | null, heads: Set<string>): void {
  if (!cold) return;
  for (const val of Object.values(cold)) {
    if (typeof val === "string" && val) {
      heads.add(shortId(val));
    } else if (Array.isArray(val)) {
      for (const entry of val) {
        if (typeof entry === "string" && entry) heads.add(shortId(entry));
      }
    }
  }
}

function collectPartHeads(parts: Record<string, unknown>): string[] {
  const heads = new Set<string>();
  for (const field of ["shards", "ip_shards", "segments"] as const) {
    const map = asRecord(parts[field]);
    if (!map) continue;
    for (const val of Object.values(map)) {
      if (typeof val === "string" && val) heads.add(shortId(val));
    }
  }
  addColdShardHeads(asRecord(parts.cold_shards), heads);
  return [...heads];
}

function formatMixedBundleActive(parts: Record<string, unknown>): string {
  const partHeads = collectPartHeads(parts);
  if (partHeads.length > 0) return `mixed (${partHeads.join(", ")})`;
  const head = nonEmptyString(parts.head);
  return head ? `${shortId(head)} (partial)` : "mixed parts";
}

/** Extracts active bundle versions (plain heads and mixed partial/rollback parts) reported in `status.versions`. */
export function extractActiveBundles(versions: unknown): ActiveBundleSummary[] {
  const obj = asRecord(versions);
  const bundles = asRecord(obj?.bundles);
  if (!bundles) return [];

  return Object.entries(bundles)
    .toSorted(([a], [b]) => a.localeCompare(b))
    .map(([bundle, raw]): ActiveBundleSummary => {
      if (typeof raw === "string") {
        return { bundle, active: shortId(raw), mixed: false, previous: null, transition: [] };
      }
      const parts = asRecord(raw);
      if (!parts) {
        return { bundle, active: "unknown", mixed: true, previous: null, transition: [] };
      }
      const transition = Array.isArray(parts.transition)
        ? parts.transition.filter((v): v is string => typeof v === "string" && v !== "").map(shortId)
        : [];
      return {
        bundle,
        active: formatMixedBundleActive(parts),
        mixed: true,
        previous: summarizePreviousBundle(parts.previous),
        transition,
      };
    });
}

function notLoadedReasonText(reason: string): string {
  if (reason === "storage_unavailable") return "No usable SSD";
  if (reason === "pending") return "Not loaded yet";
  return reason;
}

function addNotLoadedEntriesFromVersions(
  versions: unknown,
  seen: Set<string>,
  out: NotLoadedEntry[],
): void {
  const notLoaded = asRecord(asRecord(versions)?.not_loaded);
  if (!notLoaded) return;
  const groups: ReadonlyArray<readonly [string, string, unknown]> = [
    ["bundle", "Bundle", notLoaded.bundles],
    ["verdict_set", "Lookup verdicts", notLoaded.verdict_sets],
  ];
  for (const [component, prefix, raw] of groups) {
    if (!Array.isArray(raw)) continue;
    for (const entry of raw) {
      if (typeof entry !== "string" || !entry) continue;
      const key = `${component}:${entry}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({
        component,
        id: entry,
        reason: "not_loaded",
        label: `${prefix} ${entry}: SSD part not loaded`,
      });
    }
  }
}

/** Collects parts the running configuration names that are not loaded, even when activation reports `applied`. */
export function collectNotLoadedParts(status: EdgeStatusLike): NotLoadedEntry[] {
  const out: NotLoadedEntry[] = [];
  const seen = new Set<string>();
  for (const part of status.activation?.not_loaded ?? []) {
    const component = part.component ?? "bundle";
    const id = part.id ?? "";
    const reason = part.reason ?? "pending";
    if (!id) continue;
    const key = `${component}:${id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const prefix = component === "verdict_set" ? "Lookup verdicts" : "Bundle";
    out.push({
      component,
      id,
      reason,
      label: `${prefix} ${id}: ${notLoadedReasonText(reason)}`,
    });
  }
  addNotLoadedEntriesFromVersions(status.versions, seen, out);
  return out;
}

function formatRolloutTargetLabel(item: RolloutItem): string {
  if (item.kind === "config") return "Configuration";
  if (item.kind === "secrets") return "Secrets envelope";
  if (item.kind === "verdict_set") return `Lookup verdicts · ${item.target}`;
  return `Bundle · ${item.target}`;
}

function mapRolloutItem(item: RolloutItem): RolloutExceptionItem {
  const reasonTerm = item.reason ? term(ROLLOUT_REASON, item.reason) : null;
  return {
    kind: item.kind,
    target: item.target,
    label: formatRolloutTargetLabel(item),
    state: item.state,
    published: shortId(item.published),
    applied: item.applied ? shortId(item.applied) : null,
    mixed: item.mixed,
    reasonLabel: reasonTerm?.label ?? null,
    reasonHelp: reasonTerm?.help ?? null,
    detail: item.detail ?? null,
    pendingSince: item.pending_since ?? null,
  };
}

export type EdgeStatusLike = Partial<EdgeStatusView> & Pick<EdgeStatusView, "edge" | "online">;

function collectDependencyGaps(status: EdgeStatusLike): DependencyGap[] {
  const gaps: DependencyGap[] = [];
  const missingHeads = status.missing_heads ?? [];
  const missingVerdictSets = status.missing_verdict_sets ?? [];
  const missingSecrets = status.missing_secrets ?? [];
  const unavailableSecrets = status.unavailable_secrets ?? [];
  if (missingHeads.length > 0) {
    gaps.push({
      kind: "missing_heads",
      label: "Missing bundle builds",
      items: missingHeads,
      detail: "These referenced bundles have no published build yet; the gateway keeps its previous versions or waits.",
    });
  }
  if (missingVerdictSets.length > 0) {
    gaps.push({
      kind: "missing_verdict_sets",
      label: "Missing lookup verdict sets",
      items: missingVerdictSets,
      detail: "These synchronous lookup providers have no published verdict set yet.",
    });
  }
  if (missingSecrets.length > 0) {
    gaps.push({
      kind: "missing_secrets",
      label: "Missing secrets",
      items: missingSecrets,
      detail: "These secret references have no stored value; services needing them cannot authenticate on this gateway.",
    });
  }
  if (unavailableSecrets.length > 0) {
    gaps.push({
      kind: "unavailable_secrets",
      label: "Unavailable secret sources",
      items: unavailableSecrets,
      detail: "The secret store cannot answer for these references; the gateway keeps its last sealed values.",
    });
  }
  if (status.secrets_waiting_for_key) {
    gaps.push({
      kind: "secrets_waiting_for_key",
      label: SECRET_DELIVERY.waiting_for_key?.label ?? "Waiting for the edge's key",
      items: [],
      detail:
        SECRET_DELIVERY.waiting_for_key?.help ??
        "The gateway has not reported its secrets public key yet, so no sealed secrets are sent.",
    });
  }
  return gaps;
}

function parseRecoveryRecord(
  raw: Record<string, unknown> | null,
  at: string | null,
  alertId: number | null,
): RecoveryUnavailableSummary {
  const reason = nonEmptyString(raw?.reason);
  const rawTries = raw?.tries ?? raw?.attempts;
  const tries = typeof rawTries === "number" && Number.isFinite(rawTries) ? rawTries : null;
  const target = nonEmptyString(raw?.target) ?? nonEmptyString(raw?.claimed_target);
  return { reason, tries, target: target ? shortId(target) : null, at, alertId };
}

/** Finds recorded recovery-unavailable evidence (reason and tries) from open alerts or recent gateway events. */
export function findRecoveryUnavailable(
  status: EdgeStatusLike,
  openAlerts: readonly Alert[] | undefined,
): RecoveryUnavailableSummary | null {
  const openAlert = openAlerts?.find(
    (a) => a.edge === status.edge && a.kind === "recovery_unavailable" && a.state === "open",
  );
  if (openAlert) {
    return parseRecoveryRecord(asRecord(openAlert.details), openAlert.last_seen || openAlert.first_seen || null, openAlert.id);
  }
  const event = (status.events ?? []).find((e) => e.kind === "recovery_unavailable");
  if (event) {
    return parseRecoveryRecord(asRecord(event.detail), event.at, null);
  }
  return null;
}

function describeReverting(
  status: EdgeStatusLike,
  exceptions: readonly RolloutExceptionItem[],
): { subject: string; reason: string | null } | null {
  const isReverting =
    status.activation?.state === "reverting" || exceptions.some((item) => item.reasonLabel === ROLLOUT_REASON.reverting?.label);
  if (!isReverting) return null;
  const failure = status.activation?.failure;
  let subject = "the partially applied configuration";
  if (failure?.component === "bundle" && failure.id) subject = `bundle ${failure.id}`;
  else if (failure?.component === "verdict_set" && failure.id) subject = `lookup verdicts for ${failure.id}`;
  else if (failure?.component === "firewall") subject = "firewall configuration";
  else if (status.activation?.target) subject = `configuration ${shortId(status.activation.target)}`;
  return {
    subject,
    reason: failure?.reason ?? exceptions.find((item) => item.detail)?.detail ?? null,
  };
}

function resolveActiveConfigId(status: EdgeStatusLike): string | null {
  const versionsConfig = nonEmptyString(asRecord(status.versions)?.config);
  if (versionsConfig) return shortId(versionsConfig);
  const rolloutApplied = status.rollout?.config?.applied;
  return rolloutApplied ? shortId(rolloutApplied) : null;
}

function collectRawRolloutItems(rollout: EdgeStatusView["rollout"] | undefined): RolloutItem[] {
  if (!rollout) return [];
  const items: RolloutItem[] = [];
  if (rollout.config) items.push(rollout.config);
  items.push(...rollout.bundles, ...rollout.verdict_sets);
  if (rollout.secrets) items.push(rollout.secrets);
  return items;
}

/** Builds a complete configuration, activation, rollout exception, and rollback summary for a gateway (#1226). */
export function summarizeEdgeRollout(
  status: EdgeStatusLike,
  hasReported: boolean,
  openAlerts: readonly Alert[] | undefined,
): EdgeRolloutSummary {
  const allItems = collectRawRolloutItems(status.rollout).map(mapRolloutItem);
  const exceptions = allItems.filter((item) => item.state !== "applied" || item.mixed);
  const servedConfig = status.config ? shortId(status.config) : null;
  const activeConfig = resolveActiveConfigId(status);
  const configMismatch = Boolean(servedConfig && activeConfig && servedConfig !== activeConfig);
  const configHeld = status.config_held
    ? {
        reason: status.config_held.reason,
        reasonLabel: HELD_REASON_LABELS[status.config_held.reason] ?? status.config_held.reason.replaceAll("_", " "),
        message: status.config_held.message,
      }
    : null;
  const activationState = status.activation?.state ?? null;
  const notLoaded = collectNotLoadedParts(status);
  const activeBundles = extractActiveBundles(status.versions);
  const dependencyGaps = collectDependencyGaps(status);
  const recoveryUnavailable = findRecoveryUnavailable(status, openAlerts);
  const revertingDetail = describeReverting(status, exceptions);
  const hasProblems =
    Boolean(configHeld) ||
    configMismatch ||
    exceptions.length > 0 ||
    notLoaded.length > 0 ||
    dependencyGaps.length > 0 ||
    Boolean(recoveryUnavailable) ||
    Boolean(revertingDetail) ||
    (activationState !== null && activationState !== "applied");
  const isHealthy = hasReported && status.online && !hasProblems;

  return {
    hasReported,
    servedConfig,
    servedRevision: status.config_revision ?? null,
    activeConfig,
    configMismatch,
    configHeld,
    activationState,
    activationLabel: activationState ? (ACTIVATION_STATE_LABELS[activationState] ?? activationState) : null,
    activationTarget: status.activation?.target ? shortId(status.activation.target) : null,
    activationSteps:
      status.activation?.steps &&
      status.activation.steps.done !== undefined &&
      status.activation.steps.total !== undefined
        ? { done: status.activation.steps.done, total: status.activation.steps.total }
        : null,
    revertingDetail,
    notLoaded,
    activeBundles,
    rolloutState: status.rollout?.state ?? null,
    exceptions,
    allItems,
    dependencyGaps,
    recoveryUnavailable,
    isHealthy,
  };
}
