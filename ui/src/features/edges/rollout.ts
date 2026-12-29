import type { Alert, EdgeStatusView } from "@/api/types";
import { FW_SERVFAIL, REQUEST_RETIRED, ROLLOUT_REASON, SECRET_DELIVERY, label, term } from "@/lib/terms";
import { releaseNextWords, releaseOf, type Condition, type NameOf, type Release } from "./facts";
import { GUARD_CHECK_NAME } from "./guard";

type EdgeRequest = EdgeStatusView["requests"][number];
type RolloutItem = NonNullable<EdgeStatusView["rollout"]["config"]>;

const HELD_REASON_LABELS: Readonly<Record<string, string>> = {
  over_budget: "Memory budget exceeded",
  unbuilt_bundle: "Lookup scope bundle not built yet",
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
  reason: string | null;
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

export function latestRequestOfKind(requests: readonly EdgeRequest[] | undefined, kind: string): EdgeRequest | null {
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
    const prefix = heldMsg ? `${heldMsg} ` : "";
    return {
      unsupportedRelease: true,
      guidanceTitle: "Gateway release unsupported",
      guidanceDetail: `${prefix}Core withdraws release offers and refuses install requests for releases below the upgrade floor. Install a supported release directly on the device.`,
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
        "Automatic updates are off for this gateway. Run `/data/picket/bin/current/picket-edge update` as root on the gateway, send an update request through the Core API, or turn on “Install Picket edge updates automatically” on the gateway’s Settings tab.",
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
  if (rel.next === "blocked") {
    return {
      unsupportedRelease: false,
      guidanceTitle: "Offered release blocked on this gateway",
      guidanceDetail: `An update to ${rel.offered ?? "the offered release"} failed, so it is blocked on this gateway until Core offers another release. To install it anyway, install it directly on the device.`,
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
    // A failed update to the release that runs now was made good by installing it on the device.
    lastUpdate: status.update?.outcome === "failed" && status.update.version === release.running ? null : (status.update ?? null),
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
  nameOf: NameOf,
): void {
  const notLoaded = asRecord(asRecord(versions)?.not_loaded);
  if (!notLoaded) return;
  const groups: ReadonlyArray<readonly [string, unknown]> = [
    ["bundle", notLoaded.cold],
    ["verdict_set", notLoaded.verdict_sets],
  ];
  for (const [component, raw] of groups) {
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
        label: `${partName(component, entry, " ", nameOf)}: SSD part not loaded`,
      });
    }
  }
}

/** Collects parts the running configuration names that are not loaded, even when activation reports `applied`. */
export function collectNotLoadedParts(status: EdgeStatusLike, nameOf: NameOf): NotLoadedEntry[] {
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
    out.push({
      component,
      id,
      reason,
      label: `${partName(component, id, " ", nameOf)}: ${notLoadedReasonText(reason)}`,
    });
  }
  addNotLoadedEntriesFromVersions(status.versions, seen, out, nameOf);
  return out;
}

function partName(component: string, id: string, between: string, nameOf: NameOf): string {
  return component === "verdict_set"
    ? `Lookup verdicts${between}${nameOf("lookup-providers", id)}`
    : `Bundle${between}${nameOf("bundles", id)}`;
}

function formatRolloutTargetLabel(item: RolloutItem, nameOf: NameOf): string {
  if (item.kind === "config") return "Configuration";
  if (item.kind === "secrets") return "Secrets envelope";
  return partName(item.kind, item.target, " · ", nameOf);
}

function mapRolloutItem(item: RolloutItem, nameOf: NameOf): RolloutExceptionItem {
  const reasonTerm = item.reason ? term(ROLLOUT_REASON, item.reason) : null;
  return {
    kind: item.kind,
    target: item.target,
    label: formatRolloutTargetLabel(item, nameOf),
    state: item.state,
    published: shortId(item.published),
    applied: item.applied ? shortId(item.applied) : null,
    mixed: item.mixed,
    reason: item.reason ?? null,
    reasonLabel: reasonTerm?.label ?? null,
    reasonHelp: reasonTerm?.help ?? null,
    detail: item.detail ?? null,
    pendingSince: item.pending_since ?? null,
  };
}

export type EdgeStatusLike = Partial<EdgeStatusView> & Pick<EdgeStatusView, "edge" | "online">;

function collectDependencyGaps(status: EdgeStatusLike, nameOf: NameOf): DependencyGap[] {
  const gaps: DependencyGap[] = [];
  const missingHeads = status.missing_heads ?? [];
  const missingVerdictSets = status.missing_verdict_sets ?? [];
  const missingSecrets = status.missing_secrets ?? [];
  const unavailableSecrets = status.unavailable_secrets ?? [];
  if (missingHeads.length > 0) {
    gaps.push({
      kind: "missing_heads",
      label: "Missing bundle builds",
      items: missingHeads.map((id) => nameOf("bundles", id)),
      detail: "These referenced bundles have no published build yet; the gateway runs without them. A lookup whose scope names one isn't made for names it can't judge.",
    });
  }
  if (missingVerdictSets.length > 0) {
    gaps.push({
      kind: "missing_verdict_sets",
      label: "Missing lookup verdict sets",
      items: missingVerdictSets.map((id) => nameOf("lookup-providers", id)),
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

/** Finds active recovery-unavailable state from Core's open alert (resolved automatically by Core upon recovery). */
export function findRecoveryUnavailable(
  status: EdgeStatusLike,
  openAlerts: readonly Alert[] | undefined,
): RecoveryUnavailableSummary | null {
  const openAlert = openAlerts?.find(
    (a) => a.edge === status.edge && a.kind === "recovery_unavailable" && a.state === "open",
  );
  if (!openAlert) return null;
  return parseRecoveryRecord(
    asRecord(openAlert.details),
    openAlert.last_seen || openAlert.first_seen || null,
    openAlert.id,
  );
}

function resolveRevertingSubject(activation: EdgeStatusView["activation"] | undefined, nameOf: NameOf): string {
  const failure = activation?.failure;
  if (failure?.component === "bundle" && failure.id) return `bundle ${nameOf("bundles", failure.id)}`;
  if (failure?.component === "verdict_set" && failure.id) return `lookup verdicts for ${nameOf("lookup-providers", failure.id)}`;
  if (failure?.component === "firewall") return "firewall configuration";
  if (activation?.target) return `configuration ${shortId(activation.target)}`;
  return "the partially applied configuration";
}

function describeReverting(
  status: EdgeStatusLike,
  exceptions: readonly RolloutExceptionItem[],
  nameOf: NameOf,
): { subject: string; reason: string | null } | null {
  const isReverting =
    status.activation?.state === "reverting" || exceptions.some((item) => item.reason === "reverting");
  if (!isReverting) return null;
  return {
    subject: resolveRevertingSubject(status.activation, nameOf),
    reason: status.activation?.failure?.reason ?? exceptions.find((item) => item.detail)?.detail ?? null,
  };
}

function formatConfigHeld(held: EdgeStatusView["config_held"] | undefined): EdgeRolloutSummary["configHeld"] {
  if (!held) return null;
  return {
    reason: held.reason,
    reasonLabel: HELD_REASON_LABELS[held.reason] ?? held.reason.replaceAll("_", " "),
    message: held.message,
  };
}

function extractActivationSteps(activation: EdgeStatusView["activation"] | undefined): { done: number; total: number } | null {
  const done = activation?.steps?.done;
  const total = activation?.steps?.total;
  if (done === undefined || total === undefined) return null;
  return { done, total };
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

function rolloutHasProblems(parts: {
  configHeld: EdgeRolloutSummary["configHeld"];
  configMismatch: boolean;
  exceptionsCount: number;
  notLoadedCount: number;
  dependencyGapsCount: number;
  recoveryUnavailable: RecoveryUnavailableSummary | null;
  revertingDetail: { subject: string; reason: string | null } | null;
  activationState: string | null;
}): boolean {
  if (parts.configHeld || parts.configMismatch || parts.recoveryUnavailable || parts.revertingDetail) return true;
  if (parts.exceptionsCount > 0 || parts.notLoadedCount > 0 || parts.dependencyGapsCount > 0) return true;
  return parts.activationState !== null && parts.activationState !== "applied";
}

/** Builds a complete configuration, activation, rollout exception, and rollback summary for a gateway (#1226). */
export function summarizeEdgeRollout(
  status: EdgeStatusLike,
  hasReported: boolean,
  openAlerts: readonly Alert[] | undefined,
  nameOf: NameOf,
): EdgeRolloutSummary {
  const allItems = collectRawRolloutItems(status.rollout).map((item) => mapRolloutItem(item, nameOf));
  const exceptions = allItems.filter((item) => item.state !== "applied" || item.mixed);
  const servedConfig = status.config ? shortId(status.config) : null;
  const activeConfig = resolveActiveConfigId(status);
  const configMismatch = Boolean(servedConfig && activeConfig && servedConfig !== activeConfig);
  const configHeld = formatConfigHeld(status.config_held);
  const activationState = status.activation?.state ?? null;
  const notLoaded = collectNotLoadedParts(status, nameOf);
  const activeBundles = extractActiveBundles(status.versions);
  const dependencyGaps = collectDependencyGaps(status, nameOf);
  const recoveryUnavailable = findRecoveryUnavailable(status, openAlerts);
  const revertingDetail = describeReverting(status, exceptions, nameOf);
  const hasProblems = rolloutHasProblems({
    configHeld,
    configMismatch,
    exceptionsCount: exceptions.length,
    notLoadedCount: notLoaded.length,
    dependencyGapsCount: dependencyGaps.length,
    recoveryUnavailable,
    revertingDetail,
    activationState,
  });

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
    activationSteps: extractActivationSteps(status.activation),
    revertingDetail,
    notLoaded,
    activeBundles,
    rolloutState: status.rollout?.state ?? null,
    exceptions,
    allItems,
    dependencyGaps,
    recoveryUnavailable,
    isHealthy: hasReported && status.online && !hasProblems,
  };
}

export interface HeartbeatFirewallSetStat {
  name: string;
  entries: number;
  max: number;
  fillPercent: number | null;
}

export interface HeartbeatOperationalStats {
  cache: { hits: number; misses: number; staleServed: number; hitRatePercent: number | null } | null;
  firewall: {
    sets: HeartbeatFirewallSetStat[];
    rejects: number;
    monRejects: number;
    ackLate: number;
    servfails: Array<{ cause: string; label: string; count: number }>;
  } | null;
  spool: {
    bytes: number;
    oldestTs: string | null;
    dropped: Array<{ reason: string; count: number }>;
  } | null;
  hasAttention: boolean;
}

function nonNegNumber(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null;
}

function parseCacheStats(metrics: Record<string, unknown> | null): HeartbeatOperationalStats["cache"] {
  if (!metrics) return null;
  const hits = nonNegNumber(metrics.cache_hits);
  const misses = nonNegNumber(metrics.cache_misses);
  const staleServed = nonNegNumber(metrics.stale_served);
  if (hits === null && misses === null && staleServed === null) return null;
  const h = hits ?? 0;
  const m = misses ?? 0;
  const total = h + m;
  return {
    hits: h,
    misses: m,
    staleServed: staleServed ?? 0,
    hitRatePercent: total > 0 ? Math.round((h * 1000) / total) / 10 : null,
  };
}

function parseFirewallSets(rawSets: Record<string, unknown> | null): HeartbeatFirewallSetStat[] {
  if (!rawSets) return [];
  const sets: HeartbeatFirewallSetStat[] = [];
  for (const [name, raw] of Object.entries(rawSets).toSorted(([a], [b]) => a.localeCompare(b))) {
    const obj = asRecord(raw);
    const entries = nonNegNumber(obj?.entries);
    const max = nonNegNumber(obj?.max);
    if (entries === null || max === null) continue;
    sets.push({
      name,
      entries,
      max,
      fillPercent: max > 0 ? Math.round((entries * 1000) / max) / 10 : null,
    });
  }
  return sets;
}

function parseServfails(rawServfail: Record<string, unknown> | null): Array<{ cause: string; label: string; count: number }> {
  if (!rawServfail) return [];
  const out: Array<{ cause: string; label: string; count: number }> = [];
  for (const [cause, raw] of Object.entries(rawServfail).toSorted(([a], [b]) => a.localeCompare(b))) {
    const count = nonNegNumber(raw);
    if (count !== null && count > 0) {
      out.push({ cause, label: label(FW_SERVFAIL, cause), count });
    }
  }
  return out;
}

function parseFirewallStats(
  fw: Record<string, unknown> | null,
  metrics: Record<string, unknown> | null,
): HeartbeatOperationalStats["firewall"] {
  const sets = parseFirewallSets(asRecord(fw?.sets));
  const rejects = nonNegNumber(fw?.rejects);
  const monRejects = nonNegNumber(fw?.mon_rejects);
  const ackLate = nonNegNumber(metrics?.fw_ack_late);
  const servfails = parseServfails(asRecord(metrics?.fw_servfail));
  if (sets.length === 0 && rejects === null && monRejects === null && (ackLate === null || ackLate === 0) && servfails.length === 0) {
    return null;
  }
  return {
    sets,
    rejects: rejects ?? 0,
    monRejects: monRejects ?? 0,
    ackLate: ackLate ?? 0,
    servfails,
  };
}

function parseSpoolStats(
  spool: Record<string, unknown> | null,
  logs: Record<string, unknown> | null,
): HeartbeatOperationalStats["spool"] {
  const bytes = nonNegNumber(spool?.bytes);
  const oldestTs = nonEmptyString(spool?.oldest_ts);
  const droppedObj = asRecord(logs?.dropped);
  const dropped: Array<{ reason: string; count: number }> = [];
  if (droppedObj) {
    for (const [reason, raw] of Object.entries(droppedObj).toSorted(([a], [b]) => a.localeCompare(b))) {
      const count = nonNegNumber(raw);
      if (count !== null && count > 0) dropped.push({ reason, count });
    }
  }
  if (bytes === null && oldestTs === null && dropped.length === 0) return null;
  return { bytes: bytes ?? 0, oldestTs, dropped };
}

function statsRequireAttention(
  firewall: HeartbeatOperationalStats["firewall"],
  spool: HeartbeatOperationalStats["spool"],
): boolean {
  if (firewall?.sets.some((s) => s.fillPercent !== null && s.fillPercent >= 80)) return true;
  if ((firewall?.ackLate ?? 0) > 0 || (firewall?.servfails.length ?? 0) > 0) return true;
  return (spool?.bytes ?? 0) > 0 || (spool?.dropped.length ?? 0) > 0;
}

/** Extracts DNS cache, firewall set capacity/rejections, and log spool backlog defensively from `status.heartbeat` (#1227). */
export function extractHeartbeatOperationalStats(heartbeat: unknown): HeartbeatOperationalStats | null {
  const hb = asRecord(heartbeat);
  if (!hb) return null;
  const metrics = asRecord(hb.metrics);
  const cache = parseCacheStats(metrics);
  const firewall = parseFirewallStats(asRecord(hb.fw), metrics);
  const spool = parseSpoolStats(asRecord(hb.spool), asRecord(hb.logs));
  if (!cache && !firewall && !spool) return null;
  return { cache, firewall, spool, hasAttention: statsRequireAttention(firewall, spool) };
}

export function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function alertDetailKey(alert: Alert): string | null {
  return nonEmptyString(asRecord(alert.details)?.key);
}

/** Finds an open recorded Core alert corresponding to a live gateway condition, requiring an exact key match for keyed conditions. */
export function findMatchingConditionAlert(
  edgeId: string,
  condition: Condition,
  openAlerts: readonly Alert[] | undefined,
): Alert | null {
  if (!openAlerts || openAlerts.length === 0) return null;
  const targetKind = `edge_${condition.kind}`;
  const candidates = openAlerts.filter(
    (a) => a.edge === edgeId && a.state === "open" && a.kind === targetKind,
  );
  if (candidates.length === 0) return null;
  if (condition.key) {
    return candidates.find((a) => alertDetailKey(a) === condition.key) ?? null;
  }
  return candidates.find((a) => alertDetailKey(a) === null) ?? candidates[0] ?? null;
}

function isAlertShownInDedicatedSection(alert: Alert): boolean {
  if (alert.kind === "recovery_unavailable" || alert.kind === "guard_missing") return true;
  if (alert.kind === "edge_external_health_failed" || alert.kind === "edge_external_health_repaired") {
    return alertDetailKey(alert) === GUARD_CHECK_NAME;
  }
  return false;
}

/** Collects open alerts for this gateway that are not already linked directly to an open condition, rollout, or Guard section. */
export function collectUnlinkedEdgeAlerts(
  edgeId: string,
  conditions: readonly Condition[],
  openAlerts: readonly Alert[] | undefined,
): Alert[] {
  if (!openAlerts || openAlerts.length === 0) return [];
  const linkedIds = new Set<number>();
  for (const c of conditions) {
    const match = findMatchingConditionAlert(edgeId, c, openAlerts);
    if (match) linkedIds.add(match.id);
  }
  return openAlerts.filter(
    (a) =>
      a.edge === edgeId &&
      a.state === "open" &&
      !linkedIds.has(a.id) &&
      !isAlertShownInDedicatedSection(a),
  );
}
