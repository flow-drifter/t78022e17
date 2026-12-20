import type { ExternalHealthEntry, GuardStatus } from "@/api/types";

/** Canonical external health drop-in name used by `picket-unifi-guard` (`external_health.rs`). */
export const GUARD_CHECK_NAME = "picket-unifi-guard";

export interface GuardBadge {
  label: string;
  tone: string;
  attention: boolean;
}

/** Consistent Guard status badge shared across the UniFi list, Overview, and gateway inspector (#1230). */
export function guardDisplay(guard: GuardStatus | null | undefined): GuardBadge {
  if (!guard) return { label: "Unknown", tone: "gray", attention: false };
  switch (guard.state) {
    case "ok":
      return {
        label: guard.mode === "monitor" ? "Monitoring" : "Enforcing",
        tone: "green",
        attention: false,
      };
    case "repaired":
      return { label: "Repaired", tone: "amber", attention: false };
    case "failed":
      return { label: "Failed", tone: "red", attention: true };
    case "not_installed":
      return { label: "Not installed", tone: "amber", attention: true };
    default:
      return { label: "Unknown", tone: "gray", attention: false };
  }
}

export function partitionExternalHealth(entries: readonly ExternalHealthEntry[] | undefined): {
  guardExternal: ExternalHealthEntry | null;
  otherExternal: ExternalHealthEntry[];
} {
  if (!entries || entries.length === 0) {
    return { guardExternal: null, otherExternal: [] };
  }
  let guardExternal: ExternalHealthEntry | null = null;
  const otherExternal: ExternalHealthEntry[] = [];
  for (const entry of entries) {
    if (entry.name === GUARD_CHECK_NAME && guardExternal === null) {
      guardExternal = entry;
    } else {
      otherExternal.push(entry);
    }
  }
  return { guardExternal, otherExternal };
}

export function unixSecondsToIso(unixSecs: number | null | undefined): string | null {
  if (typeof unixSecs !== "number" || !Number.isFinite(unixSecs) || unixSecs <= 0) return null;
  return new Date(unixSecs * 1000).toISOString();
}

export function formatMaxAge(maxAgeSecs: number | null | undefined): string | null {
  if (typeof maxAgeSecs !== "number" || !Number.isFinite(maxAgeSecs) || maxAgeSecs <= 0) return null;
  if (maxAgeSecs % 3600 === 0) {
    const h = maxAgeSecs / 3600;
    return `${h} ${h === 1 ? "hour" : "hours"}`;
  }
  if (maxAgeSecs % 60 === 0) {
    const m = maxAgeSecs / 60;
    return `${m} ${m === 1 ? "minute" : "minutes"}`;
  }
  return `${maxAgeSecs} s`;
}

export interface ConsolidatedGuardSummary {
  badge: GuardBadge;
  confirmedNotInstalled: boolean;
  installationEvidence: string;
  reportName: string | null;
  externalStatus: ExternalHealthEntry["status"] | null;
  mode: string | null;
  version: string | null;
  externalVersionDiff: string | null;
  checkedAtIso: string | null;
  maxAgeLabel: string | null;
  repairCount: number | null;
  lastRepairAt: string | null;
  summary: string | null;
  externalSummaryDiff: string | null;
  failures: string[];
  repairedIssues: string[];
  discrepancyNote: string | null;
  emptyMessage: string | null;
}

function externalOnlyBadge(ext: ExternalHealthEntry): GuardBadge {
  switch (ext.status) {
    case "ok":
      return { label: "Healthy", tone: "green", attention: false };
    case "repaired":
      return { label: "Repaired", tone: "amber", attention: false };
    case "failed":
      return { label: "Failed", tone: "red", attention: true };
    case "stale":
      return { label: "Report stale", tone: "amber", attention: true };
    case "invalid":
      return { label: "Report invalid", tone: "amber", attention: true };
    default:
      return { label: "Unknown", tone: "gray", attention: false };
  }
}

function resolveBadge(
  guard: GuardStatus | null | undefined,
  guardExternal: ExternalHealthEntry | null,
): GuardBadge {
  if (guard?.state === "not_installed" || guard?.installed === false) {
    return { label: "Not installed", tone: "amber", attention: true };
  }
  if (guard && guard.state !== "unknown") {
    return guardDisplay(guard);
  }
  if (guardExternal) {
    return externalOnlyBadge(guardExternal);
  }
  return guardDisplay(guard);
}

function describeInstallationEvidence(
  guard: GuardStatus | null | undefined,
  confirmedNotInstalled: boolean,
): string {
  if (confirmedNotInstalled) return "Confirmed not installed (local host probe)";
  if (guard?.installed === true) return "Confirmed installed (local host probe)";
  return "Host probe did not confirm installation";
}

function describeDiscrepancy(
  guard: GuardStatus | null | undefined,
  guardExternal: ExternalHealthEntry | null,
  confirmedNotInstalled: boolean,
): string | null {
  if (!guard || !guardExternal) return null;
  const extStatus = guardExternal.status ?? "unknown";
  if (confirmedNotInstalled) {
    return `Host probe confirmed Guard is not installed, while drop-in report "${GUARD_CHECK_NAME}" still reports "${extStatus}".`;
  }
  if (guard.installed === true && (extStatus === "stale" || extStatus === "invalid")) {
    return `Host probe confirmed Guard is installed, but the "${GUARD_CHECK_NAME}" report is ${extStatus}. A stale or invalid report does not mean Guard is uninstalled.`;
  }
  if (guard.state !== "unknown" && extStatus !== guard.state) {
    return `Typed Guard status reports "${guard.state}", while drop-in report "${GUARD_CHECK_NAME}" reports "${extStatus}".`;
  }
  return null;
}

function resolveEmptyMessage(
  guard: GuardStatus | null | undefined,
  guardExternal: ExternalHealthEntry | null,
  confirmedNotInstalled: boolean,
  online: boolean,
): string | null {
  if (confirmedNotInstalled) return null;
  const hasTypedDetails = Boolean(
    guard &&
      (guard.state === "ok" ||
        guard.state === "repaired" ||
        guard.state === "failed" ||
        guard.installed === true ||
        guard.checked_at ||
        guard.summary ||
        guard.version ||
        guard.mode),
  );
  if (hasTypedDetails || guardExternal) return null;
  return online
    ? "Guard installation could not be confirmed from the last report. A missing report alone does not mean Guard is uninstalled."
    : "Guard status cannot be verified while this gateway is offline.";
}

/**
 * Merges `status.guard` and the canonical `picket-unifi-guard` external health report into a single
 * coherent summary without hiding legitimate differences or treating missing/stale reports as absence (#1230).
 */
export function summarizeGatewayGuard(
  guard: GuardStatus | null | undefined,
  guardExternal: ExternalHealthEntry | null,
  online: boolean,
): ConsolidatedGuardSummary {
  const confirmedNotInstalled = guard?.state === "not_installed" || guard?.installed === false;
  const badge = resolveBadge(guard, guardExternal);
  const version = guard?.version || guardExternal?.version || null;
  const externalVersionDiff =
    guard?.version && guardExternal?.version && guard.version !== guardExternal.version
      ? guardExternal.version
      : null;
  const summary = guard?.summary || guardExternal?.summary || null;
  const externalSummaryDiff =
    guard?.summary && guardExternal?.summary && guard.summary !== guardExternal.summary
      ? guardExternal.summary
      : null;
  const checkedAtIso = guard?.checked_at || unixSecondsToIso(guardExternal?.checked_at_unix);
  const maxAgeLabel = formatMaxAge(guardExternal?.max_age_secs);

  return {
    badge,
    confirmedNotInstalled,
    installationEvidence: describeInstallationEvidence(guard, confirmedNotInstalled),
    reportName: guardExternal?.name ?? null,
    externalStatus: guardExternal?.status ?? null,
    mode: guard?.mode ?? null,
    version,
    externalVersionDiff,
    checkedAtIso,
    maxAgeLabel,
    repairCount: guard?.repair_count ?? null,
    lastRepairAt: guard?.last_repair_at ?? null,
    summary,
    externalSummaryDiff,
    failures: guard?.failures ?? [],
    repairedIssues: guard?.repaired_issues ?? [],
    discrepancyNote: describeDiscrepancy(guard, guardExternal, confirmedNotInstalled),
    emptyMessage: resolveEmptyMessage(guard, guardExternal, confirmedNotInstalled, online),
  };
}
