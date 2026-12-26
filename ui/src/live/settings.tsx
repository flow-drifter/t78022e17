import { useLayoutEffect, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, ChartNoAxesCombined, Database, FileCheck, Filter, Globe, Network, Radar, ShieldCheck } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import {
  StaleSettings,
  useConfigIssues,
  usePinnedSettingsVersion,
  useSaveSettings,
  useSettings,
} from "@/api/queries/core";
import { useEntities } from "@/api/queries/entities";
import {
  useDnssecQueue,
  useRecentDnssecResults,
  type DnssecOutcomeFilter,
} from "@/api/queries/network";
import type {
  CrosscheckConflict,
  DnssecResult,
  Issue,
  SettingsView,
} from "@/api/types";
import { put } from "@/features/lists/inherit";
import { formatExactDuration, parseCoreDuration, parseRetentionDuration } from "@/lib/duration";
import { validateBindAddress } from "@/lib/ip";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { SETTING_DEFAULTS, corePortDefaults } from "./defaults";
import {
  Choice,
  FactList,
  InheritedField,
  InlineEdit,
  Note,
  Section,
  SettingInput,
  State,
  Toggle,
  editMark,
  type Dependency,
} from "../../console/primitives";
import { countLabel, fmt, type Go, type Page } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { SettingsConflictBanner, useSettingsConflictReload } from "./administration";
import { classifyLiveDnsGroups } from "./dns-groups";
import { NestedCreateDialog } from "./nested-create";
import { useLiveSession } from "./provider";
import {
  computePendingRestartSummary,
  recordSavedRestartGuidance,
  settingRequiresRestart,
  useRecordedRestartGuidance,
} from "./restart-guidance";
import { LiveSafetySettingsSection, countSafetyOverrides, type SafetyDraft } from "./safety";
import { mapWriteError } from "./write-feedback";

export interface LiveSettingFieldMeta {
  section: string;
  sectionTitle: string;
  path: string;
  label: string;
  aliases: string;
}

export const LIVE_SETTINGS_FIELDS: readonly LiveSettingFieldMeta[] = [
  {
    section: "retention",
    sectionTitle: "Data retention",
    path: "retention.short_term",
    label: "Short-term storage",
    aliases: "query logs edge spools metrics trial matches feed runs lookup blocks dnssec temp allows 72h 3d",
  },
  {
    section: "retention",
    sectionTitle: "Data retention",
    path: "retention.long_term",
    label: "Long-term storage",
    aliases: "feed checks change summaries daily summaries resolved alerts 60d",
  },
  {
    section: "feeds",
    sectionTitle: "Feed limits",
    path: "feeds.max_download_mib",
    label: "Maximum download (MiB)",
    aliases: "feed download limit mib",
  },
  {
    section: "feeds",
    sectionTitle: "Feed limits",
    path: "feeds.max_per_provider",
    label: "Feeds per provider",
    aliases: "feed provider limit",
  },
  {
    section: "firewall",
    sectionTitle: "Destination firewall",
    path: "firewall.grace_s",
    label: "Grace after DNS expiry (seconds)",
    aliases: "network firewall grace dns expiry global",
  },
  {
    section: "dnssec",
    sectionTitle: "DNSSEC audit",
    path: "dnssec.audit.enabled",
    label: "Enable DNSSEC audit",
    aliases: "dnssec signature audit",
  },
  {
    section: "dnssec",
    sectionTitle: "DNSSEC audit",
    path: "dnssec.group",
    label: "DNSSEC upstream group",
    aliases: "dnssec group",
  },
  {
    section: "dnssec",
    sectionTitle: "DNSSEC audit",
    path: "dnssec.dedupe_window",
    label: "Audit repeat interval",
    aliases: "dnssec dedupe window",
  },
  {
    section: "dnssec",
    sectionTitle: "DNSSEC audit",
    path: "dnssec.max_per_minute",
    label: "Checks per minute",
    aliases: "dnssec rate limit",
  },
  {
    section: "crosscheck",
    sectionTitle: "Independent DNS check",
    path: "crosscheck.enabled",
    label: "Cross-check unsigned answers",
    aliases: "crosscheck independent dns",
  },
  {
    section: "crosscheck",
    sectionTitle: "Independent DNS check",
    path: "crosscheck.group",
    label: "Independent upstream group",
    aliases: "crosscheck group",
  },
  {
    section: "crosscheck",
    sectionTitle: "Independent DNS check",
    path: "crosscheck.negative",
    label: "Check negative answers",
    aliases: "crosscheck independent dns nxdomain nodata negative",
  },
  {
    section: "crosscheck",
    sectionTitle: "Independent DNS check",
    path: "crosscheck.sinkhole",
    label: "Check sinkhole answers",
    aliases: "crosscheck independent dns sinkhole block page",
  },
  {
    section: "crosscheck",
    sectionTitle: "Independent DNS check",
    path: "crosscheck.dedupe_window",
    label: "Cross-check repeat interval",
    aliases: "crosscheck independent dns dedupe window repeat interval",
  },
  {
    section: "crosscheck",
    sectionTitle: "Independent DNS check",
    path: "crosscheck.max_per_minute",
    label: "Cross-checks per minute",
    aliases: "crosscheck independent dns rate limit",
  },
  {
    section: "resolver",
    sectionTitle: "Core DNS",
    path: "resolver",
    label: "Resolve service hostnames",
    aliases: "core resolver system dns upstream group",
  },
  {
    section: "metrics",
    sectionTitle: "Metrics endpoint",
    path: "metrics.enabled",
    label: "Enable metrics endpoint",
    aliases: "prometheus metrics export",
  },
  {
    section: "metrics",
    sectionTitle: "Metrics endpoint",
    path: "metrics.port",
    label: "Metrics port",
    aliases: "prometheus port 9464",
  },
  {
    section: "metrics",
    sectionTitle: "Metrics endpoint",
    path: "metrics.bind",
    label: "Metrics bind address",
    aliases: "prometheus metrics bind address listener",
  },
];

const CROSSCHECK_SUB_FIELDS = [
  "crosscheck.group",
  "crosscheck.negative",
  "crosscheck.sinkhole",
  "crosscheck.dedupe_window",
  "crosscheck.max_per_minute",
] as const;

type EditValue = string | boolean | null;

// Distinct UI sentinel outside valid upstream-group slug IDs so a group named "system" cannot
// collide with Core's "system" resolver option.
const SYSTEM_RESOLVER_SENTINEL = "$system";

function formatRetentionInput(duration: string | undefined, fallback: string): string {
  const raw = duration ?? fallback;
  const secs = parseCoreDuration(raw);
  if (secs !== null && secs > 0) {
    if (secs % 86_400 === 0) return `${secs / 86_400}d`;
    return formatExactDuration(secs);
  }
  return raw;
}

function formatDedupeInput(duration: string | undefined, fallback: string): string {
  const raw = duration ?? fallback;
  const secs = parseCoreDuration(raw);
  if (secs !== null && secs > 0) {
    if (secs % 3600 === 0) return `${secs / 3600}h`;
    return formatExactDuration(secs);
  }
  return raw;
}

function outcomeTone(outcome: string): string {
  if (outcome === "secure") return "green";
  if (outcome === "bogus") return "red";
  if (outcome === "indeterminate") return "amber";
  return "gray";
}

function readSettingValue(view: SettingsView, path: string): string | boolean {
  const s = view.settings;
  switch (path) {
    case "retention.short_term":
      return formatRetentionInput(s.retention?.short_term, "3d");
    case "retention.long_term":
      return formatRetentionInput(s.retention?.long_term, "60d");
    case "feeds.max_download_mib":
      return String(s.feeds?.max_download_mib ?? 256);
    case "feeds.max_per_provider":
      return String(s.feeds?.max_per_provider ?? 100);
    case "firewall.grace_s":
      return String(s.firewall?.grace_s ?? 120);
    case "dnssec.audit.enabled":
      return s.dnssec?.audit?.enabled ?? true;
    case "dnssec.group":
      return s.dnssec?.group ?? "cloudflare";
    case "dnssec.dedupe_window":
      return formatDedupeInput(s.dnssec?.dedupe_window, "24h");
    case "dnssec.max_per_minute":
      return String(s.dnssec?.max_per_minute ?? 120);
    case "crosscheck.enabled":
      return s.crosscheck?.enabled ?? false;
    case "crosscheck.group":
      return s.crosscheck?.group ?? "";
    case "crosscheck.negative":
      return s.crosscheck?.negative ?? true;
    case "crosscheck.sinkhole":
      return s.crosscheck?.sinkhole ?? true;
    case "crosscheck.dedupe_window":
      return formatDedupeInput(s.crosscheck?.dedupe_window, "24h");
    case "crosscheck.max_per_minute":
      return String(s.crosscheck?.max_per_minute ?? 60);
    case "resolver":
      return s.resolver && typeof s.resolver === "object" ? s.resolver.group : SYSTEM_RESOLVER_SENTINEL;
    case "metrics.enabled":
      return s.metrics?.enabled ?? false;
    case "metrics.port":
      return String(s.metrics?.port ?? corePortDefaults.metrics);
    case "metrics.bind":
      return s.metrics?.bind ?? "";
    default:
      return "";
  }
}

/** Sets a setting in the patch, in place. The resolver's draft value is a group's id or the system sentinel. */
function setNestedPath(target: Record<string, unknown>, path: string, value: unknown) {
  if (path === "resolver") {
    if (value === null) target.resolver = null;
    else if (value === SYSTEM_RESOLVER_SENTINEL) target.resolver = "system";
    else target.resolver = { group: value };
    return;
  }
  Object.assign(target, put(target, path, value));
}

function validateMetricsPort(
  metricsEnabled: boolean,
  portRaw: string,
  portReset: boolean,
  view: SettingsView,
): string | null {
  if (!metricsEnabled) return null;
  const port = portReset ? corePortDefaults.metrics : Number(portRaw.trim());
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return "Metrics port must be between 1 and 65535 when metrics are enabled.";
  }
  const s = view.settings;
  const others: [string, number | null | undefined][] = [
    ["administration port", s.web?.port],
    ["downloads port", s.downloads?.port],
    ["plain-HTTP downloads port", s.downloads?.http_port],
    ["gateway connection port", s.edge_api?.port],
  ];
  for (const [label, other] of others) {
    if (other != null && port === other) {
      return `Metrics port must differ from the ${label} (${other}).`;
    }
  }
  return null;
}

const INTEGER_SETTING_BOUNDS: Record<string, { min: number; max: number; label: string }> = {
  "feeds.max_download_mib": { min: 1, max: 4096, label: "Maximum download (MiB)" },
  "feeds.max_per_provider": { min: 1, max: 1000, label: "Feeds per provider" },
  "firewall.grace_s": { min: 0, max: 86_400, label: "Grace after DNS expiry" },
  "dnssec.max_per_minute": { min: 1, max: 100_000, label: "Checks per minute" },
  "crosscheck.max_per_minute": { min: 1, max: 100_000, label: "Cross-checks per minute" },
  "metrics.port": { min: 0, max: 65_535, label: "Metrics port" },
};

function applyRetentionEdit(patch: Record<string, unknown>, errors: Record<string, string>, path: string, edit: string) {
  const parsed = parseRetentionDuration(edit);
  if (!parsed || parsed.seconds < 3600 || parsed.seconds > 366 * 86_400) {
    errors[path] = "Enter a Core duration between 1h and 366d (for example 72h, 3d, or 1d12h), or whole days.";
    return;
  }
  setNestedPath(patch, path, parsed.normalized);
}

function applyDedupeEdit(patch: Record<string, unknown>, errors: Record<string, string>, path: string, edit: string) {
  const text = edit.trim();
  const secs = parseCoreDuration(text);
  if (secs === null || secs < 60 || secs > 30 * 86_400) {
    errors[path] = "Enter a Core duration between 1m and 30d (for example 24h or 1h30m).";
    return;
  }
  setNestedPath(patch, path, text);
}

function applyIntegerEdit(patch: Record<string, unknown>, errors: Record<string, string>, path: string, edit: string) {
  const bounds = INTEGER_SETTING_BOUNDS[path];
  if (!bounds) return;
  const trimmed = edit.trim();
  if (!/^\d+$/.test(trimmed)) {
    errors[path] =
      path === "firewall.grace_s"
        ? "Enter a whole number between 0 and 86,400 seconds."
        : `Enter a whole number between ${bounds.min} and ${bounds.max}.`;
    return;
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < bounds.min || parsed > bounds.max) {
    errors[path] =
      path === "firewall.grace_s"
        ? "Grace after DNS expiry must be between 0 and 86,400 seconds."
        : `${bounds.label} must be between ${bounds.min} and ${bounds.max}.`;
    return;
  }
  setNestedPath(patch, path, parsed);
}

function applyBindEdit(patch: Record<string, unknown>, errors: Record<string, string>, path: string, edit: string) {
  const res = validateBindAddress(edit);
  if (!res.ok) {
    errors[path] = res.error;
    return;
  }
  setNestedPath(patch, path, res.value);
}

function applySettingEdit(patch: Record<string, unknown>, errors: Record<string, string>, path: string, edit: EditValue) {
  if (edit === null) {
    setNestedPath(patch, path, null);
    return;
  }
  if (path === "retention.short_term" || path === "retention.long_term") {
    applyRetentionEdit(patch, errors, path, String(edit));
  } else if (path === "dnssec.dedupe_window" || path === "crosscheck.dedupe_window") {
    applyDedupeEdit(patch, errors, path, String(edit));
  } else if (path === "metrics.bind") {
    applyBindEdit(patch, errors, path, String(edit));
  } else if (Object.hasOwn(INTEGER_SETTING_BOUNDS, path)) {
    applyIntegerEdit(patch, errors, path, String(edit));
  } else {
    setNestedPath(patch, path, edit);
  }
}

const METRICS_RESTART_PATHS = ["metrics.enabled", "metrics.port", "metrics.bind"] as const;

/**
 * The metrics listener as restart guidance compares it: a port or bind only while metrics are
 * enabled, a blank bind as none, and the port as a number.
 */
function metricsListenerValues(
  metrics: { enabled?: boolean | null; port?: number | null; bind?: string | null } | null | undefined,
): Record<(typeof METRICS_RESTART_PATHS)[number], unknown> {
  const enabled = Boolean(metrics?.enabled);
  return {
    "metrics.enabled": enabled,
    "metrics.port": enabled ? (metrics?.port ?? corePortDefaults.metrics) : null,
    "metrics.bind": enabled ? metrics?.bind?.trim() || null : null,
  };
}

type LiveDnsGroups = ReturnType<typeof classifyLiveDnsGroups>;

interface DnsGroupReadiness {
  groupsReady: boolean;
  crosscheckReady: boolean;
  groupsLoading: boolean;
  crosscheckLoading: boolean;
}

function resolveEffectiveSetting(view: SettingsView, edits: Record<string, EditValue>, path: string): string | boolean {
  const edit = edits[path];
  if (edit === undefined) return readSettingValue(view, path);
  if (edit === null) return path === "resolver" ? SYSTEM_RESOLVER_SENTINEL : (SETTING_DEFAULTS[path] ?? "");
  return edit;
}

function validateCrosscheckGroupEdit(
  group: string,
  view: SettingsView,
  dnsGroups: LiveDnsGroups,
  readiness: DnsGroupReadiness,
): string | null {
  if (!group) {
    return "Choose an independent encrypted upstream group for cross-checks.";
  }
  if (readiness.crosscheckReady) {
    const savedEnabled = Boolean(view.settings.crosscheck?.enabled);
    const allowPausedGroup =
      savedEnabled && view.crosscheck_paused ? (view.settings.crosscheck?.group ?? undefined) : undefined;
    return dnsGroups.validateEncryptedGroup(group, { crosscheck: true, allowPausedGroup });
  }
  if (readiness.groupsReady) {
    const baseProblem = dnsGroups.validateEncryptedGroup(group);
    if (baseProblem) return baseProblem;
  }
  if (readiness.crosscheckLoading) {
    return "Still loading upstream groups and forwarding paths. Try again in a moment.";
  }
  return null;
}

function validateEncryptedSettingGroup(
  group: string,
  dnsGroups: LiveDnsGroups,
  readiness: DnsGroupReadiness,
): string | null {
  if (readiness.groupsReady) return dnsGroups.validateEncryptedGroup(group);
  if (readiness.groupsLoading) return "Still loading upstream groups. Try again in a moment.";
  return null;
}

function recordFieldError(errors: Record<string, string>, key: string, problem: string | null) {
  if (problem) errors[key] = problem;
}

function validateDnsGroupEdits(
  edits: Record<string, EditValue>,
  view: SettingsView,
  errors: Record<string, string>,
  dnsGroups: LiveDnsGroups,
  readiness: DnsGroupReadiness,
) {
  const crosscheckEnabled = Boolean(resolveEffectiveSetting(view, edits, "crosscheck.enabled"));
  const crosscheckEdited = Object.hasOwn(edits, "crosscheck.enabled") || Object.hasOwn(edits, "crosscheck.group");
  if (crosscheckEnabled && crosscheckEdited) {
    const group = String(resolveEffectiveSetting(view, edits, "crosscheck.group"));
    recordFieldError(errors, "crosscheck.group", validateCrosscheckGroupEdit(group, view, dnsGroups, readiness));
  }
  if (Object.hasOwn(edits, "dnssec.group")) {
    const group = String(resolveEffectiveSetting(view, edits, "dnssec.group") || "cloudflare");
    recordFieldError(errors, "dnssec.group", validateEncryptedSettingGroup(group, dnsGroups, readiness));
  }
  if (Object.hasOwn(edits, "resolver")) {
    const resolver = String(resolveEffectiveSetting(view, edits, "resolver") || SYSTEM_RESOLVER_SENTINEL);
    if (resolver !== SYSTEM_RESOLVER_SENTINEL) {
      recordFieldError(errors, "resolver", validateEncryptedSettingGroup(resolver, dnsGroups, readiness));
    }
  }
}

function buildSettingsPatch(
  edits: Record<string, EditValue>,
  view: SettingsView,
  metricsEnabled: boolean,
  dnsGroups: LiveDnsGroups,
  readiness: DnsGroupReadiness,
): { patch: Record<string, unknown>; errors: Record<string, string> } {
  const patch: Record<string, unknown> = {};
  const errors: Record<string, string> = {};

  const metricsPortReset = edits["metrics.port"] === null;
  const metricsPortRaw =
    typeof edits["metrics.port"] === "string"
      ? edits["metrics.port"]
      : String(readSettingValue(view, "metrics.port"));
  const metricsProblem = validateMetricsPort(metricsEnabled, metricsPortRaw, metricsPortReset, view);
  if (metricsProblem) errors["metrics.port"] = metricsProblem;

  validateDnsGroupEdits(edits, view, errors, dnsGroups, readiness);

  for (const [path, edit] of Object.entries(edits)) {
    applySettingEdit(patch, errors, path, edit);
  }
  return { patch, errors };
}

interface SettingsFormCtx {
  edits: Record<string, EditValue>;
  stored: ReadonlySet<string>;
  fieldErrors: Record<string, string>;
  currentValue: (path: string) => string | boolean;
  effectiveValue: (path: string) => string | boolean;
  isDirty: (path: string) => boolean;
  isOverridden: (path: string) => boolean;
  showField: (path: string) => boolean;
  showSection: (paths: readonly string[]) => boolean;
  resetAction: (path: string) => (() => void) | undefined;
  updateField: (path: string, nextVal: EditValue | undefined) => void;
  updateFields: (changes: ReadonlyArray<[string, EditValue | undefined]>) => void;
  clearError: (path: string) => void;
}

function SettingFieldError({ message }: Readonly<{ message?: string }>) {
  if (!message) return null;
  return (
    <span className="field-error" role="alert">
      {message}
    </span>
  );
}

function RetentionSettingsSection({ ctx }: Readonly<{ ctx: SettingsFormCtx }>) {
  if (!ctx.showSection(["retention.short_term", "retention.long_term"])) return null;
  return (
    <section id="settings-retention">
      <h2>
        <Database size={16} aria-hidden />
        Data retention
      </h2>
      <p>
        Shared retention windows govern stored history. Technical limits (previous raw download counts, temporary grant
        lifetimes and pending edge registration expiry) remain separate at their system defaults.
      </p>
      {ctx.showField("retention.short_term") && (
        <div>
          <InheritedField
            inline
            label="Short-term storage"
            description="Query logs, edge spools, trial matches, metrics, feed runs, lookup blocks, DNSSEC results, ended temporary allows and configuration history."
            help="Enter a duration from 1h to 366d (for example 72h or 3d), or a whole number of days. Default: 3d (72h)."
            baseline="3d (72h)"
            reset={ctx.resetAction("retention.short_term")}
          >
            <SettingInput
              aria-label="Short-term storage"
              required={ctx.edits["retention.short_term"] !== null}
              spellCheck={false}
              placeholder={ctx.edits["retention.short_term"] === null ? "Picket default (3d)" : "3d"}
              value={String(ctx.currentValue("retention.short_term"))}
              {...editMark(ctx.isDirty("retention.short_term"))}
              onChange={(e) => ctx.updateField("retention.short_term", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["retention.short_term"]} />
        </div>
      )}
      {ctx.showField("retention.long_term") && (
        <div>
          <InheritedField
            inline
            label="Long-term storage"
            description="Feed provider checks, feed checks, change summaries and resolved alerts (aged from resolution time). Open, reopened, live and pinned data are protected."
            help="Enter a duration from 1h to 366d (for example 60d), or a whole number of days. Default: 60d."
            baseline="60d"
            reset={ctx.resetAction("retention.long_term")}
          >
            <SettingInput
              aria-label="Long-term storage"
              required={ctx.edits["retention.long_term"] !== null}
              spellCheck={false}
              placeholder={ctx.edits["retention.long_term"] === null ? "Picket default (60d)" : "60d"}
              value={String(ctx.currentValue("retention.long_term"))}
              {...editMark(ctx.isDirty("retention.long_term"))}
              onChange={(e) => ctx.updateField("retention.long_term", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["retention.long_term"]} />
        </div>
      )}
    </section>
  );
}

function FeedLimitsSection({ ctx }: Readonly<{ ctx: SettingsFormCtx }>) {
  if (!ctx.showSection(["feeds.max_download_mib", "feeds.max_per_provider"])) return null;
  return (
    <section id="settings-feeds">
      <h2>
        <ShieldCheck size={16} aria-hidden />
        Feed limits
      </h2>
      {ctx.showField("feeds.max_download_mib") && (
        <div>
          <InheritedField
            inline
            label="Maximum download (MiB)"
            help="Maximum size of one decompressed feed file (1 to 4096 MiB)."
            baseline="256"
            reset={ctx.resetAction("feeds.max_download_mib")}
          >
            <SettingInput
              aria-label="Maximum download (MiB)"
              type="number"
              min={1}
              max={4096}
              required={ctx.edits["feeds.max_download_mib"] !== null}
              placeholder={ctx.edits["feeds.max_download_mib"] === null ? "Picket default" : undefined}
              value={String(ctx.currentValue("feeds.max_download_mib"))}
              {...editMark(ctx.isDirty("feeds.max_download_mib"))}
              onChange={(e) => ctx.updateField("feeds.max_download_mib", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["feeds.max_download_mib"]} />
        </div>
      )}
      {ctx.showField("feeds.max_per_provider") && (
        <div>
          <InheritedField
            inline
            label="Feeds per provider"
            help="Maximum number of feeds created under a single provider (1 to 1000)."
            baseline="100"
            reset={ctx.resetAction("feeds.max_per_provider")}
          >
            <SettingInput
              aria-label="Feeds per provider"
              type="number"
              min={1}
              max={1000}
              required={ctx.edits["feeds.max_per_provider"] !== null}
              placeholder={ctx.edits["feeds.max_per_provider"] === null ? "Picket default" : undefined}
              value={String(ctx.currentValue("feeds.max_per_provider"))}
              {...editMark(ctx.isDirty("feeds.max_per_provider"))}
              onChange={(e) => ctx.updateField("feeds.max_per_provider", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["feeds.max_per_provider"]} />
        </div>
      )}
    </section>
  );
}

function FirewallSettingsSection({ ctx }: Readonly<{ ctx: SettingsFormCtx }>) {
  if (!ctx.showSection(["firewall.grace_s"])) return null;
  return (
    <section id="settings-firewall">
      <h2>
        <Network size={16} aria-hidden />
        Destination firewall
      </h2>
      {ctx.showField("firewall.grace_s") && (
        <div>
          <InheritedField
            inline
            label="Grace after DNS expiry (seconds)"
            description="Keep addresses admitted from DNS answers allowed for this many extra seconds after the answer's TTL expires. Set 0 for no extra time."
            help="Applies across all gateways and networks (0 to 86,400 seconds)."
            baseline="120"
            reset={ctx.resetAction("firewall.grace_s")}
          >
            <SettingInput
              aria-label="Grace after DNS expiry (seconds)"
              type="number"
              min={0}
              max={86400}
              required={ctx.edits["firewall.grace_s"] !== null}
              placeholder={ctx.edits["firewall.grace_s"] === null ? "Picket default" : undefined}
              value={String(ctx.currentValue("firewall.grace_s"))}
              {...editMark(ctx.isDirty("firewall.grace_s"))}
              onChange={(e) => ctx.updateField("firewall.grace_s", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["firewall.grace_s"]} />
        </div>
      )}
    </section>
  );
}

function DnssecSettingsSection({
  ctx,
  groupOptions,
  unavailable,
  onCreateGroup,
}: Readonly<{
  ctx: SettingsFormCtx;
  groupOptions: { value: string; label: string }[];
  unavailable: (id: string) => string | undefined;
  onCreateGroup: (req: Dependency) => void;
}>) {
  if (!ctx.showSection(["dnssec.audit.enabled", "dnssec.group", "dnssec.dedupe_window", "dnssec.max_per_minute"])) {
    return null;
  }
  const dnssecGroup = String(ctx.effectiveValue("dnssec.group") || "cloudflare");
  const options =
    groupOptions.some((o) => o.value === dnssecGroup)
      ? groupOptions
      : [...groupOptions, { value: dnssecGroup, label: `${escapeControl(dnssecGroup)} (missing)` }];
  return (
    <section id="settings-dnssec">
      <h2>
        <FileCheck size={16} aria-hidden />
        DNSSEC audit
      </h2>
      {ctx.showField("dnssec.audit.enabled") && (
        <InheritedField
          inline
          label="Enable DNSSEC audit"
          help="Core verifies DNSSEC signatures in the background and raises alerts without delaying client replies."
          baseline="Enabled"
          reset={ctx.resetAction("dnssec.audit.enabled")}
        >
          <Toggle
            label="Enable DNSSEC audit"
            value={Boolean(ctx.effectiveValue("dnssec.audit.enabled"))}
            edited={ctx.isDirty("dnssec.audit.enabled")}
            onChange={(v) => ctx.updateField("dnssec.audit.enabled", v)}
          />
        </InheritedField>
      )}
      {ctx.showField("dnssec.group") && (
        <div>
          <InheritedField
            inline
            label="DNSSEC upstream group"
            help="Encrypted upstream group Core asks for DNSSEC keys."
            baseline="cloudflare"
            reset={ctx.resetAction("dnssec.group")}
          >
            <Choice
              label="DNSSEC upstream group"
              value={dnssecGroup}
              edited={ctx.isDirty("dnssec.group")}
              options={options}
              unavailable={unavailable}
              create={{ page: "groups", open: onCreateGroup, encrypted: true }}
              onChange={(v) => ctx.updateField("dnssec.group", v)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["dnssec.group"]} />
        </div>
      )}
      {ctx.showField("dnssec.dedupe_window") && (
        <div>
          <InheritedField
            inline
            label="Audit repeat interval"
            help="How long Core reuses a DNSSEC result for a name it had to look up again because the reply was too large to log or failed (1m to 30d, default 24h). Short-term storage limits it. Replies in the query log are each checked."
            baseline="24h"
            reset={ctx.resetAction("dnssec.dedupe_window")}
          >
            <SettingInput
              aria-label="Audit repeat interval"
              spellCheck={false}
              required={ctx.edits["dnssec.dedupe_window"] !== null}
              placeholder={ctx.edits["dnssec.dedupe_window"] === null ? "Picket default (24h)" : "24h"}
              value={String(ctx.currentValue("dnssec.dedupe_window"))}
              {...editMark(ctx.isDirty("dnssec.dedupe_window"))}
              onChange={(e) => ctx.updateField("dnssec.dedupe_window", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["dnssec.dedupe_window"]} />
        </div>
      )}
      {ctx.showField("dnssec.max_per_minute") && (
        <div>
          <InheritedField
            inline
            label="Checks per minute"
            help="Maximum DNSSEC audit lookups per minute (1 to 100000)."
            baseline="120"
            reset={ctx.resetAction("dnssec.max_per_minute")}
          >
            <SettingInput
              aria-label="Checks per minute"
              type="number"
              min={1}
              max={100000}
              required={ctx.edits["dnssec.max_per_minute"] !== null}
              placeholder={ctx.edits["dnssec.max_per_minute"] === null ? "Picket default" : undefined}
              value={String(ctx.currentValue("dnssec.max_per_minute"))}
              {...editMark(ctx.isDirty("dnssec.max_per_minute"))}
              onChange={(e) => ctx.updateField("dnssec.max_per_minute", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["dnssec.max_per_minute"]} />
        </div>
      )}
    </section>
  );
}

function CrosscheckPausedBanner({
  conflicts,
  pausedAlert,
  go,
}: Readonly<{
  conflicts: readonly CrosscheckConflict[];
  pausedAlert: { id: number; title: string } | undefined;
  go: Go;
}>) {
  return (
    <Note
      severity="warning"
      title="Independent checks paused"
      action={
        pausedAlert ? (
          <a className="text-link" {...go.link("alerts", String(pausedAlert.id))}>
            Open alert <ArrowUpRight size={14} />
          </a>
        ) : undefined
      }
    >
      <p>
        Device DNS and the configured independent group currently share a provider. Ordinary DNS and DNSSEC auditing
        continue running; independent checks resume automatically once the providers are separate.
      </p>
      {conflicts.length > 0 && (
        <ul>
          {conflicts.map((c) => (
            <li key={`${c.upstream}:${c.forwarding_upstream}:${c.code}`}>
              {escapeControl(c.message || c.detail)}
            </li>
          ))}
        </ul>
      )}
    </Note>
  );
}

function renderCrosscheckState(enabled: boolean, paused: boolean): ReactNode {
  if (!enabled) return <State tone="gray">Off</State>;
  if (paused) return <State tone="amber">Paused (overlap)</State>;
  return <State tone="green">Ready</State>;
}

function DnssecActivityCard({
  crosscheckEnabled,
  crosscheckPaused,
}: Readonly<{
  crosscheckEnabled: boolean;
  crosscheckPaused: boolean;
}>) {
  const [outcome, setOutcome] = useState<DnssecOutcomeFilter>("all");
  const queueQuery = useDnssecQueue();
  const resultsQuery = useRecentDnssecResults(outcome, 15);
  const q = queueQuery.data;
  const results: DnssecResult[] = resultsQuery.data?.items ?? [];

  return (
    <section className="live-card">
      <h2>
        <FileCheck size={16} aria-hidden />
        DNSSEC audit activity & history
      </h2>
      {q && (
        <FactList
          rows={[
            { label: "DNSSEC queue", value: fmt(q.depth) },
            { label: "Independent check queue", value: fmt(q.crosscheck_depth) },
            {
              label: "Independent checks",
              value: renderCrosscheckState(crosscheckEnabled, q.crosscheck_paused || crosscheckPaused),
            },
          ]}
        />
      )}
      {queueQuery.error && (
        <Note severity="warning" title="Could not load DNSSEC queue">
          <p>{errorMessage(queueQuery.error)}</p>
        </Note>
      )}
      <Section
        title="Recent validation results"
        action={
          <Choice
            small
            label="Filter DNSSEC outcomes"
            value={outcome}
            options={[
              { value: "all", label: "All outcomes" },
              { value: "bogus", label: "Bogus" },
              { value: "secure", label: "Secure" },
              { value: "insecure", label: "Insecure" },
              { value: "indeterminate", label: "Indeterminate" },
            ]}
            onChange={(v) => setOutcome(v as DnssecOutcomeFilter)}
          />
        }
      >
        {resultsQuery.isPending && <p>Loading DNSSEC results…</p>}
        {resultsQuery.error && (
          <Note severity="warning" title="Could not load DNSSEC results">
            <p>{errorMessage(resultsQuery.error)}</p>
          </Note>
        )}
        {!resultsQuery.isPending && !resultsQuery.error && results.length === 0 && (
          <p>No DNSSEC validation results in the current short-term retention window.</p>
        )}
        {results.length > 0 && (
          <table aria-label="Recent DNSSEC results" className="grid">
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Outcome</th>
                <th>Checked</th>
              </tr>
            </thead>
            <tbody>
              {results.map((r) => (
                <tr key={r.id}>
                  <td>{escapeControl(r.name)}</td>
                  <td>{escapeControl(r.qtype)}</td>
                  <td>
                    <State tone={outcomeTone(r.outcome)}>{escapeControl(r.outcome)}</State>
                  </td>
                  <td>{relativeTime(r.at, undefined, { inline: true })}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </section>
  );
}

function CrosscheckOptionFields({
  ctx,
  crosscheckGroup,
  crosscheckOptions,
  unavailable,
  onCreateGroup,
}: Readonly<{
  ctx: SettingsFormCtx;
  crosscheckGroup: string;
  crosscheckOptions: { value: string; label: string }[];
  unavailable: (id: string) => string | undefined;
  onCreateGroup: (req: Dependency) => void;
}>) {
  return (
    <>
      {ctx.showField("crosscheck.group") && (
        <div>
          <InheritedField
            inline
            label="Independent upstream group"
            description="Choose an encrypted group independent of every device forwarding path."
            reset={ctx.resetAction("crosscheck.group")}
          >
            <Choice
              label="Independent upstream group"
              inherited="Select a group"
              value={crosscheckGroup}
              edited={ctx.isDirty("crosscheck.group")}
              options={crosscheckOptions}
              unavailable={unavailable}
              create={{ page: "groups", open: onCreateGroup, encrypted: true, independent: true }}
              onChange={(v) => ctx.updateField("crosscheck.group", v)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["crosscheck.group"]} />
        </div>
      )}
      {ctx.showField("crosscheck.negative") && (
        <InheritedField
          inline
          label="Check negative answers"
          help="Cross-check unsigned NXDOMAIN and NODATA replies with the independent group. The DNSSEC audit finds out which replies are unsigned, so it must be on."
          baseline="Enabled"
          reset={ctx.resetAction("crosscheck.negative")}
        >
          {ctx.effectiveValue("dnssec.audit.enabled") ? (
            <Toggle
              label="Check negative answers"
              value={Boolean(ctx.effectiveValue("crosscheck.negative"))}
              edited={ctx.isDirty("crosscheck.negative")}
              onChange={(v) => ctx.updateField("crosscheck.negative", v)}
            />
          ) : (
            <State tone="amber">Unavailable: the DNSSEC audit is off</State>
          )}
        </InheritedField>
      )}
      {ctx.showField("crosscheck.sinkhole") && (
        <InheritedField
          inline
          label="Check sinkhole answers"
          help="Cross-check unsigned replies that point to an unspecified or sinkhole address."
          baseline="Enabled"
          reset={ctx.resetAction("crosscheck.sinkhole")}
        >
          <Toggle
            label="Check sinkhole answers"
            value={Boolean(ctx.effectiveValue("crosscheck.sinkhole"))}
            edited={ctx.isDirty("crosscheck.sinkhole")}
            onChange={(v) => ctx.updateField("crosscheck.sinkhole", v)}
          />
        </InheritedField>
      )}
      {ctx.showField("crosscheck.dedupe_window") && (
        <div>
          <InheritedField
            inline
            label="Cross-check repeat interval"
            help="How long Core reuses an independent check for the same name (1m to 30d, default 24h)."
            baseline="24h"
            reset={ctx.resetAction("crosscheck.dedupe_window")}
          >
            <SettingInput
              aria-label="Cross-check repeat interval"
              spellCheck={false}
              required={ctx.edits["crosscheck.dedupe_window"] !== null}
              placeholder={ctx.edits["crosscheck.dedupe_window"] === null ? "Picket default (24h)" : "24h"}
              value={String(ctx.currentValue("crosscheck.dedupe_window"))}
              {...editMark(ctx.isDirty("crosscheck.dedupe_window"))}
              onChange={(e) => ctx.updateField("crosscheck.dedupe_window", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["crosscheck.dedupe_window"]} />
        </div>
      )}
      {ctx.showField("crosscheck.max_per_minute") && (
        <div>
          <InheritedField
            inline
            label="Cross-checks per minute"
            help="Maximum independent DNS cross-checks per minute (1 to 100000)."
            baseline="60"
            reset={ctx.resetAction("crosscheck.max_per_minute")}
          >
            <SettingInput
              aria-label="Cross-checks per minute"
              type="number"
              min={1}
              max={100000}
              required={ctx.edits["crosscheck.max_per_minute"] !== null}
              placeholder={ctx.edits["crosscheck.max_per_minute"] === null ? "Picket default" : undefined}
              value={String(ctx.currentValue("crosscheck.max_per_minute"))}
              {...editMark(ctx.isDirty("crosscheck.max_per_minute"))}
              onChange={(e) => ctx.updateField("crosscheck.max_per_minute", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["crosscheck.max_per_minute"]} />
        </div>
      )}
    </>
  );
}

function CrosscheckSettingsSection({
  ctx,
  overridesOnly,
  crosscheckEnabled,
  savedCrosscheckEnabled,
  crosscheckGroup,
  crosscheckPaused,
  crosscheckServerConflicts,
  crosscheckOptions,
  unavailable,
  onCreateGroup,
  pausedAlert,
  go,
}: Readonly<{
  ctx: SettingsFormCtx;
  overridesOnly: boolean;
  crosscheckEnabled: boolean;
  savedCrosscheckEnabled: boolean;
  crosscheckGroup: string;
  crosscheckPaused: boolean;
  crosscheckServerConflicts: readonly CrosscheckConflict[];
  crosscheckOptions: { value: string; label: string }[];
  unavailable: (id: string) => string | undefined;
  onCreateGroup: (req: Dependency) => void;
  pausedAlert: { id: number; title: string } | undefined;
  go: Go;
}>) {
  if (!ctx.showSection(["crosscheck.enabled", ...CROSSCHECK_SUB_FIELDS])) return null;
  const showOptions = crosscheckEnabled || overridesOnly;
  const hasHiddenStored =
    !showOptions && CROSSCHECK_SUB_FIELDS.some((p) => ctx.isOverridden(p) || ctx.isDirty(p));
  return (
    <section id="settings-crosscheck">
      <h2>
        <Radar size={16} aria-hidden />
        Independent DNS check
      </h2>
      {(crosscheckPaused || pausedAlert) && crosscheckEnabled && (
        <CrosscheckPausedBanner conflicts={crosscheckServerConflicts} pausedAlert={pausedAlert} go={go} />
      )}
      {ctx.showField("crosscheck.enabled") && (
        <InheritedField
          inline
          label="Cross-check unsigned answers"
          help="Ask a second, independent encrypted provider when an unsigned reply is missing or sinkholed."
          baseline="Off"
          reset={ctx.resetAction("crosscheck.enabled")}
        >
          <Toggle
            label="Cross-check unsigned answers"
            value={crosscheckEnabled}
            edited={ctx.isDirty("crosscheck.enabled")}
            onChange={(v) => {
              if (!v) {
                const changes: Array<[string, EditValue | undefined]> = [
                  ["crosscheck.enabled", savedCrosscheckEnabled && ctx.stored.has("crosscheck.enabled") ? null : false],
                ];
                if (!savedCrosscheckEnabled && !overridesOnly) {
                  for (const sub of CROSSCHECK_SUB_FIELDS) changes.push([sub, undefined]);
                }
                ctx.updateFields(changes);
              } else {
                ctx.updateField("crosscheck.enabled", true);
              }
            }}
          />
        </InheritedField>
      )}
      {hasHiddenStored && (
        <p className="muted">
          Stored independent check options are preserved while off. Re-enable or switch to Overrides only to edit or
          reset them.
        </p>
      )}
      {showOptions && (
        <CrosscheckOptionFields
          ctx={ctx}
          crosscheckGroup={crosscheckGroup}
          crosscheckOptions={crosscheckOptions}
          unavailable={unavailable}
          onCreateGroup={onCreateGroup}
        />
      )}
    </section>
  );
}

function MetricsSettingsSection({
  ctx,
  metricsEnabled,
  metricsUrl,
  pendingRestart,
  restartWarning,
}: Readonly<{
  ctx: SettingsFormCtx;
  metricsEnabled: boolean;
  metricsUrl: string | null | undefined;
  pendingRestart: boolean;
  restartWarning: ReactNode;
}>) {
  if (!ctx.showSection(["metrics.enabled", "metrics.port", "metrics.bind"])) return null;
  return (
    <section id="settings-metrics">
      <h2>
        <ChartNoAxesCombined size={16} aria-hidden />
        Metrics endpoint
      </h2>
      {pendingRestart && (
        <Note severity="warning" title="Restart Core to apply metrics changes">
          <p>Saved metrics listener settings are not active yet. Restart Core to apply them.</p>
        </Note>
      )}
      {ctx.showField("metrics.enabled") && (
        <InheritedField
          inline
          label="Enable metrics endpoint"
          help="Exposes Prometheus metrics at /metrics without authentication. Only expose to trusted networks."
          baseline="Off"
          reset={ctx.resetAction("metrics.enabled")}
        >
          <Toggle
            label="Enable metrics endpoint"
            value={metricsEnabled}
            edited={ctx.isDirty("metrics.enabled")}
            onChange={(v) => {
              ctx.updateField("metrics.enabled", v);
              if (!v) ctx.clearError("metrics.port");
            }}
          />
        </InheritedField>
      )}
      {ctx.showField("metrics.port") && (
        <div>
          <InheritedField
            inline
            label="Metrics port"
            help="Validated and bound only when the metrics endpoint is enabled. Must differ from other Core ports."
            baseline={String(corePortDefaults.metrics)}
            reset={ctx.resetAction("metrics.port")}
          >
            <SettingInput
              aria-label="Metrics port"
              type="number"
              min={metricsEnabled ? 1 : 0}
              max={65535}
              required={metricsEnabled && ctx.edits["metrics.port"] !== null}
              placeholder={ctx.edits["metrics.port"] === null ? "Picket default" : undefined}
              value={String(ctx.currentValue("metrics.port"))}
              {...editMark(ctx.isDirty("metrics.port"))}
              onChange={(e) => ctx.updateField("metrics.port", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["metrics.port"]} />
        </div>
      )}
      {ctx.showField("metrics.bind") && (
        <div>
          <InheritedField
            inline
            label="Metrics bind address"
            help="Single unicast IP on Core to bind metrics to. Leave blank to bind on all addresses. Applies after Core restarts."
            baseline="All addresses"
            reset={ctx.resetAction("metrics.bind")}
          >
            <SettingInput
              aria-label="Metrics bind address"
              spellCheck={false}
              placeholder="All addresses"
              value={String(ctx.currentValue("metrics.bind"))}
              {...editMark(ctx.isDirty("metrics.bind"))}
              onChange={(e) => ctx.updateField("metrics.bind", e.target.value)}
            />
          </InheritedField>
          <SettingFieldError message={ctx.fieldErrors["metrics.bind"]} />
        </div>
      )}
      {metricsUrl && (
        <div className="subscription">
          <small>Running metrics endpoint</small>
          <CopyValue label="Copy metrics URL" value={metricsUrl} />
        </div>
      )}
      {restartWarning}
    </section>
  );
}

function useOverridesOnly(field: string | undefined, revealSeq: number | undefined) {
  const [overridesOnly, setOverridesOnly] = useState(false);
  const [lastRevealSeq, setLastRevealSeq] = useState(revealSeq ?? 0);
  if (field && revealSeq !== undefined && revealSeq !== lastRevealSeq) {
    setLastRevealSeq(revealSeq);
    if (overridesOnly) setOverridesOnly(false);
  }
  return [overridesOnly, setOverridesOnly] as const;
}

function SettingsEditor({
  view,
  section,
  field,
  revealSeq,
  go,
}: Readonly<{
  view: SettingsView;
  section?: string;
  field?: string;
  revealSeq?: number;
  go: Go;
}>) {
  const qc = useQueryClient();
  const { identity, notify } = useLiveSession();
  const saveSettings = useSaveSettings();
  const recordedRestart = useRecordedRestartGuidance(identity?.boot_id);
  const groupsQuery = useEntities("upstream-groups");
  const upstreamsQuery = useEntities("upstreams");
  const proxiesQuery = useEntities("proxies");
  const profilesQuery = useEntities("profiles");
  const zonesQuery = useEntities("forward-zones");
  const openAlertsQuery = useOpenAlerts();

  const [edits, setEdits] = useState<Record<string, EditValue>>({});
  const [editBaseVersion, setEditBaseVersion] = usePinnedSettingsVersion();
  const [overridesOnly, setOverridesOnly] = useOverridesOnly(field, revealSeq);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [conflict, setConflict] = useState<StaleSettings | null>(null);
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const [safetyDraft, setSafetyDraft] = useState<SafetyDraft>({});

  useLayoutEffect(() => {
    if (!section || field) return;
    const el = document.getElementById(`settings-${section}`);
    if (el && typeof el.scrollIntoView === "function") el.scrollIntoView({ block: "start" });
  }, [section, field]);

  const stored = new Set(view.stored);
  const groupsReady =
    groupsQuery.data !== undefined && upstreamsQuery.data !== undefined && proxiesQuery.data !== undefined;
  const crosscheckReady =
    groupsReady && profilesQuery.data !== undefined && zonesQuery.data !== undefined;
  const groupsLoading =
    groupsQuery.isPending || upstreamsQuery.isPending || proxiesQuery.isPending;
  const crosscheckLoading =
    groupsLoading || profilesQuery.isPending || zonesQuery.isPending;
  const dnsGroups = classifyLiveDnsGroups({
    groups: groupsQuery.data ?? [],
    upstreams: upstreamsQuery.data ?? [],
    proxies: proxiesQuery.data ?? [],
    profiles: profilesQuery.data ?? [],
    zones: zonesQuery.data ?? [],
  });

  const crosscheckPausedAlert = (openAlertsQuery.data ?? []).find(
    (a) => a.kind === "crosscheck_paused" && a.state === "open",
  );

  const currentValue = (path: string): string | boolean => {
    const edit = edits[path];
    if (edit === undefined) return readSettingValue(view, path);
    return edit === null ? "" : edit;
  };
  const effectiveValue = (path: string): string | boolean => resolveEffectiveSetting(view, edits, path);
  const isDirty = (path: string): boolean => {
    if (!Object.hasOwn(edits, path)) return false;
    return edits[path] === null ? stored.has(path) : true;
  };
  const isOverridden = (path: string): boolean =>
    Object.hasOwn(edits, path) ? edits[path] !== null : stored.has(path);

  const savedCrosscheckEnabled = Boolean(view.settings.crosscheck?.enabled);
  const savedCrosscheckGroup = view.settings.crosscheck?.group ?? undefined;
  const crosscheckEnabled = Boolean(effectiveValue("crosscheck.enabled"));
  const metricsEnabled = Boolean(effectiveValue("metrics.enabled"));
  const savedMetricsEnabled = Boolean(view.settings.metrics?.enabled);
  const savedMetricsPort = view.settings.metrics?.port ?? corePortDefaults.metrics;
  const nextMetricsPort = Number(String(effectiveValue("metrics.port")).trim());
  const metricsPortEffectiveChanged =
    isDirty("metrics.port") && (!Number.isInteger(nextMetricsPort) || nextMetricsPort !== savedMetricsPort);
  const savedMetricsBind = view.settings.metrics?.bind ?? "";
  const nextMetricsBind = String(effectiveValue("metrics.bind")).trim();
  const metricsBindEffectiveChanged = isDirty("metrics.bind") && nextMetricsBind !== savedMetricsBind;
  const metricsChanged =
    metricsEnabled !== savedMetricsEnabled ||
    ((savedMetricsEnabled || metricsEnabled) && (metricsPortEffectiveChanged || metricsBindEffectiveChanged));
  const pendingRestart = computePendingRestartSummary(view, identity, recordedRestart);

  const safetyDirty = Object.keys(safetyDraft).length > 0;
  const overrideCount =
    LIVE_SETTINGS_FIELDS.filter((f) => isOverridden(f.path)).length + countSafetyOverrides(safetyDraft, stored);
  const dirty = Object.keys(edits).some((k) => isDirty(k));

  function clearEditState() {
    setEdits({});
    setEditBaseVersion(null);
    setFieldErrors({});
    setSaveError("");
    setConflict(null);
  }

  const conflictReload = useSettingsConflictReload(clearEditState);

  function clearEdits() {
    conflictReload.clearReloadError();
    clearEditState();
  }

  function clearError(path: string) {
    setFieldErrors((prev) =>
      prev[path] ? Object.fromEntries(Object.entries(prev).filter(([k]) => k !== path)) : prev,
    );
  }

  function updateFields(changes: ReadonlyArray<[string, EditValue | undefined]>) {
    conflictReload.clearReloadError();
    setConflict(null);
    setSaveError("");
    for (const [path] of changes) clearError(path);
    const next = { ...edits };
    for (const [path, nextVal] of changes) {
      const saved = readSettingValue(view, path);
      if (nextVal === undefined || (nextVal !== null && String(nextVal) === String(saved))) {
        Reflect.deleteProperty(next, path);
      } else {
        next[path] = nextVal;
      }
    }
    setEdits(next);
    if (Object.keys(next).length === 0) setEditBaseVersion(null);
    else if (editBaseVersion === null) setEditBaseVersion(view.version);
  }

  const updateField = (path: string, nextVal: EditValue | undefined) => updateFields([[path, nextVal]]);
  const showField = (path: string) => !overridesOnly || isOverridden(path) || isDirty(path);
  const showSection = (paths: readonly string[]) => paths.some((p) => showField(p));
  const resetAction = (path: string) =>
    edits[path] !== null && (stored.has(path) || isDirty(path))
      ? () => updateField(path, stored.has(path) ? null : undefined)
      : undefined;

  const ctx: SettingsFormCtx = {
    edits,
    stored,
    fieldErrors,
    currentValue,
    effectiveValue,
    isDirty,
    isOverridden,
    showField,
    showSection,
    resetAction,
    updateField,
    updateFields,
    clearError,
  };

  const restartWarning = metricsChanged ? (
    <Note severity="warning" title="Restart required for metrics changes">
      <p>Enabling, disabling or changing the metrics port or bind address takes effect after Core restarts.</p>
    </Note>
  ) : null;

  async function submitSave(overwrite: boolean) {
    setSaveError("");
    const { patch, errors } = buildSettingsPatch(edits, view, metricsEnabled, dnsGroups, {
      groupsReady,
      crosscheckReady,
      groupsLoading,
      crosscheckLoading,
    });
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      throw new Error(Object.values(errors)[0] ?? "Check the highlighted settings.");
    }
    const restartPaths = METRICS_RESTART_PATHS.filter(
      (path) => isDirty(path) && settingRequiresRestart(path, savedMetricsEnabled, metricsEnabled),
    );
    setFieldErrors({});
    conflictReload.clearReloadError();
    setConflict(null);
    try {
      const updated = await saveSettings.mutateAsync({
        patch,
        baseVersion: overwrite ? undefined : (editBaseVersion ?? view.version),
      });
      if (restartPaths.length > 0) {
        const before = metricsListenerValues(view.settings.metrics);
        const nextMetrics = updated?.settings.metrics;
        // The bind as the patch sent it: an IPv6 literal in canonical form.
        const savedBind = validateBindAddress(String(effectiveValue("metrics.bind")));
        const after = nextMetrics
          ? metricsListenerValues(nextMetrics)
          : metricsListenerValues({
              enabled: metricsEnabled,
              port: Number(String(effectiveValue("metrics.port")).trim()),
              bind: savedBind.ok ? savedBind.value : null,
            });
        // Record every metrics listener path, so turning metrics off also settles a port or bind
        // edited earlier: they match the running Core again when it runs no metrics listener.
        recordSavedRestartGuidance(qc, identity?.boot_id, {
          changes: METRICS_RESTART_PATHS.map((path) => ({ path, before: before[path], after: after[path] })),
        });
      }
      clearEdits();
      notify(metricsChanged ? "Changes saved · restart Core to apply metrics changes" : "Changes saved");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleSettings) {
        conflictReload.clearReloadError();
        setConflict(mapped.staleSettings);
        return;
      }
      throw new Error(mapped.message, { cause: e });
    }
  }

  const allGroupOptions = (groupsQuery.data ?? [])
    .filter((g) => Boolean(g.id))
    .map((g) => ({
      value: g.id ?? "",
      label: escapeControl(g.name || g.id || ""),
    }));
  const resolverValue = String(effectiveValue("resolver") || SYSTEM_RESOLVER_SENTINEL);
  const resolverOptions = [
    { value: SYSTEM_RESOLVER_SENTINEL, label: "System DNS" },
    ...allGroupOptions,
    ...(resolverValue !== SYSTEM_RESOLVER_SENTINEL && !allGroupOptions.some((o) => o.value === resolverValue)
      ? [{ value: resolverValue, label: `${escapeControl(resolverValue)} (missing)` }]
      : []),
  ];
  const crosscheckGroup = String(effectiveValue("crosscheck.group"));
  const crosscheckOptions = [
    ...allGroupOptions,
    ...(crosscheckGroup && !allGroupOptions.some((o) => o.value === crosscheckGroup)
      ? [{ value: crosscheckGroup, label: `${escapeControl(crosscheckGroup)} (missing)` }]
      : []),
  ];
  const allowPausedGroup = savedCrosscheckEnabled && view.crosscheck_paused ? savedCrosscheckGroup : undefined;

  const handleOverwrite = () => {
    void submitSave(true).catch((err: unknown) => {
      setSaveError(err instanceof Error ? err.message : String(err));
    });
  };

  return (
    <div className="system-settings">
      <div className="row settings-toolbar">
        <button
          type="button"
          className="action secondary"
          aria-pressed={overridesOnly}
          onClick={() => setOverridesOnly((v) => !v)}
        >
          <Filter size={14} />
          {overridesOnly ? `Showing overrides (${overrideCount})` : `Overrides only (${overrideCount})`}
        </button>
      </div>

      <InlineEdit
        dirty={dirty}
        error={saveError}
        cancel={clearEdits}
        saving={saveSettings.isPending || conflictReload.reloading}
        apply={() => submitSave(false)}
        footerNote={
          conflict && (
            <SettingsConflictBanner
              conflict={conflict}
              saving={saveSettings.isPending}
              reloading={conflictReload.reloading}
              reloadError={conflictReload.reloadError}
              warnings={restartWarning}
              onReload={() => void conflictReload.reloadSettings()}
              onOverwrite={handleOverwrite}
            />
          )
        }
      >
        {overridesOnly && overrideCount === 0 && !dirty && !safetyDirty && (
          <Note title="All settings are using Core defaults">
            <p>No overrides are currently stored.</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => setOverridesOnly(false)}>
                Show all settings
              </button>
            </div>
          </Note>
        )}

        <RetentionSettingsSection ctx={ctx} />
        <FeedLimitsSection ctx={ctx} />
        <FirewallSettingsSection ctx={ctx} />
        <DnssecSettingsSection
          ctx={ctx}
          groupOptions={allGroupOptions}
          unavailable={(id) => (groupsReady ? dnsGroups.unavailable(id) : undefined)}
          onCreateGroup={setNestedReq}
        />
        <CrosscheckSettingsSection
          ctx={ctx}
          overridesOnly={overridesOnly}
          crosscheckEnabled={crosscheckEnabled}
          savedCrosscheckEnabled={savedCrosscheckEnabled}
          crosscheckGroup={crosscheckGroup}
          crosscheckPaused={view.crosscheck_paused}
          crosscheckServerConflicts={view.crosscheck_conflicts}
          crosscheckOptions={crosscheckOptions}
          unavailable={(id) => {
            if (crosscheckReady) return dnsGroups.unavailable(id, { crosscheck: true, allowPausedGroup });
            return groupsReady ? dnsGroups.unavailable(id) : undefined;
          }}
          onCreateGroup={setNestedReq}
          pausedAlert={crosscheckPausedAlert}
          go={go}
        />

        {showField("resolver") && (
          <section id="settings-resolver">
            <h2>
              <Globe size={16} aria-hidden />
              Core DNS
            </h2>
            <div>
              <InheritedField
                inline
                label="Resolve service hostnames"
                description="Applies to direct Core connections (feed downloads, SQS queues and HTTP lookup providers). Proxied connections resolve through the proxy."
                help="Core does not fall back to system DNS if an encrypted group fails."
                baseline="System DNS"
                reset={resetAction("resolver")}
              >
                <Choice
                  label="Resolve service hostnames"
                  value={resolverValue}
                  edited={isDirty("resolver")}
                  options={resolverOptions}
                  unavailable={(id) =>
                    id === SYSTEM_RESOLVER_SENTINEL || !groupsReady ? undefined : dnsGroups.unavailable(id)
                  }
                  create={{ page: "groups", open: setNestedReq, encrypted: true }}
                  onChange={(v) => updateField("resolver", v)}
                />
              </InheritedField>
              <SettingFieldError message={fieldErrors.resolver} />
            </div>
          </section>
        )}

        <MetricsSettingsSection
          ctx={ctx}
          metricsEnabled={metricsEnabled}
          metricsUrl={identity?.services.metrics}
          pendingRestart={pendingRestart.metricsPending}
          restartWarning={restartWarning}
        />
      </InlineEdit>
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
      <DnssecActivityCard
        crosscheckEnabled={savedCrosscheckEnabled}
        crosscheckPaused={view.crosscheck_paused}
      />
      <LiveSafetySettingsSection go={go} overridesOnly={overridesOnly} onDraftChange={setSafetyDraft} />
    </div>
  );
}

const ISSUE_ENTITY_PAGE: Partial<Record<string, Page>> = {
  edge: "unifi",
  profile: "profiles",
  upstream: "upstreams",
  upstream_group: "groups",
  proxy: "proxies",
  sqs_queue: "queues",
  trust_store: "stores",
  forward_zone: "zones",
  feed_provider: "providers",
  feed: "feeds",
  bundle: "bundles",
  lookup_provider: "lookups",
  secret: "secrets",
  settings: "settings",
};

const ISSUE_ENTITY_LABEL: Partial<Record<string, string>> = {
  edge: "Gateway",
  profile: "Profile",
  upstream: "Upstream",
  upstream_group: "Upstream group",
  proxy: "Proxy",
  sqs_queue: "SQS queue",
  trust_store: "Trust store",
  forward_zone: "Forward zone",
  feed_provider: "Feed provider",
  feed: "Feed",
  bundle: "Bundle",
  lookup_provider: "Lookup provider",
  secret: "Secret",
  settings: "Settings",
};

const MAX_CONFIG_ISSUES = 25;

function settingsIssueDestination(id: string): { page: Page; id?: string } | null {
  if (id === "crosscheck" || id.startsWith("crosscheck.")) return { page: "settings", id: "crosscheck" };
  if (id === "resolver" || id.startsWith("resolver.")) return { page: "settings", id: "resolver" };
  if (id === "retention" || id.startsWith("retention.")) return { page: "settings", id: "retention" };
  if (id === "feeds" || id.startsWith("feeds.")) return { page: "settings", id: "feeds" };
  if (id === "dnssec" || id.startsWith("dnssec.")) return { page: "settings", id: "dnssec" };
  if (id === "metrics" || id.startsWith("metrics.")) return { page: "settings", id: "metrics" };
  if (id === "safety_checks" || id.startsWith("safety_checks.")) return { page: "settings", id: "safety" };
  if (
    id.startsWith("web.") ||
    id.startsWith("downloads.") ||
    id.startsWith("edge_api.") ||
    id.startsWith("edge_dns.")
  ) {
    return { page: "admin" };
  }
  if (id === "lanca" || id.startsWith("lanca.")) return { page: "ca" };
  return null;
}

function issueDestination(issue: Issue): { page: Page; id?: string } | null {
  if (issue.entity === "settings") return settingsIssueDestination(issue.id);
  const page = ISSUE_ENTITY_PAGE[issue.entity];
  if (!page) return null;
  return issue.id ? { page, id: issue.id } : { page };
}

function formatIssueSummary(errorCount: number, warningCount: number): string {
  const parts: string[] = [];
  if (errorCount > 0) parts.push(countLabel(errorCount, "error"));
  if (warningCount > 0) parts.push(countLabel(warningCount, "warning"));
  return `${parts.join(" and ")} reported by Core.`;
}

function ConfigIssuesBanner({
  query,
  go,
}: Readonly<{
  query: ReturnType<typeof useConfigIssues>;
  go: Go;
}>) {
  const issues = query.data ?? [];
  if (issues.length === 0) {
    if (!query.error) return null;
    return (
      <Note
        severity="warning"
        title="Could not load configuration issues"
        action={
          <button type="button" className="text-link" onClick={() => void query.refetch()}>
            Retry
          </button>
        }
      >
        <p>{errorMessage(query.error)}</p>
      </Note>
    );
  }

  const sorted = [...issues].sort((a, b) => {
    if (a.severity === b.severity) return 0;
    return a.severity === "error" ? -1 : 1;
  });
  const errorCount = sorted.filter((i) => i.severity === "error").length;
  const warningCount = sorted.length - errorCount;

  return (
    <Note
      severity={errorCount > 0 ? "critical" : "warning"}
      title="Configuration issues"
      action={
        query.error ? (
          <button type="button" className="text-link" onClick={() => void query.refetch()}>
            Retry
          </button>
        ) : undefined
      }
    >
      <p>{formatIssueSummary(errorCount, warningCount)}</p>
      {query.error && <p>Could not refresh configuration issues: {errorMessage(query.error)}</p>}
      <ul>
        {sorted.slice(0, MAX_CONFIG_ISSUES).map((issue, idx) => {
          const dest = issueDestination(issue);
          const entityLabel = ISSUE_ENTITY_LABEL[issue.entity] ?? escapeControl(issue.entity);
          const idText = issue.id ? escapeControl(issue.id) : "";
          const targetLabel = idText ? `${entityLabel} ${idText}` : entityLabel;
          const fieldText = issue.field ? escapeControl(issue.field) : "";
          const isError = issue.severity === "error";
          return (
            <li key={`${issue.severity}:${issue.entity}:${issue.id}:${issue.field ?? ""}:${issue.code}:${idx}`}>
              <State tone={isError ? "red" : "amber"}>{isError ? "Error" : "Warning"}</State>{" "}
              {dest ? (
                <a className="text-link" {...go.link(dest.page, dest.id)}>
                  {targetLabel} <ArrowUpRight size={13} aria-hidden />
                </a>
              ) : (
                <strong>{targetLabel}</strong>
              )}
              {fieldText && <span> · {fieldText}</span>}
              {" — "}
              {escapeControl(issue.message)}
            </li>
          );
        })}
      </ul>
      {sorted.length > MAX_CONFIG_ISSUES && (
        <p className="muted">
          Showing {fmt(MAX_CONFIG_ISSUES)} of {fmt(sorted.length)} issues.
        </p>
      )}
    </Note>
  );
}

export function LiveSettingsPage({
  section,
  field,
  revealSeq,
  go,
}: Readonly<{
  section?: string;
  field?: string;
  revealSeq?: number;
  go: Go;
}>) {
  const settingsQuery = useSettings();
  const issuesQuery = useConfigIssues();
  if (settingsQuery.isPending) {
    return (
      <div className="live-scroll admin-scroll" data-settings-loading="true">
        <p className="log-empty">Loading settings from Core…</p>
      </div>
    );
  }
  if (settingsQuery.isError && !settingsQuery.data) {
    return (
      <div className="live-scroll admin-scroll">
        <ConfigIssuesBanner query={issuesQuery} go={go} />
        <Note severity="critical" title="Could not load settings">
          <p>{errorMessage(settingsQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void settingsQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      </div>
    );
  }
  return (
    <div className="live-scroll admin-scroll">
      <ConfigIssuesBanner query={issuesQuery} go={go} />
      <SettingsEditor view={settingsQuery.data} section={section} field={field} revealSeq={revealSeq} go={go} />
    </div>
  );
}
