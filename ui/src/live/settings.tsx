import { useLayoutEffect, useMemo, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Bell, ChartNoAxesCombined, Database, FileCheck, Globe, Network, Radar, ShieldCheck, type LucideIcon } from "lucide-react";
import type { EntityKind } from "@/api/entities";
import { errorMessage } from "@/api/errors";
import { useAlertKinds, useOpenAlerts } from "@/api/queries/alerts";
import {
  StaleSettings,
  useConfigIssues,
  usePinnedSettingsVersion,
  useSaveSettings,
  useSettings,
} from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import type {
  CrosscheckConflict,
  Issue,
  SettingsView,
} from "@/api/types";
import { put } from "@/features/lists/inherit";
import { delayRowsFromCatalogue, type CatalogueDelayRow } from "@/features/status/catalogue";
import { formatExactDuration, parseCoreDuration, parseRetentionDuration } from "@/lib/duration";
import { validateBindAddress } from "@/lib/ip";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { SETTING_DEFAULTS, corePortDefaults } from "./defaults";
import {
  Choice,
  type Dependency,
  editMark,
  HeaderLink,
  InheritedField,
  InlineEdit,
  Note,
  SettingInput,
  State,
  Toggle,
} from "../../console/primitives";
import { countLabel, fmt, type Go, type Page } from "../../console/routes";
import { useListPage } from "../../console/table";
import { SettingsConflictBanner, useSettingsConflictReload } from "./administration";
import { classifyLiveDnsGroups } from "./dns-groups";
import { nameIn } from "./entity-name";
import { FieldError } from "./field-error";
import { Loading, LoadingPageCards, type LoadingField, type LoadingPageCard } from "./loading";
import { NestedCreateDialog } from "./nested-create";
import { useLiveSession } from "./provider";
import { NoteRetry, ReadErrorNote, useAlreadyShown } from "./read-note";
import {
  computePendingRestartSummary,
  recordSavedRestartGuidance,
  settingRequiresRestart,
  useRecordedRestartGuidance,
} from "./restart-guidance";
import { LiveSafetySettingsSection } from "./safety";
import { mapWriteError } from "./write-feedback";

export interface LiveSettingFieldMeta {
  section: string;
  sectionTitle: string;
  path: string;
  label: string;
  aliases: string;
  description?: string;
}

export const LIVE_SETTINGS_FIELDS: readonly LiveSettingFieldMeta[] = [
  {
    section: "retention",
    sectionTitle: "Data retention",
    path: "retention.short_term",
    label: "Short-term storage",
    aliases: "query logs edge spools metrics trial matches feed runs lookup blocks dnssec temp allows 72h 3d",
    description:
      "Query logs, edge spools, trial matches, metrics, feed runs, lookup blocks, DNSSEC results, ended temporary allows and configuration history.",
  },
  {
    section: "retention",
    sectionTitle: "Data retention",
    path: "retention.long_term",
    label: "Long-term storage",
    aliases: "feed checks change summaries daily summaries resolved alerts 60d",
    description:
      "Feed provider checks, feed checks, change summaries and resolved alerts (aged from resolution time). Open, reopened, live and pinned data are protected.",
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
    description:
      "Keep addresses admitted from DNS answers allowed for this many extra seconds after the answer's TTL expires. Set 0 for no extra time.",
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
    description:
      "Applies to direct Core connections (feed downloads, SQS queues and HTTP lookup providers). Proxied connections resolve through the proxy.",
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
  {
    section: "alerts",
    sectionTitle: "Alert delays",
    path: "alerts.delays",
    label: "Alert delays",
    aliases: "alert thresholds delay wait before alerting notifications",
  },
];

const ALERT_DELAY = "alerts.delays.";
const ALERT_DELAY_TEXT = "How long a problem must last before its alert is raised. 0 raises it at once.";

const CROSSCHECK_SUB_FIELDS = [
  "crosscheck.group",
  "crosscheck.negative",
  "crosscheck.sinkhole",
  "crosscheck.dedupe_window",
  "crosscheck.max_per_minute",
] as const;

function settingDescription(path: string): string | undefined {
  return LIVE_SETTINGS_FIELDS.find((field) => field.path === path)?.description;
}

const RETENTION_TEXT =
  "Shared retention windows govern stored history. Technical limits (previous raw download counts, temporary grant lifetimes and pending edge registration expiry) remain separate at their system defaults.";

const SECTION_ICONS: Record<string, LucideIcon> = {
  retention: Database,
  feeds: ShieldCheck,
  firewall: Network,
  dnssec: FileCheck,
  crosscheck: Radar,
  resolver: Globe,
  metrics: ChartNoAxesCombined,
  alerts: Bell,
};

function settingControl(path: string): LoadingField["control"] {
  if (path.endsWith(".enabled")) return "switch";
  return path === "resolver" || path.endsWith(".group") ? "choice" : undefined;
}

const SUB_FIELDS: ReadonlySet<string> = new Set(CROSSCHECK_SUB_FIELDS);

/** What the page shows for sure: the options of a check that may be off come with the settings. */
const LOADING_CARDS: readonly LoadingPageCard[] = Object.entries(SECTION_ICONS).map(([section, icon]) => {
  const fields = LIVE_SETTINGS_FIELDS.filter(
    (field) => field.section === section && !SUB_FIELDS.has(field.path),
  );
  return {
    icon,
    title: fields[0]?.sectionTitle ?? section,
    text: { retention: RETENTION_TEXT, alerts: ALERT_DELAY_TEXT }[section],
    rows: section === "alerts" ? 8 : 0,
    fields: (section === "alerts" ? [] : fields).map((field) => ({ ...field, control: settingControl(field.path) })),
  };
});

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
      if (path.startsWith(ALERT_DELAY)) return formatDelay(s.alerts?.delays?.[path.slice(ALERT_DELAY.length)]);
      return "";
  }
}

function formatDelay(delay: string | number | undefined): string {
  if (delay === undefined) return "";
  const seconds = parseCoreDuration(String(delay));
  if (seconds === 0) return "0";
  return seconds === null ? String(delay) : formatExactDuration(seconds);
}

/** The settings with each alert's own delay where none is set. Core stores only the ones that were changed. */
function withDefaultDelays(view: SettingsView, delays: readonly CatalogueDelayRow[]): SettingsView {
  const defaults = Object.fromEntries(delays.map((d) => [d.kind, `${d.defaultS ?? 0}s`]));
  const alerts = { ...view.settings.alerts, delays: { ...defaults, ...view.settings.alerts?.delays } };
  return { ...view, settings: { ...view.settings, alerts } };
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

/** The delays are one setting, so a change sends them all: those set before, with the edits over them. */
function applyDelayEdits(
  patch: Record<string, unknown>,
  errors: Record<string, string>,
  edits: Record<string, EditValue>,
  saved: SettingsView,
  delays: readonly CatalogueDelayRow[],
) {
  const changed = Object.entries(edits).filter(([path]) => path.startsWith(ALERT_DELAY));
  if (changed.length === 0) return;
  const next: Record<string, unknown> = { ...saved.settings.alerts?.delays };
  for (const [path, edit] of changed) {
    const kind = path.slice(ALERT_DELAY.length);
    if (edit === null) {
      Reflect.deleteProperty(next, kind);
      continue;
    }
    const row = delays.find((d) => d.kind === kind);
    const min = row?.minS ?? 0;
    const max = row?.maxS ?? 7 * 86_400;
    const seconds = parseCoreDuration(String(edit));
    if (seconds === null || seconds < min || seconds > max) {
      errors[path] = `${row?.title ?? kind}: enter a duration from ${min === 0 ? "0" : formatExactDuration(min)} to ${formatExactDuration(max)} (for example 5m or 1h30m).`;
    } else next[kind] = formatExactDuration(seconds);
  }
  setNestedPath(patch, "alerts.delays", Object.keys(next).length > 0 ? next : null);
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
  saved: SettingsView,
  metricsEnabled: boolean,
  dnsGroups: LiveDnsGroups,
  readiness: DnsGroupReadiness,
  delays: readonly CatalogueDelayRow[],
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
    if (!path.startsWith(ALERT_DELAY)) applySettingEdit(patch, errors, path, edit);
  }
  applyDelayEdits(patch, errors, edits, saved, delays);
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
  resetAction: (path: string) => (() => void) | undefined;
  updateField: (path: string, nextVal: EditValue | undefined) => void;
  updateFields: (changes: ReadonlyArray<[string, EditValue | undefined]>) => void;
  clearError: (path: string) => void;
}

/**
 * A typed setting with its reset and its error: a number between `min` and `max`, else a text.
 * `example` shows how to write a text. `blank` is what an empty field stands for, where it may stay
 * empty.
 */
function TypedSettingField({
  ctx,
  path,
  label,
  help,
  baseline,
  min,
  max,
  required = true,
  example,
  blank,
}: Readonly<{
  ctx: SettingsFormCtx;
  path: string;
  label: string;
  help: string;
  baseline: string;
  min?: number;
  max?: number;
  required?: boolean;
  example?: string;
  blank?: string;
}>) {
  const cleared = ctx.edits[path] === null;
  const clearedText = example ? `Picket default (${example})` : "Picket default";
  const number = max !== undefined;
  return (
    <div>
      <InheritedField
        inline
        label={label}
        description={settingDescription(path)}
        help={help}
        baseline={baseline}
        reset={ctx.resetAction(path)}
      >
        <SettingInput
          aria-label={label}
          type={number ? "number" : undefined}
          min={min}
          max={max}
          spellCheck={number ? undefined : false}
          required={required && blank === undefined && !cleared}
          placeholder={blank ?? (cleared ? clearedText : example)}
          value={String(ctx.currentValue(path))}
          {...editMark(ctx.isDirty(path))}
          onChange={(e) => ctx.updateField(path, e.target.value)}
        />
      </InheritedField>
      <FieldError message={ctx.fieldErrors[path]} />
    </div>
  );
}

function RetentionSettingsSection({ ctx }: Readonly<{ ctx: SettingsFormCtx }>) {
  return (
    <section id="settings-retention">
      <h2>
        <Database size={16} aria-hidden />
        Data retention
      </h2>
      <p>{RETENTION_TEXT}</p>
      <TypedSettingField
        ctx={ctx}
        path="retention.short_term"
        label="Short-term storage"
        help="Enter a duration from 1h to 366d (for example 72h or 3d), or a whole number of days. Default: 3d (72h)."
        baseline="3d (72h)"
        example="3d"
      />
      <TypedSettingField
        ctx={ctx}
        path="retention.long_term"
        label="Long-term storage"
        help="Enter a duration from 1h to 366d (for example 60d), or a whole number of days. Default: 60d."
        baseline="60d"
        example="60d"
      />
    </section>
  );
}

function FeedLimitsSection({ ctx }: Readonly<{ ctx: SettingsFormCtx }>) {
  return (
    <section id="settings-feeds">
      <h2>
        <ShieldCheck size={16} aria-hidden />
        Feed limits
      </h2>
      <TypedSettingField
        ctx={ctx}
        path="feeds.max_download_mib"
        label="Maximum download (MiB)"
        help="Maximum size of one list after decompression (1 to 4096 MiB). An archive with lists in it has its provider's own limits."
        baseline="256"
        min={1}
        max={4096}
      />
      <TypedSettingField
        ctx={ctx}
        path="feeds.max_per_provider"
        label="Feeds per provider"
        help="Maximum number of feeds created under a single provider (1 to 1000)."
        baseline="100"
        min={1}
        max={1000}
      />
    </section>
  );
}

function FirewallSettingsSection({ ctx }: Readonly<{ ctx: SettingsFormCtx }>) {
  return (
    <section id="settings-firewall">
      <h2>
        <Network size={16} aria-hidden />
        Destination firewall
      </h2>
      <TypedSettingField
        ctx={ctx}
        path="firewall.grace_s"
        label="Grace after DNS expiry (seconds)"
        help="Applies across all gateways and networks (0 to 86,400 seconds)."
        baseline="120"
        min={0}
        max={86400}
      />
    </section>
  );
}

function DnssecSettingsSection({
  ctx,
  groupOptions,
  missing,
  unavailable,
  onCreateGroup,
  go,
}: Readonly<{
  ctx: SettingsFormCtx;
  /** What follows the ID of a saved group that isn't among the options, once those are read. */
  missing: string;
  groupOptions: { value: string; label: string }[];
  unavailable: (id: string) => string | undefined;
  onCreateGroup: (req: Dependency) => void;
  go: Go;
}>) {
  const dnssecGroup = String(ctx.effectiveValue("dnssec.group") || "cloudflare");
  const options =
    groupOptions.some((o) => o.value === dnssecGroup)
      ? groupOptions
      : [...groupOptions, { value: dnssecGroup, label: escapeControl(dnssecGroup) + missing }];
  return (
    <section id="settings-dnssec">
      <div className="section-title">
        <h2>
          <FileCheck size={16} aria-hidden />
          DNSSEC audit
        </h2>
        <HeaderLink link={go.link("health")} label="View results" />
      </div>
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
      <div>
        <InheritedField
          inline
          label="DNSSEC upstream group"
          help="Core asks these servers for the keys that signatures are checked with. They can see the names that Core checks."
          baseline={options.find((o) => o.value === "cloudflare")?.label ?? "cloudflare"}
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
        <FieldError message={ctx.fieldErrors["dnssec.group"]} />
      </div>
      <TypedSettingField
        ctx={ctx}
        path="dnssec.dedupe_window"
        label="Audit repeat interval"
        help="How long Core reuses a DNSSEC result for a name it had to look up again because the reply was too large to log or failed (1m to 30d, default 24h). Short-term storage limits it. Replies in the query log are each checked."
        baseline="24h"
        example="24h"
      />
      <TypedSettingField
        ctx={ctx}
        path="dnssec.max_per_minute"
        label="Checks per minute"
        help="Maximum DNSSEC audit lookups per minute (1 to 100000)."
        baseline="120"
        min={1}
        max={100000}
      />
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
          <HeaderLink link={go.link("alerts", String(pausedAlert.id))} label="Open alert" />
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
      <div>
        <InheritedField
          inline
          label="Independent upstream group"
          description="It sees the names that are checked. Choose an encrypted group that no device uses."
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
        <FieldError message={ctx.fieldErrors["crosscheck.group"]} />
      </div>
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
      <InheritedField
        inline
        label="Check sinkhole answers"
        help="Cross-check replies that point to an unspecified or sinkhole address, signed or not."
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
      <TypedSettingField
        ctx={ctx}
        path="crosscheck.dedupe_window"
        label="Cross-check repeat interval"
        help="How long Core reuses an independent check for the same name (1m to 30d, default 24h)."
        baseline="24h"
        example="24h"
      />
      <TypedSettingField
        ctx={ctx}
        path="crosscheck.max_per_minute"
        label="Cross-checks per minute"
        help="Maximum independent DNS cross-checks per minute (1 to 100000)."
        baseline="60"
        min={1}
        max={100000}
      />
    </>
  );
}

function CrosscheckSettingsSection({
  ctx,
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
  const hasHiddenStored =
    !crosscheckEnabled && CROSSCHECK_SUB_FIELDS.some((p) => ctx.isOverridden(p) || ctx.isDirty(p));
  return (
    <section id="settings-crosscheck">
      <h2>
        <Radar size={16} aria-hidden />
        Independent DNS check
      </h2>
      {(crosscheckPaused || pausedAlert) && crosscheckEnabled && (
        <CrosscheckPausedBanner conflicts={crosscheckServerConflicts} pausedAlert={pausedAlert} go={go} />
      )}
      <InheritedField
        inline
        label="Cross-check unsigned answers"
        help="When a reply points to a block page, or an unsigned one says that a name doesn’t exist, Core asks a second provider in the background. If the two disagree, Picket raises an alert. The device keeps the answer it got."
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
              if (!savedCrosscheckEnabled) {
                for (const sub of CROSSCHECK_SUB_FIELDS) changes.push([sub, undefined]);
              }
              ctx.updateFields(changes);
            } else {
              ctx.updateField("crosscheck.enabled", true);
            }
          }}
        />
      </InheritedField>
      {hasHiddenStored && (
        <p className="muted">
          The options below this check are kept while it is off. Turn it on to edit or reset them.
        </p>
      )}
      {crosscheckEnabled && (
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
      <TypedSettingField
        ctx={ctx}
        path="metrics.port"
        label="Metrics port"
        help="Validated and bound only when the metrics endpoint is enabled. Must differ from other Core ports."
        baseline={String(corePortDefaults.metrics)}
        min={metricsEnabled ? 1 : 0}
        max={65535}
        required={metricsEnabled}
      />
      <TypedSettingField
        ctx={ctx}
        path="metrics.bind"
        label="Metrics bind address"
        help="Single unicast IP on Core to bind metrics to. Leave blank to bind on all addresses. Applies after Core restarts."
        baseline="All addresses"
        blank="All addresses"
      />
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

function AlertDelaysSection({
  ctx,
  delays,
  loading,
  error,
  onRetry,
}: Readonly<{
  ctx: SettingsFormCtx;
  delays: readonly CatalogueDelayRow[];
  loading: boolean;
  error: unknown;
  onRetry: () => void;
}>) {
  const { items, pager } = useListPage(delays, "alerts");
  return (
    <section id="settings-alerts">
      <h2>
        <Bell size={16} aria-hidden />
        Alert delays
      </h2>
      <p>{ALERT_DELAY_TEXT}</p>
      {loading && <Loading rows={8}>Loading alert delays…</Loading>}
      {Boolean(error) && <ReadErrorNote title="Could not load alert delays" error={error} inCard={delays.length === 0} onRetry={onRetry} />}
      <fieldset className="saving-fields" aria-label="Alert delays">
        {items.map((row) => (
          <TypedSettingField
            key={row.kind}
            ctx={ctx}
            path={ALERT_DELAY + row.kind}
            label={escapeControl(row.title)}
            help={escapeControl(row.description)}
            baseline={formatDelay(row.defaultS ?? 0)}
            example={formatDelay(row.defaultS ?? 0)}
          />
        ))}
      </fieldset>
      {pager}
    </section>
  );
}

function SettingsEditor({
  view: saved,
  section,
  field,
  go,
}: Readonly<{
  view: SettingsView;
  section?: string;
  field?: string;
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
  const alertKindsQuery = useAlertKinds();
  const delays = useMemo(
    () => delayRowsFromCatalogue(alertKindsQuery.data).toSorted((a, b) => a.title.localeCompare(b.title)),
    [alertKindsQuery.data],
  );
  const view = useMemo(() => withDefaultDelays(saved, delays), [saved, delays]);

  const [edits, setEdits] = useState<Record<string, EditValue>>({});
  const [editBaseVersion, setEditBaseVersion] = usePinnedSettingsVersion();
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [conflict, setConflict] = useState<StaleSettings | null>(null);
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);

  useLayoutEffect(() => {
    if (!section || field) return;
    const el = document.getElementById(`settings-${section}`);
    if (el && typeof el.scrollIntoView === "function") el.scrollIntoView({ block: "start" });
  }, [section, field]);

  const stored = new Set([
    ...saved.stored,
    ...Object.keys(saved.settings.alerts?.delays ?? {}).map((kind) => ALERT_DELAY + kind),
  ]);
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
    const { patch, errors } = buildSettingsPatch(edits, view, saved, metricsEnabled, dnsGroups, {
      groupsReady,
      crosscheckReady,
      groupsLoading,
      crosscheckLoading,
    }, delays);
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

  const missing = groupsQuery.data === undefined ? "" : " (missing)";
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
      ? [{ value: resolverValue, label: escapeControl(resolverValue) + missing }]
      : []),
  ];
  const crosscheckGroup = String(effectiveValue("crosscheck.group"));
  const crosscheckOptions = [
    ...allGroupOptions,
    ...(crosscheckGroup && !allGroupOptions.some((o) => o.value === crosscheckGroup)
      ? [{ value: crosscheckGroup, label: escapeControl(crosscheckGroup) + missing }]
      : []),
  ];
  const allowPausedGroup = savedCrosscheckEnabled && view.crosscheck_paused ? savedCrosscheckGroup : undefined;

  const handleOverwrite = () => {
    void submitSave(true).catch((err: unknown) => {
      setSaveError(err instanceof Error ? err.message : String(err));
    });
  };

  return (
    <>
      <InlineEdit
        title="Settings"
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
        <RetentionSettingsSection ctx={ctx} />
        <FeedLimitsSection ctx={ctx} />
        <FirewallSettingsSection ctx={ctx} />
        <DnssecSettingsSection
          ctx={ctx}
          groupOptions={allGroupOptions}
          missing={missing}
          unavailable={(id) => (groupsReady ? dnsGroups.unavailable(id) : undefined)}
          onCreateGroup={setNestedReq}
          go={go}
        />
        <CrosscheckSettingsSection
          ctx={ctx}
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

        <section id="settings-resolver">
          <h2>
            <Globe size={16} aria-hidden />
            Core DNS
          </h2>
          <div>
            <InheritedField
              inline
              label="Resolve service hostnames"
              description={settingDescription("resolver")}
              help="Only Core’s own connections use it, such as downloads of feeds. The DNS of your devices stays as it is. If an encrypted group fails, Core doesn’t fall back to system DNS."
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
            <FieldError message={fieldErrors.resolver} />
          </div>
        </section>

        <MetricsSettingsSection
          ctx={ctx}
          metricsEnabled={metricsEnabled}
          metricsUrl={identity?.services.metrics}
          pendingRestart={pendingRestart.metricsPending}
          restartWarning={restartWarning}
        />
        <AlertDelaysSection
          ctx={ctx}
          delays={delays}
          loading={alertKindsQuery.isPending}
          error={alertKindsQuery.error}
          onRetry={() => void alertKindsQuery.refetch()}
        />
      </InlineEdit>
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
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

/** What an issue is about, by its name: its ID stands in while no name is known. */
function IssueTarget({ issue, go }: Readonly<{ issue: Issue; go: Go }>) {
  const kind = ISSUE_ENTITY_KIND[issue.entity];
  const entities = useEntities(kind ?? "profiles", { enabled: kind !== undefined }).data;
  const edges = useEdges(undefined, issue.entity === "edge").data;
  const name = nameIn(issue.entity === "edge" ? edges : kind && entities, issue.id);
  const label = [ISSUE_ENTITY_LABEL[issue.entity] ?? issue.entity, name].filter(Boolean).map(escapeControl).join(" ");
  const dest = issueDestination(issue);
  return dest ? <HeaderLink link={go.link(dest.page, dest.id)} label={label} /> : <strong>{label}</strong>;
}

const ISSUE_ENTITY_KIND: Partial<Record<string, EntityKind>> = {
  profile: "profiles",
  upstream: "upstreams",
  upstream_group: "upstream-groups",
  proxy: "proxies",
  sqs_queue: "sqs-queues",
  trust_store: "trust-stores",
  feed_provider: "feed-providers",
  feed: "feeds",
  bundle: "bundles",
  lookup_provider: "lookup-providers",
};

const MAX_CONFIG_ISSUES = 25;

function settingsIssueDestination(id: string): { page: Page; id?: string } | null {
  if (id === "crosscheck" || id.startsWith("crosscheck.")) return { page: "settings", id: "crosscheck" };
  if (id === "resolver" || id.startsWith("resolver.")) return { page: "settings", id: "resolver" };
  if (id === "retention" || id.startsWith("retention.")) return { page: "settings", id: "retention" };
  if (id === "feeds" || id.startsWith("feeds.")) return { page: "settings", id: "feeds" };
  if (id === "dnssec" || id.startsWith("dnssec.")) return { page: "settings", id: "dnssec" };
  if (id === "alerts" || id.startsWith("alerts.")) return { page: "settings", id: "alerts" };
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
  const refreshError = useAlreadyShown(query.error) ? null : query.error;
  if (issues.length === 0) {
    if (!query.error) return null;
    return (
      <ReadErrorNote
        title="Could not load configuration issues"
        error={query.error}
        onRetry={() => void query.refetch()}
      />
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
        refreshError && <NoteRetry onRetry={() => void query.refetch()} />
      }
    >
      <p>{formatIssueSummary(errorCount, warningCount)}</p>
      {refreshError && <p>Could not refresh configuration issues: {errorMessage(refreshError)}</p>}
      <ul className="plain-list">
        {sorted.slice(0, MAX_CONFIG_ISSUES).map((issue, idx) => {
          const fieldText = issue.field ? escapeControl(issue.field) : "";
          const isError = issue.severity === "error";
          return (
            <li key={`${issue.severity}:${issue.entity}:${issue.id}:${issue.field ?? ""}:${issue.code}:${idx}`}>
              <State tone={isError ? "red" : "amber"}>{isError ? "Error" : "Warning"}</State>{" "}
              <IssueTarget issue={issue} go={go} />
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
  go,
}: Readonly<{
  section?: string;
  field?: string;
  go: Go;
}>) {
  const settingsQuery = useSettings();
  const view = settingsQuery.data;
  const issuesQuery = useConfigIssues();
  if (settingsQuery.isError && !view) {
    return (
      <div className="live-scroll admin-scroll">
        <ConfigIssuesBanner query={issuesQuery} go={go} />
        <ReadErrorNote
          severity="critical"
          title="Could not load settings"
          error={settingsQuery.error}
          inCard
          onRetry={() => void settingsQuery.refetch()}
        />
      </div>
    );
  }
  return (
    <div className="live-scroll admin-scroll">
      {view && <ConfigIssuesBanner query={issuesQuery} go={go} />}
      <div className="system-settings">
        {view ? (
          <SettingsEditor view={view} section={section} field={field} go={go} />
        ) : (
          <div className="inline-edit">
            <LoadingPageCards cards={LOADING_CARDS}>Loading settings from Core…</LoadingPageCards>
          </div>
        )}
        {/* It reads for itself, so it stays in place when the rest arrives. */}
        <LiveSafetySettingsSection go={go} settingsLoading={!view} />
      </div>
    </div>
  );
}
