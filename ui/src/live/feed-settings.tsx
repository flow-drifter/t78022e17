import { useId, useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ListFilter, ShieldAlert, ShieldCheck } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useReferences } from "@/api/queries/core";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import { useDownloadModules, useFeedFormats, useFeedResolved, useFeedRuns } from "@/api/queries/lists";
import type { BareIps, Category, DomainsAs, FeedFormat, Mode, PolicyOption, RulePolicy } from "@/api/schema";
import type {
  FeedDef,
  FeedStatus,
  FormatInfo,
  FormatOptions,
  Modes,
  ModeSpec,
  ResolvedView,
  UpdateGates,
} from "@/api/types";
import { FEED_FORMATS, type FormatOptionKey, formatOptionKeys, formatsNote, moduleFormats } from "@/lib/feed-formats";
import { BARE_IPS, CATEGORY, DOMAINS_AS, FEED_MODE, label, options, POLICY_OPTION, RULE_TYPE } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { parseCoreDuration } from "@/lib/duration";
import { isPlainObject } from "@/lib/merge";
import {
  Action,
  Choice,
  InheritedField,
  InlineEdit,
  Note,
  Section,
  SettingInput,
  SettingLabel,
  SettingsGroup,
  Toggle,
  UnavailableAction,
  editMark,
} from "@/shared/primitives";
import { fmt, type Go } from "@/shared/routes";
import { LoadingCards } from "./loading";
import { profilesWithBundles } from "./bundle-helpers";
import { feedFormatLabel } from "./download-url";
import { allRulesText, stoppingThreshold } from "./feed-history";
import { FIELD_HELP } from "./field-help";
import { Field } from "./field";
import {
  composeFeedSettingsSave,
  fetchFeedResolved,
  formatConflictMessage,
  IntentConflictError,
  isIntentChangedError,
  nextIntentConflict,
  resolveIntentChangedConflict,
  type IntentBaseline,
  type IntentConflict,
} from "./intent-conflict";
import { FieldError } from "./field-error";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import { EntityConflictBanner, type ReloadEntity, useEntityConflictReload } from "./references";
import { mapWriteError } from "./write-feedback";

export const RESET_FIELD = Symbol("reset-feed-field");
export type FieldDraft<T> = T | typeof RESET_FIELD;

export type FeedModeKey = "dns" | "ip" | "browser" | "suricata";
export type RulePolicyKey = "redirects" | "client_rules" | "browser_changes";
export type GateKey = keyof UpdateGates;
type GateKind = "percent" | "nullable_percent" | "int" | "nullable_int" | "duration";

interface GateSpec {
  key: GateKey;
  kind: GateKind;
  providerOnly: boolean;
  label: string;
  help: string;
  hint?: string;
  placeholder?: string;
  baselineEmpty?: string;
}

const MAX_CONFIRM_AFTER_SECONDS = 7 * 86_400;
const MIN_EXPIRE_AFTER_SECONDS = 3_600;
const MAX_EXPIRE_AFTER_SECONDS = 366 * 86_400;

const GATE_SPEC_BY_KEY: Record<GateKey, GateSpec> = {
  max_change_ratio: {
    key: "max_change_ratio",
    kind: "percent",
    providerOnly: true,
    label: "Change limit (%)",
    help: "Additions plus removals per rule type. An update is held when they exceed this share of the previous count.",
  },
  min_change_allowance: {
    key: "min_change_allowance",
    kind: "int",
    providerOnly: true,
    label: "Changes always allowed",
    help: "Minimum additions plus removals allowed per rule type before the change-limit percentage applies.",
  },
  confirm_after: {
    key: "confirm_after",
    kind: "duration",
    providerOnly: true,
    label: "Confirmation delay",
    help: "After this delay, a later check finding the same or sufficiently similar content can confirm a held update. Time alone does not release it.",
    hint: "Use seconds, minutes, hours, or days (e.g. 30m, 1h, 7d), up to 7d.",
    placeholder: "1h",
  },
  max_parse_error_ratio: {
    key: "max_parse_error_ratio",
    kind: "percent",
    providerOnly: false,
    label: "Unreadable lines (%)",
    help: "Reject an update when more than this percentage of rule lines cannot be parsed.",
  },
  reject_drop_ratio: {
    key: "reject_drop_ratio",
    kind: "nullable_percent",
    providerOnly: true,
    label: "Large drop (%)",
    help: "Reject a download if net removals reach this share of a rule type's previous entries. Leave blank to turn this gate off.",
    hint: "Above 0% to 100%, or blank to disable.",
    placeholder: "Off",
    baselineEmpty: "Off",
  },
  reject_drop_min_entries: {
    key: "reject_drop_min_entries",
    kind: "int",
    providerOnly: true,
    label: "Large drop applies from",
    help: "The large-drop gate checks a rule type only when it previously had at least this many entries.",
  },
  min_entries: {
    key: "min_entries",
    kind: "nullable_int",
    providerOnly: true,
    label: "Fewest entries",
    help: "Reject a download with fewer total entries than this. Leave blank to allow empty lists.",
    placeholder: "No limit",
    baselineEmpty: "No limit",
  },
  max_entries: {
    key: "max_entries",
    kind: "nullable_int",
    providerOnly: true,
    label: "Most entries",
    help: "Reject a download with more total entries than this. Leave blank for no upper limit.",
    placeholder: "No cap",
    baselineEmpty: "No cap",
  },
};

const GATE_SPECS: readonly GateSpec[] = [
  GATE_SPEC_BY_KEY.max_change_ratio,
  GATE_SPEC_BY_KEY.min_change_allowance,
  GATE_SPEC_BY_KEY.confirm_after,
  GATE_SPEC_BY_KEY.max_parse_error_ratio,
  GATE_SPEC_BY_KEY.reject_drop_ratio,
  GATE_SPEC_BY_KEY.reject_drop_min_entries,
  GATE_SPEC_BY_KEY.min_entries,
  GATE_SPEC_BY_KEY.max_entries,
];

/** The thresholds every downloaded feed offers. Core applies the others with their defaults. One set on the feed shows too, and the one that stopped its newest update. */
const OFFERED_GATES: ReadonlySet<GateKey> = new Set(["max_change_ratio", "confirm_after"]);

const MANUAL_GATE_SPECS: readonly GateSpec[] = GATE_SPECS.filter((g) => !g.providerOnly);

const CATEGORY_OPTIONS: { value: Category; label: string }[] = [
  { value: "security", label: CATEGORY.security?.label ?? "Security" },
  { value: "privacy", label: CATEGORY.privacy?.label ?? "Privacy" },
  { value: "mixed", label: CATEGORY.mixed?.label ?? "Mixed" },
];

const MODE_OPTIONS: { value: Mode; label: string }[] = [
  { value: "replace", label: FEED_MODE.replace?.label ?? "Replace" },
  { value: "aggregate", label: FEED_MODE.aggregate?.label ?? "Keep adding" },
  { value: "drop", label: FEED_MODE.drop?.label ?? "Not stored" },
];

const DOMAINS_AS_OPTIONS: { value: DomainsAs; label: string }[] = [
  { value: "exact", label: DOMAINS_AS.exact?.label ?? "The name itself" },
  { value: "subdomains", label: DOMAINS_AS.subdomains?.label ?? "The name and its subdomains" },
];

const BARE_IPS_OPTIONS: { value: BareIps; label: string }[] = [
  { value: "keep", label: BARE_IPS.keep?.label ?? "Block the address" },
  { value: "ignore", label: BARE_IPS.ignore?.label ?? "Ignore the line" },
];

/** The format options that are a switch, off for a feed that sets none, besides `strict_hostnames`. */
const FORMAT_FLAGS = [
  {
    key: "literal_punycode",
    label: "Block invalid xn-- names as written",
    help: "Some lists have names with an xn-- label that no internationalized name encodes to. DNS can still carry them. Without this they are skipped and stay unblocked; each update counts them as InvalidPunycode. Strict hostnames refuses them either way.",
  },
  {
    key: "all_as_dns",
    label: "Block $all, $document and $popup rules in DNS too",
    help: "A rule such as ||example.com^$all, ||example.com^$document or ||example.com^$popup blocks whole pages of a site, but only in browsers. With this it also blocks the name in DNS, everything below it, and any name whose CNAME leads there. Blocks with $important have their own switch; exceptions with it, such as @@||example.com^$important,all, count with either switch. Rules with a path or other options, rules for a public suffix such as com, and exceptions with $document or $popup stay in browsers.",
  },
  {
    key: "important_all_as_dns",
    label: "Block $all, $document and $popup rules with $important in DNS too",
    help: "The same for a rule such as ||example.com^$important,all, which also overrides ordinary exceptions. Look at the names first: some lists have such rules for a CDN that much of the web needs.",
  },
] as const satisfies readonly { key: FormatOptionKey; label: string; help: string }[];
type FormatFlag = (typeof FORMAT_FLAGS)[number]["key"];

export const MODE_LABELS: Record<FeedModeKey, string> = {
  dns: `${RULE_TYPE.dns?.label ?? "DNS"} rules`,
  ip: `${RULE_TYPE.ip?.label ?? "IP"} rules`,
  browser: `${RULE_TYPE.browser?.label ?? "Browser"} rules`,
  suricata: "Original Suricata signatures",
};

const MODE_SHORT_LABELS: Record<FeedModeKey, string> = {
  dns: RULE_TYPE.dns?.label ?? "DNS",
  ip: RULE_TYPE.ip?.label ?? "IP",
  browser: RULE_TYPE.browser?.label ?? "Browser",
  suricata: "IDS",
};

interface RulePolicySpec {
  key: RulePolicyKey;
  governs: "dns" | "browser";
  label: string;
  help: string;
}

const RULE_POLICY_SPECS: readonly RulePolicySpec[] = [
  {
    key: "redirects",
    governs: "dns",
    label: "Redirects",
    help: "Hosts lines mapping a name to an address and $dnsrewrite rules that return records. Keep lets this feed answer names with addresses no upstream sent; Drop ignores those rules.",
  },
  {
    key: "client_rules",
    governs: "dns",
    label: "Client-specific rules",
    help: "Rules with $client or $ctag modifiers that apply differently per client. Keep applies per-client rules; Drop ignores them.",
  },
  {
    key: "browser_changes",
    governs: "browser",
    label: "Browser scriptlets and changes",
    help: "Browser rules that inject scripts or CSS (##+js, #$#, :style()), modify requests/responses ($redirect, $csp, $removeparam), or add browser exceptions. Has no effect while Browser rules are Not stored.",
  },
];

const POLICY_OPTIONS = options(POLICY_OPTION);

export function ratioToPercentString(ratio: number | null | undefined): string {
  if (ratio == null || !Number.isFinite(ratio)) return "";
  return String(Number((ratio * 100).toFixed(8)));
}

function parsePercentInput(raw: string): number | null {
  const s = raw.trim();
  if (!/^(?:\d+(?:\.\d+)?|\.\d+)$/.test(s)) return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}

function parseNonNegativeIntInput(raw: string): number | null {
  const s = raw.trim();
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : null;
}

function percentToRatio(percent: number): number {
  return Number((percent / 100).toFixed(10));
}

function durationsEqual(a: string, b: string): boolean {
  const ta = a.trim();
  const tb = b.trim();
  if (ta === tb) return true;
  const sa = parseCoreDuration(ta);
  const sb = parseCoreDuration(tb);
  return sa !== null && sb !== null && sa === sb;
}

function omitKey<T extends object>(obj: T, key: string): T {
  return Object.fromEntries(Object.entries(obj).filter(([k]) => k !== key)) as T;
}

function pruneEmpty<T extends object>(obj: T): T | undefined {
  return Object.keys(obj).length > 0 ? obj : undefined;
}

function asFeedDef(value: unknown): FeedDef {
  return isPlainObject(value) ? value : {};
}

export interface FeedSettingsDraft {
  name?: string;
  enabled?: boolean;
  category?: Category;
  format?: FeedFormat;
  domainsAs?: FieldDraft<DomainsAs>;
  bareIps?: FieldDraft<BareIps>;
  strictHostnames?: FieldDraft<boolean>;
  formatFlags?: Partial<Record<FormatFlag, FieldDraft<boolean>>>;
  rulePolicy?: Partial<Record<RulePolicyKey, FieldDraft<PolicyOption>>>;
  gates?: Partial<Record<GateKey, FieldDraft<string>>>;
  modes?: Partial<Record<FeedModeKey, FieldDraft<{ mode: Mode; expire_after: string }>>>;
}

export interface FeedPolicyLayers {
  stored: FeedDef;
  inherited: FeedDef;
  effective: FeedDef;
}

export interface FeedSettingsValidationOptions {
  format: FeedFormat | undefined;
  savedFormat?: FeedFormat;
  isManual: boolean;
  applicable?: FeedStatus["applicable"];
  formatInfo?: FormatInfo;
}

export function resolveFeedLayers(view: ResolvedView): FeedPolicyLayers {
  return {
    stored: asFeedDef(view.stored),
    inherited: asFeedDef(view.inherited),
    effective: asFeedDef(view.effective),
  };
}

function savedApplicableFor(
  format: FeedFormat | undefined,
  savedFormat: FeedFormat | undefined,
  applicable: FeedStatus["applicable"] | undefined,
): FeedStatus["applicable"] | undefined {
  if (!applicable) return undefined;
  if (savedFormat !== undefined && format !== savedFormat) return undefined;
  return applicable;
}

export function applicableModesForFeed(
  format: FeedFormat | undefined,
  applicable: FeedStatus["applicable"] | undefined,
  formatInfo?: FormatInfo,
  savedFormat?: FeedFormat,
): FeedModeKey[] {
  const savedApp = savedApplicableFor(format, savedFormat, applicable);
  const check = (key: FeedModeKey, fallback: boolean): boolean => {
    const path = `modes.${key}`;
    if (savedApp && Object.hasOwn(savedApp, path)) {
      return Boolean(savedApp[path]?.applies);
    }
    if (formatInfo) {
      if (key === "suricata") return formatInfo.original_signatures;
      return formatInfo.produces.includes(key);
    }
    return fallback;
  };
  const out: FeedModeKey[] = [];
  if (check("dns", true)) out.push("dns");
  if (check("ip", format !== "hosts")) out.push("ip");
  if (check("browser", format === "adblock")) out.push("browser");
  if (check("suricata", format === "suricata")) out.push("suricata");
  return out;
}

export function formatOptionApplies(
  option: FormatOptionKey,
  format: FeedFormat | undefined,
  applicable: FeedStatus["applicable"] | undefined,
  formatInfo?: FormatInfo,
  savedFormat?: FeedFormat,
): boolean {
  const savedApp = savedApplicableFor(format, savedFormat, applicable);
  const path = `format_options.${option}`;
  if (savedApp && Object.hasOwn(savedApp, path)) {
    return Boolean(savedApp[path]?.applies);
  }
  if (formatInfo) {
    return formatInfo.options.includes(option);
  }
  return formatOptionKeys(format).includes(option);
}

function formatSupportsPolicy(
  format: FeedFormat | undefined,
  key: RulePolicyKey,
  formatInfo?: FormatInfo,
): boolean {
  if (formatInfo) return formatInfo.policy_options.includes(key);
  if (format === "adblock") return true;
  if (format === "hosts") return key === "redirects";
  return false;
}

export interface PolicyApplicability {
  spec: RulePolicySpec;
  applies: boolean;
  reason?: string;
}

function resolvePolicyApplicability(
  spec: RulePolicySpec,
  format: FeedFormat | undefined,
  savedApp: FeedStatus["applicable"] | undefined,
  modeChanged: boolean,
  formatInfo: FormatInfo | undefined,
  governingMode: Mode,
): PolicyApplicability | null {
  const path = `rule_policy.${spec.key}`;
  if (!formatSupportsPolicy(format, spec.key, formatInfo)) {
    return savedApp && !modeChanged && savedApp[path]?.applies ? { spec, applies: true } : null;
  }
  if (savedApp && !modeChanged && Object.hasOwn(savedApp, path)) {
    const entry = savedApp[path];
    return { spec, applies: Boolean(entry?.applies), reason: entry?.reason ?? undefined };
  }
  if (governingMode === "drop") {
    const ruleName = spec.governs === "browser" ? "browser" : "DNS";
    return { spec, applies: false, reason: `The feed drops its ${ruleName} rules` };
  }
  return { spec, applies: true };
}

export function policyApplicabilityForFeed(
  format: FeedFormat | undefined,
  layers: FeedPolicyLayers,
  draft: FeedSettingsDraft,
  options: FeedSettingsValidationOptions,
): PolicyApplicability[] {
  const savedApp = savedApplicableFor(format, options.savedFormat, options.applicable);
  const modeOf = (key: "dns" | "browser"): Mode => {
    const inherited = modeSpecValue(layers.inherited.modes?.[key], key === "browser" ? "drop" : "replace");
    const eff = modeSpecValue(layers.effective.modes?.[key], inherited.mode);
    return resolveFieldValue(draft.modes?.[key], eff, inherited).mode;
  };
  const out: PolicyApplicability[] = [];
  for (const spec of RULE_POLICY_SPECS) {
    const entry = resolvePolicyApplicability(
      spec,
      format,
      savedApp,
      draft.modes?.[spec.governs] !== undefined,
      options.formatInfo,
      modeOf(spec.governs),
    );
    if (entry) out.push(entry);
  }
  return out;
}

function isStoredOverride(
  stored: FeedDef,
  section: "format_options" | "rule_policy" | "update_gates" | "modes",
  key: string,
): boolean {
  const container = stored[section];
  return isPlainObject(container) && Object.hasOwn(container, key);
}

function formatGateValue(kind: GateKind, raw: number | string | null | undefined): string {
  if (raw == null) return "";
  if (kind === "percent" || kind === "nullable_percent") {
    return typeof raw === "number" ? ratioToPercentString(raw) : "";
  }
  return String(raw);
}

function resolveFieldValue<T>(draftVal: FieldDraft<T> | undefined, effectiveVal: T, inheritedVal: T): T {
  if (draftVal === RESET_FIELD) return inheritedVal;
  if (draftVal !== undefined) return draftVal;
  return effectiveVal;
}

function isFieldEdited<T>(
  draftVal: FieldDraft<T> | undefined,
  storedOverride: boolean,
  equalsEffective: (val: T) => boolean,
): boolean {
  if (draftVal === undefined) return false;
  if (draftVal === RESET_FIELD) return storedOverride;
  return !equalsEffective(draftVal);
}

function isGateValueEqual(kind: GateKind, a: string, b: string): boolean {
  if (kind === "duration") return durationsEqual(a, b);
  return a.trim() === b.trim();
}

function modeSpecValue(spec: ModeSpec | undefined, fallbackMode: Mode): { mode: Mode; expire_after: string } {
  const mode = spec?.mode ?? fallbackMode;
  return { mode, expire_after: mode === "aggregate" ? (spec?.expire_after ?? "").trim() : "" };
}

function isModeSpecEdited(
  draftEntry: FieldDraft<{ mode: Mode; expire_after: string }> | undefined,
  effSpec: { mode: Mode; expire_after: string },
  storedOverride: boolean,
): boolean {
  return isFieldEdited(draftEntry, storedOverride, (val) => {
    if (val.mode !== effSpec.mode) return false;
    return val.mode !== "aggregate" || durationsEqual(val.expire_after, effSpec.expire_after);
  });
}

function validateRequiredPercent(trimmed: string): string | null {
  const pct = parsePercentInput(trimmed);
  return pct === null || pct < 0 || pct > 100 ? "Enter a percentage from 0 to 100." : null;
}

function validateOptionalDropPercent(trimmed: string): string | null {
  if (trimmed === "") return null;
  const pct = parsePercentInput(trimmed);
  return pct === null || pct <= 0 || pct > 100
    ? "Enter a percentage above 0 and up to 100, or leave blank to turn off."
    : null;
}

function validateIntGate(spec: GateSpec, trimmed: string): string | null {
  if (spec.kind === "nullable_int" && trimmed === "") return null;
  if (parseNonNegativeIntInput(trimmed) !== null) return null;
  if (spec.kind === "int") return "Enter a whole number of 0 or more.";
  return spec.key === "min_entries"
    ? "Enter a whole number of 0 or more, or leave blank for no minimum."
    : "Enter a whole number of 0 or more, or leave blank for no maximum.";
}

function validateSingleGate(spec: GateSpec, raw: string): string | null {
  const trimmed = raw.trim();
  if (spec.kind === "percent") return validateRequiredPercent(trimmed);
  if (spec.kind === "nullable_percent") return validateOptionalDropPercent(trimmed);
  if (spec.kind === "int" || spec.kind === "nullable_int") return validateIntGate(spec, trimmed);
  const secs = parseCoreDuration(trimmed);
  return secs === null || secs > MAX_CONFIRM_AFTER_SECONDS
    ? "Enter a duration from 0s to 7d (e.g. 1h, 30m, 2d)."
    : null;
}

function gateStringFor(spec: GateSpec, layers: FeedPolicyLayers, draft: FeedSettingsDraft): string {
  const eff = formatGateValue(spec.kind, layers.effective.update_gates?.[spec.key]);
  const inherited = formatGateValue(spec.kind, layers.inherited.update_gates?.[spec.key]);
  return resolveFieldValue(draft.gates?.[spec.key], eff, inherited);
}

function validateEntryCountRange(
  layers: FeedPolicyLayers,
  draft: FeedSettingsDraft,
  errors: Record<string, string>,
) {
  const minStr = gateStringFor(GATE_SPEC_BY_KEY.min_entries, layers, draft).trim();
  const maxStr = gateStringFor(GATE_SPEC_BY_KEY.max_entries, layers, draft).trim();
  const minVal = minStr === "" ? null : parseNonNegativeIntInput(minStr);
  const maxVal = maxStr === "" ? null : parseNonNegativeIntInput(maxStr);
  if (minVal !== null && maxVal !== null && minVal > maxVal) {
    errors["update_gates.max_entries"] = "Most entries must be at least fewest entries.";
  }
}

function validateModeExpiries(
  layers: FeedPolicyLayers,
  draft: FeedSettingsDraft,
  options: FeedSettingsValidationOptions,
  errors: Record<string, string>,
) {
  for (const key of applicableModesForFeed(options.format, options.applicable, options.formatInfo, options.savedFormat)) {
    const inherited = modeSpecValue(layers.inherited.modes?.[key], key === "browser" ? "drop" : "replace");
    const eff = modeSpecValue(layers.effective.modes?.[key], inherited.mode);
    const current = resolveFieldValue(draft.modes?.[key], eff, inherited);
    if (current.mode !== "aggregate" || current.expire_after.trim() === "") continue;
    const secs = parseCoreDuration(current.expire_after);
    if (secs === null || secs < MIN_EXPIRE_AFTER_SECONDS || secs > MAX_EXPIRE_AFTER_SECONDS) {
      errors[`modes.${key}`] = "Enter an expiry between 1h and 366d, or leave blank to keep indefinitely.";
    }
  }
}

export function validateFeedSettings(
  layers: FeedPolicyLayers,
  draft: FeedSettingsDraft,
  options: FeedSettingsValidationOptions,
): Record<string, string> {
  const errors: Record<string, string> = {};
  const specs = options.isManual ? MANUAL_GATE_SPECS : GATE_SPECS;

  for (const spec of specs) {
    const err = validateSingleGate(spec, gateStringFor(spec, layers, draft));
    if (err) errors[`update_gates.${spec.key}`] = err;
  }

  if (!options.isManual) {
    validateEntryCountRange(layers, draft, errors);
  }
  validateModeExpiries(layers, draft, options, errors);
  return errors;
}

function applyFormatOptionsDraft(
  stored: FormatOptions | undefined,
  draft: FeedSettingsDraft,
  allowed: Readonly<Record<FormatOptionKey, boolean>>,
  formatChanged: boolean,
): FormatOptions | undefined {
  let next: FormatOptions = { ...stored };
  const drafts = {
    domains_as: draft.domainsAs,
    bare_ips: draft.bareIps,
    ...draft.formatFlags,
    strict_hostnames: draft.strictHostnames,
  };
  for (const key of ["domains_as", "bare_ips", "literal_punycode", "all_as_dns", "important_all_as_dns", "strict_hostnames"] as const) {
    const has = key === "strict_hostnames" || allowed[key];
    const value = drafts[key];
    if (has ? value === RESET_FIELD : formatChanged) next = omitKey(next, key);
    else if (has && value !== undefined) next = { ...next, [key]: value };
  }
  const unchanged = JSON.stringify(next) === JSON.stringify(stored ?? {});
  return unchanged ? stored : pruneEmpty(next);
}

function applyRulePolicyDraft(
  stored: RulePolicy | undefined,
  draftPolicy: FeedSettingsDraft["rulePolicy"],
): RulePolicy | undefined {
  if (!draftPolicy || Object.keys(draftPolicy).length === 0) return stored;
  let next: RulePolicy = { ...stored };
  let touched = false;
  for (const spec of RULE_POLICY_SPECS) {
    const val = draftPolicy[spec.key];
    if (val === undefined) continue;
    touched = true;
    if (val === RESET_FIELD) {
      next = omitKey(next, spec.key);
    } else {
      next = { ...next, [spec.key]: val };
    }
  }
  return touched ? pruneEmpty(next) : stored;
}

function parseGatePayloadValue(kind: GateKind, raw: string): number | string | null | undefined {
  const trimmed = raw.trim();
  if (kind === "percent") {
    const pct = parsePercentInput(trimmed);
    return pct === null ? undefined : percentToRatio(pct);
  }
  if (kind === "nullable_percent") {
    if (trimmed === "") return null;
    const pct = parsePercentInput(trimmed);
    return pct === null ? undefined : percentToRatio(pct);
  }
  if (kind === "int") {
    return parseNonNegativeIntInput(trimmed) ?? undefined;
  }
  if (kind === "nullable_int") {
    if (trimmed === "") return null;
    return parseNonNegativeIntInput(trimmed) ?? undefined;
  }
  return trimmed;
}

function applyUpdateGatesDraft(
  stored: UpdateGates | undefined,
  draftGates: FeedSettingsDraft["gates"],
  isManual: boolean,
): UpdateGates | undefined {
  if (!draftGates || Object.keys(draftGates).length === 0) return stored;
  let next: UpdateGates = { ...stored };
  let touched = false;
  const specs = isManual ? MANUAL_GATE_SPECS : GATE_SPECS;
  for (const spec of specs) {
    const val = draftGates[spec.key];
    if (val === undefined) continue;
    touched = true;
    if (val === RESET_FIELD) {
      next = omitKey(next, spec.key);
      continue;
    }
    const parsed = parseGatePayloadValue(spec.kind, val);
    if (parsed !== undefined) next = { ...next, [spec.key]: parsed };
  }
  return touched ? pruneEmpty(next) : stored;
}

function applyModesDraft(
  stored: Modes | undefined,
  draftModes: FeedSettingsDraft["modes"],
  applicable: readonly FeedModeKey[],
): Modes | undefined {
  if (!draftModes || Object.keys(draftModes).length === 0) return stored;
  let next: Modes = { ...stored };
  let touched = false;
  for (const key of applicable) {
    const change = draftModes[key];
    if (change === undefined) continue;
    touched = true;
    if (change === RESET_FIELD) {
      next = omitKey(next, key);
      continue;
    }
    const expire = change.expire_after.trim();
    next = {
      ...next,
      [key]: {
        mode: change.mode,
        ...(change.mode === "aggregate" && expire ? { expire_after: expire } : {}),
      },
    };
  }
  return touched ? pruneEmpty(next) : stored;
}

function updateOptionalSection<K extends "format_options" | "rule_policy" | "update_gates" | "modes">(
  target: FeedDef,
  key: K,
  prevValue: FeedDef[K],
  nextValue: FeedDef[K],
): FeedDef {
  if (nextValue === prevValue) return target;
  return nextValue === undefined ? omitKey(target, key) : { ...target, [key]: nextValue };
}

/**
 * Applies only the fields edited or reset in `draft` onto `stored`, preserving all untouched
 * stored overrides (including `rule_policy`, explicit `null` overrides, and untouched gates/modes)
 * without copying inherited defaults into `stored`.
 */
export function applyFeedSettingsDraft(
  stored: FeedDef,
  draft: FeedSettingsDraft,
  options: FeedSettingsValidationOptions,
): FeedDef {
  let next: FeedDef = { ...stored };
  if (draft.name !== undefined) next.name = draft.name.trim();
  if (draft.enabled !== undefined) next.enabled = draft.enabled;
  if (draft.category !== undefined) next.category = draft.category;
  const formatChanged = draft.format !== undefined && draft.format !== stored.format;
  if (draft.format !== undefined) next.format = draft.format;

  const effectiveFormat = draft.format ?? options.format;
  const applies = (option: FormatOptionKey) =>
    formatOptionApplies(option, effectiveFormat, options.applicable, options.formatInfo, options.savedFormat);
  const allowed = {
    domains_as: applies("domains_as"),
    bare_ips: applies("bare_ips"),
    literal_punycode: applies("literal_punycode"),
    all_as_dns: applies("all_as_dns"),
    important_all_as_dns: applies("important_all_as_dns"),
  };
  const nextFormatOptions = applyFormatOptionsDraft(stored.format_options, draft, allowed, formatChanged);
  next = updateOptionalSection(next, "format_options", stored.format_options, nextFormatOptions);

  const nextRulePolicy = applyRulePolicyDraft(stored.rule_policy, draft.rulePolicy);
  next = updateOptionalSection(next, "rule_policy", stored.rule_policy, nextRulePolicy);

  const nextGates = applyUpdateGatesDraft(stored.update_gates, draft.gates, options.isManual);
  next = updateOptionalSection(next, "update_gates", stored.update_gates, nextGates);

  const modeKeys = applicableModesForFeed(effectiveFormat, options.applicable, options.formatInfo, options.savedFormat);
  const nextModes = applyModesDraft(stored.modes, draft.modes, modeKeys);
  next = updateOptionalSection(next, "modes", stored.modes, nextModes);

  return next;
}

function defaultPolicyAction(key: RulePolicyKey, isManual: boolean): PolicyOption {
  if (key === "browser_changes") return "keep";
  return isManual ? "keep" : "drop";
}

function isRulePolicyDirty(
  layers: FeedPolicyLayers,
  draft: FeedSettingsDraft,
  options: FeedSettingsValidationOptions,
): boolean {
  return RULE_POLICY_SPECS.some((spec) => {
    const fallback = defaultPolicyAction(spec.key, options.isManual);
    const inherited = layers.inherited.rule_policy?.[spec.key] ?? fallback;
    const eff = layers.effective.rule_policy?.[spec.key] ?? inherited;
    const storedOverride = isStoredOverride(layers.stored, "rule_policy", spec.key);
    return isFieldEdited(draft.rulePolicy?.[spec.key], storedOverride, (v) => v === eff);
  });
}

function isFormatOptionsDirty(
  layers: FeedPolicyLayers,
  draft: FeedSettingsDraft,
  options: FeedSettingsValidationOptions,
): boolean {
  const inheritedDomainsAs = layers.inherited.format_options?.domains_as ?? "exact";
  const effDomainsAs = layers.effective.format_options?.domains_as ?? inheritedDomainsAs;
  if (
    formatOptionApplies("domains_as", options.format, options.applicable, options.formatInfo, options.savedFormat) &&
    isFieldEdited(draft.domainsAs, isStoredOverride(layers.stored, "format_options", "domains_as"), (v) => v === effDomainsAs)
  ) {
    return true;
  }
  const effBareIps = layers.effective.format_options?.bare_ips ?? layers.inherited.format_options?.bare_ips ?? "keep";
  if (
    formatOptionApplies("bare_ips", options.format, options.applicable, options.formatInfo, options.savedFormat) &&
    isFieldEdited(draft.bareIps, isStoredOverride(layers.stored, "format_options", "bare_ips"), (v) => v === effBareIps)
  ) {
    return true;
  }
  for (const { key } of FORMAT_FLAGS) {
    const eff = layers.effective.format_options?.[key] ?? layers.inherited.format_options?.[key] ?? false;
    if (
      formatOptionApplies(key, options.format, options.applicable, options.formatInfo, options.savedFormat) &&
      isFieldEdited(draft.formatFlags?.[key], isStoredOverride(layers.stored, "format_options", key), (v) => v === eff)
    ) {
      return true;
    }
  }
  const inheritedStrict = layers.inherited.format_options?.strict_hostnames ?? false;
  const effStrict = layers.effective.format_options?.strict_hostnames ?? inheritedStrict;
  return isFieldEdited(
    draft.strictHostnames,
    isStoredOverride(layers.stored, "format_options", "strict_hostnames"),
    (v) => v === effStrict,
  );
}

function isGatesDirty(
  layers: FeedPolicyLayers,
  draft: FeedSettingsDraft,
  specs: readonly GateSpec[],
): boolean {
  return specs.some((spec) => {
    const eff = formatGateValue(spec.kind, layers.effective.update_gates?.[spec.key]);
    const storedOverride = isStoredOverride(layers.stored, "update_gates", spec.key);
    return isFieldEdited(draft.gates?.[spec.key], storedOverride, (v) => isGateValueEqual(spec.kind, v, eff));
  });
}

function modeDiffersFromDefault(layers: FeedPolicyLayers, key: FeedModeKey): boolean {
  const inherited = modeSpecValue(layers.inherited.modes?.[key], "replace");
  return isModeSpecEdited(modeSpecValue(layers.effective.modes?.[key], inherited.mode), inherited, false);
}

function policyDiffersFromDefault(layers: FeedPolicyLayers, key: RulePolicyKey): boolean {
  const inherited = layers.inherited.rule_policy?.[key] ?? "keep";
  return (layers.effective.rule_policy?.[key] ?? inherited) !== inherited;
}

function isModesDirty(
  layers: FeedPolicyLayers,
  draft: FeedSettingsDraft,
  options: FeedSettingsValidationOptions,
): boolean {
  return applicableModesForFeed(options.format, options.applicable, options.formatInfo, options.savedFormat).some((key) => {
    const inherited = modeSpecValue(layers.inherited.modes?.[key], key === "browser" ? "drop" : "replace");
    const eff = modeSpecValue(layers.effective.modes?.[key], inherited.mode);
    const storedOverride = isStoredOverride(layers.stored, "modes", key);
    return isModeSpecEdited(draft.modes?.[key], eff, storedOverride);
  });
}

export function isFeedSettingsDirty(
  feed: FeedDef,
  layers: FeedPolicyLayers,
  draft: FeedSettingsDraft,
  options: FeedSettingsValidationOptions,
): boolean {
  if (draft.name !== undefined && draft.name.trim() !== (feed.name ?? "").trim()) return true;
  if (draft.enabled !== undefined && draft.enabled !== (feed.enabled !== false)) return true;
  if (draft.category !== undefined && draft.category !== (feed.category ?? "mixed")) return true;
  if (draft.format !== undefined && draft.format !== feed.format) return true;
  const specs = options.isManual ? MANUAL_GATE_SPECS : GATE_SPECS;
  return (
    isFormatOptionsDirty(layers, draft, options) ||
    isRulePolicyDirty(layers, draft, options) ||
    isGatesDirty(layers, draft, specs) ||
    isModesDirty(layers, draft, options)
  );
}

function fieldIsOverridden(draftValue: unknown, storedOverride: boolean, edited: boolean): boolean {
  if (draftValue === RESET_FIELD) return false;
  return storedOverride || edited;
}

function inputModeFor(kind: GateKind): "decimal" | "numeric" | undefined {
  if (kind === "percent" || kind === "nullable_percent") return "decimal";
  if (kind === "int" || kind === "nullable_int") return "numeric";
  return undefined;
}

function GateInputField({
  id,
  spec,
  layers,
  draftValue,
  error,
  onChange,
  onReset,
  onFocusChange,
}: Readonly<{
  id: string;
  spec: GateSpec;
  layers: FeedPolicyLayers;
  draftValue: FieldDraft<string> | undefined;
  error?: string;
  onChange: (value: string) => void;
  onReset: () => void;
  onFocusChange: (focused: boolean) => void;
}>) {
  const eff = formatGateValue(spec.kind, layers.effective.update_gates?.[spec.key]);
  const inherited = formatGateValue(spec.kind, layers.inherited.update_gates?.[spec.key]);
  const value = resolveFieldValue(draftValue, eff, inherited);
  const storedOverride = isStoredOverride(layers.stored, "update_gates", spec.key);
  const edited = isFieldEdited(draftValue, storedOverride, (v) => isGateValueEqual(spec.kind, v, eff));
  const overridden = fieldIsOverridden(draftValue, storedOverride, edited);
  const baseline = inherited.trim() === "" ? (spec.baselineEmpty ?? "None") : inherited;
  const isPercent = spec.kind === "percent" || spec.kind === "nullable_percent";
  const allowed = spec.key === "max_change_ratio" ? layers.effective.update_gates?.min_change_allowance : undefined;

  return (
    <InheritedField
      label={spec.label}
      help={allowed ? `${spec.help} Up to ${fmt(allowed)} changes are always allowed.` : spec.help}
      baseline={baseline}
      reset={overridden ? onReset : undefined}
    >
      <div className="field" onFocus={() => onFocusChange(true)} onBlur={() => onFocusChange(false)}>
        {isPercent ? (
          <SettingInput
            id={id}
            aria-label={spec.label}
            type="text"
            inputMode="decimal"
            placeholder={spec.placeholder}
            value={value}
            {...editMark(edited)}
            onChange={(e) => onChange(e.target.value)}
          />
        ) : (
          <input
            id={id}
            aria-label={spec.label}
            type="text"
            inputMode={inputModeFor(spec.kind)}
            placeholder={spec.placeholder}
            value={value}
            {...editMark(edited)}
            onChange={(e) => onChange(e.target.value)}
          />
        )}
        {spec.hint && <small>{spec.hint}</small>}
        <FieldError message={error} />
      </div>
    </InheritedField>
  );
}

function FeedModesGroup({
  idPrefix,
  applicableModes,
  layers,
  draftModes,
  fieldErrors,
  open,
  onClearField,
  onUpdateModes,
}: Readonly<{
  idPrefix: string;
  applicableModes: readonly FeedModeKey[];
  layers: FeedPolicyLayers;
  draftModes: FeedSettingsDraft["modes"];
  fieldErrors: Record<string, string>;
  open: boolean | undefined;
  onClearField: (path: string) => void;
  onUpdateModes: (updater: (prev: FeedSettingsDraft["modes"]) => FeedSettingsDraft["modes"]) => void;
}>) {
  if (applicableModes.length === 0) return null;
  const activeModeSummary = applicableModes
    .filter((key) => {
      const inherited = modeSpecValue(layers.inherited.modes?.[key], key === "browser" ? "drop" : "replace");
      const eff = modeSpecValue(layers.effective.modes?.[key], inherited.mode);
      return resolveFieldValue(draftModes?.[key], eff, inherited).mode !== "drop";
    })
    .map((key) => MODE_SHORT_LABELS[key]);

  return (
    <SettingsGroup
      title="Rule handling"
      icon={ListFilter}
      summary={activeModeSummary.join(" · ") || "Not stored"}
      open={open}
    >
      {applicableModes.map((key) => {
        const draftEntry = draftModes?.[key];
        const inheritedSpec = modeSpecValue(layers.inherited.modes?.[key], key === "browser" ? "drop" : "replace");
        const effSpec = modeSpecValue(layers.effective.modes?.[key], inheritedSpec.mode);
        const current = resolveFieldValue(draftEntry, effSpec, inheritedSpec);
        const storedOverride = isStoredOverride(layers.stored, "modes", key);
        const edited = isModeSpecEdited(draftEntry, effSpec, storedOverride);
        const overridden = fieldIsOverridden(draftEntry, storedOverride, edited);
        const modeLabel = FEED_MODE[inheritedSpec.mode]?.label ?? inheritedSpec.mode;
        const baselineText =
          inheritedSpec.mode === "aggregate" && inheritedSpec.expire_after
            ? `${modeLabel} (${inheritedSpec.expire_after})`
            : modeLabel;

        return (
          <InheritedField
            key={key}
            label={MODE_LABELS[key]}
            help={
              key === "suricata"
                ? "Controls original Suricata signatures published in .rules files. DNS and IP rules extracted from signatures are configured independently."
                : "Replace uses only the latest list. Keep adding retains omitted entries until expiry. Not stored drops this rule type."
            }
            baseline={baselineText}
            reset={
              overridden
                ? () => {
                    onClearField(`modes.${key}`);
                    onUpdateModes((prev) =>
                      storedOverride ? { ...prev, [key]: RESET_FIELD } : omitKey({ ...prev }, key),
                    );
                  }
                : undefined
            }
          >
            <div className="field">
              <Choice
                label={MODE_LABELS[key]}
                value={current.mode}
                edited={edited}
                options={MODE_OPTIONS}
                onChange={(nextMode) => {
                  onClearField(`modes.${key}`);
                  const mode = nextMode as Mode;
                  const nextEntry = { mode, expire_after: current.expire_after };
                  onUpdateModes((prev) =>
                    !storedOverride && !isModeSpecEdited(nextEntry, effSpec, false)
                      ? omitKey({ ...prev }, key)
                      : { ...prev, [key]: nextEntry },
                  );
                }}
              />
              {current.mode === "aggregate" && (
                <div className="field">
                  <SettingLabel
                    label={`Expire missing ${MODE_SHORT_LABELS[key]} rules after`}
                    htmlFor={`${idPrefix}-expire-${key}`}
                    help="Entries omitted by an applied update expire after this duration. Leave blank to keep missing entries indefinitely."
                  />
                  <input
                    id={`${idPrefix}-expire-${key}`}
                    aria-label={`Expire missing ${MODE_SHORT_LABELS[key]} rules after`}
                    value={current.expire_after}
                    placeholder="Never (1h–366d)"
                    {...editMark(edited)}
                    onChange={(e) => {
                      onClearField(`modes.${key}`);
                      const nextEntry = { mode: "aggregate" as const, expire_after: e.target.value };
                      onUpdateModes((prev) =>
                        !storedOverride && !isModeSpecEdited(nextEntry, effSpec, false)
                          ? omitKey({ ...prev }, key)
                          : { ...prev, [key]: nextEntry },
                      );
                    }}
                  />
                  <small>Use 1h to 366d, or leave blank.</small>
                </div>
              )}
              <FieldError message={fieldErrors[`modes.${key}`]} />
            </div>
          </InheritedField>
        );
      })}
    </SettingsGroup>
  );
}

/** Short enough for the closed card: "Keep all", or how many of each. */
function rulePolicySummary(actions: readonly PolicyOption[]): string {
  if (actions.length === 0) return "No active policies";
  const parts = (["keep", "drop"] as const).flatMap((action) => {
    const count = actions.filter((a) => a === action).length;
    return count > 0 ? [{ name: label(POLICY_OPTION, action), count }] : [];
  });
  const [only, other] = parts;
  if (only && !other) return `${only.name} all`;
  return parts.map(({ name, count }) => `${name} ${fmt(count)}`).join(" · ");
}

function FeedRulePolicyGroup({
  policies,
  isManual,
  layers,
  draftPolicy,
  fieldErrors,
  open,
  onClearField,
  onUpdatePolicy,
}: Readonly<{
  policies: readonly PolicyApplicability[];
  isManual: boolean;
  layers: FeedPolicyLayers;
  draftPolicy: FeedSettingsDraft["rulePolicy"];
  fieldErrors: Record<string, string>;
  open: boolean | undefined;
  onClearField: (path: string) => void;
  onUpdatePolicy: (updater: (prev: FeedSettingsDraft["rulePolicy"]) => FeedSettingsDraft["rulePolicy"]) => void;
}>) {
  if (policies.length === 0) return null;
  const actions = policies
    .filter((p) => p.applies)
    .map(({ spec }) => {
      const fallback = defaultPolicyAction(spec.key, isManual);
      const inherited = layers.inherited.rule_policy?.[spec.key] ?? fallback;
      const eff = layers.effective.rule_policy?.[spec.key] ?? inherited;
      return resolveFieldValue(draftPolicy?.[spec.key], eff, inherited);
    });

  return (
    <SettingsGroup
      title="Rule policy"
      icon={ShieldAlert}
      summary={rulePolicySummary(actions)}
      open={open}
    >
      {fieldErrors.rule_policy && (
        <Note severity="warning">
          <p>{fieldErrors.rule_policy}</p>
        </Note>
      )}
      {policies.map(({ spec, applies, reason }) => {
        const fallback = defaultPolicyAction(spec.key, isManual);
        const inherited = layers.inherited.rule_policy?.[spec.key] ?? fallback;
        const eff = layers.effective.rule_policy?.[spec.key] ?? inherited;
        const draftVal = draftPolicy?.[spec.key];
        const value = resolveFieldValue(draftVal, eff, inherited);
        const storedOverride = isStoredOverride(layers.stored, "rule_policy", spec.key);
        const edited = isFieldEdited(draftVal, storedOverride, (v) => v === eff);
        const overridden = fieldIsOverridden(draftVal, storedOverride, edited);

        if (!applies) {
          return (
            <div key={spec.key} className="field">
              <span>{spec.label}</span>
              <small>{reason ?? "Does not apply with the current rule handling settings."}</small>
            </div>
          );
        }

        return (
          <InheritedField
            key={spec.key}
            label={spec.label}
            help={spec.help}
            baseline={label(POLICY_OPTION, inherited)}
            reset={
              overridden
                ? () => {
                    onClearField(`rule_policy.${spec.key}`);
                    onUpdatePolicy((prev) =>
                      storedOverride ? { ...prev, [spec.key]: RESET_FIELD } : omitKey({ ...prev }, spec.key),
                    );
                  }
                : undefined
            }
          >
            <div className="field">
              <Choice
                label={spec.label}
                value={value}
                edited={edited}
                options={POLICY_OPTIONS}
                onChange={(nextVal) => {
                  onClearField(`rule_policy.${spec.key}`);
                  const action = nextVal as PolicyOption;
                  onUpdatePolicy((prev) =>
                    !storedOverride && action === eff
                      ? omitKey({ ...prev }, spec.key)
                      : { ...prev, [spec.key]: action },
                  );
                }}
              />
              <FieldError message={fieldErrors[`rule_policy.${spec.key}`]} />
            </div>
          </InheritedField>
        );
      })}
    </SettingsGroup>
  );
}

function FeedSettingsForm({
  feed,
  status,
  resolved,
  onReload,
}: Readonly<{
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  resolved: ResolvedView;
  onReload: ReloadEntity;
}>) {
  const idPrefix = useId();
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  const saveFeed = useSaveEntity("feeds");
  const formatsQuery = useFeedFormats();
  const providersQuery = useEntities("feed-providers", { enabled: Boolean(feed.provider) });
  const modulesQuery = useDownloadModules({ enabled: Boolean(feed.provider) });
  const liveLayers = useMemo(() => resolveFeedLayers(resolved), [resolved]);
  const [editSnapshot, setEditSnapshot] = useState<{
    base: IntentBaseline<FeedDef>;
    layers: FeedPolicyLayers;
    feed: FeedDef & { id: string };
  } | null>(null);
  const [draft, setDraft] = useState<FeedSettingsDraft>({});
  const [serverErrors, setServerErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [focusedGate, setFocusedGate] = useState<GateKey | null>(null);
  const [conflict, setConflict] = useState<IntentConflict<FeedDef> | null>(null);
  const conflictReload = useEntityConflictReload(
    onReload,
    () => {
      resetForm();
      void qc.invalidateQueries({ queryKey: qk.config("feeds") });
    },
    conflict,
  );

  const layers = editSnapshot?.layers ?? liveLayers;
  // What was read again last, also when the list of feeds couldn't be. Core leaves out what isn't set, so the feed
  // of the list, read earlier, must not show through.
  const liveFeed = useMemo(() => ({ ...liveLayers.effective, id: feed.id }), [feed.id, liveLayers]);
  const activeFeed = editSnapshot?.feed ?? liveFeed;
  const isManual = !activeFeed.provider;
  const activeFormat = draft.format ?? activeFeed.format;
  const activeFormatInfo = useMemo(
    () => formatsQuery.data?.find((f) => f.format === activeFormat),
    [formatsQuery.data, activeFormat],
  );
  const providerMod = useMemo(() => {
    if (!activeFeed.provider) return undefined;
    const prov = providersQuery.data?.find((p) => p.id === activeFeed.provider);
    if (!prov?.module) return undefined;
    return modulesQuery.data?.find((m) => m.id === prov.module);
  }, [activeFeed.provider, providersQuery.data, modulesQuery.data]);
  const allowedFormats = useMemo(() => {
    const list = activeFeed.provider ? moduleFormats(providerMod) : FEED_FORMATS;
    const withCurrent =
      activeFeed.format && !list.includes(activeFeed.format) ? [activeFeed.format, ...list] : list;
    return withCurrent.map((value) => ({ value, label: feedFormatLabel(value) }));
  }, [activeFeed.provider, activeFeed.format, providerMod]);
  const moduleFormatHint = activeFeed.provider ? formatsNote(providerMod) : null;

  const validationOptions = useMemo<FeedSettingsValidationOptions>(
    () => ({
      format: activeFormat,
      savedFormat: activeFeed.format,
      isManual,
      applicable: status?.applicable,
      formatInfo: activeFormatInfo,
    }),
    [activeFormat, activeFeed.format, isManual, status?.applicable, activeFormatInfo],
  );

  const clientErrors = useMemo(
    () => validateFeedSettings(layers, draft, validationOptions),
    [layers, draft, validationOptions],
  );
  const fieldErrors = useMemo(() => ({ ...serverErrors, ...clientErrors }), [serverErrors, clientErrors]);
  const hasClientErrors = Object.keys(clientErrors).length > 0;
  const dirty = useMemo(
    () => isFeedSettingsDirty(activeFeed, layers, draft, validationOptions),
    [activeFeed, layers, draft, validationOptions],
  );

  // What a changed setting reads again: the file the feed accepted last. An expiry reads none, and an import only its own.
  const runs = useFeedRuns(activeFeed.id, { limit: 50 });
  const parsed = [...(status?.latest_run ? [status.latest_run] : []), ...(runs.data?.items ?? [])].find(
    (r) => r.kind !== "import" && r.kind !== "expire" && r.status === "accepted" && r.parse?.rule_lines,
  )?.parse;
  const showDomainsAs = formatOptionApplies("domains_as", activeFormat, status?.applicable, activeFormatInfo, activeFeed.format);
  const showBareIps = formatOptionApplies("bare_ips", activeFormat, status?.applicable, activeFormatInfo, activeFeed.format);
  const applicableModes = useMemo(
    () => applicableModesForFeed(activeFormat, status?.applicable, activeFormatInfo, activeFeed.format),
    [activeFormat, status?.applicable, activeFormatInfo, activeFeed.format],
  );
  const policyEntries = useMemo(
    () => policyApplicabilityForFeed(activeFormat, layers, draft, validationOptions),
    [activeFormat, layers, draft, validationOptions],
  );
  // A manual list takes the rules in it as they are written. One that is set to do otherwise shows what is set.
  const shownModes = isManual
    ? applicableModes.filter((key) => fieldErrors[`modes.${key}`] || modeDiffersFromDefault(layers, key))
    : applicableModes;
  const shownPolicies = isManual
    ? policyEntries.filter(({ spec }) => fieldErrors[`rule_policy.${spec.key}`] || policyDiffersFromDefault(layers, spec.key))
    : policyEntries;
  const stoppedBy = stoppingThreshold(status?.pending_update);
  const gates = (isManual ? MANUAL_GATE_SPECS : GATE_SPECS).filter(
    ({ key }) =>
      (!isManual && OFFERED_GATES.has(key)) ||
      key === stoppedBy ||
      // A newer update may pass while somebody edits it.
      key === focusedGate ||
      draft.gates?.[key] !== undefined ||
      fieldErrors[`update_gates.${key}`] ||
      isStoredOverride(layers.stored, "update_gates", key),
  );

  const name = draft.name ?? activeFeed.name ?? "";
  const enabled = draft.enabled ?? activeFeed.enabled !== false;
  const category = draft.category ?? activeFeed.category ?? "mixed";

  const inheritedDomainsAs = layers.inherited.format_options?.domains_as ?? "exact";
  const effDomainsAs = layers.effective.format_options?.domains_as ?? inheritedDomainsAs;
  const domainsAsValue = resolveFieldValue(draft.domainsAs, effDomainsAs, inheritedDomainsAs);
  const flagOn = (key: FormatFlag) => {
    const inherited = layers.inherited.format_options?.[key] ?? false;
    return resolveFieldValue(draft.formatFlags?.[key], layers.effective.format_options?.[key] ?? inherited, inherited);
  };
  const domainsAsStored = isStoredOverride(layers.stored, "format_options", "domains_as");
  const domainsAsEdited = isFieldEdited(draft.domainsAs, domainsAsStored, (v) => v === effDomainsAs);
  const domainsAsOverridden = fieldIsOverridden(draft.domainsAs, domainsAsStored, domainsAsEdited);

  const inheritedBareIps = layers.inherited.format_options?.bare_ips ?? "keep";
  const effBareIps = layers.effective.format_options?.bare_ips ?? inheritedBareIps;
  const bareIpsValue = resolveFieldValue(draft.bareIps, effBareIps, inheritedBareIps);
  const bareIpsStored = isStoredOverride(layers.stored, "format_options", "bare_ips");
  const bareIpsEdited = isFieldEdited(draft.bareIps, bareIpsStored, (v) => v === effBareIps);
  const bareIpsOverridden = fieldIsOverridden(draft.bareIps, bareIpsStored, bareIpsEdited);

  const inheritedStrict = layers.inherited.format_options?.strict_hostnames ?? false;
  const effStrict = layers.effective.format_options?.strict_hostnames ?? inheritedStrict;
  const strictValue = resolveFieldValue(draft.strictHostnames, effStrict, inheritedStrict);
  const strictStored = isStoredOverride(layers.stored, "format_options", "strict_hostnames");
  const strictEdited = isFieldEdited(draft.strictHostnames, strictStored, (v) => v === effStrict);
  const strictOverridden = fieldIsOverridden(draft.strictHostnames, strictStored, strictEdited);

  function updateDraft(updater: (prev: FeedSettingsDraft) => FeedSettingsDraft) {
    setSaveError("");
    const next = updater(draft);
    const stillDirty = isFeedSettingsDirty(activeFeed, layers, next, validationOptions);
    // A space at the end of the name isn't saved, but another word can follow it.
    if (!stillDirty && (next.name === draft.name || next.name === activeFeed.name)) {
      setDraft({});
      setEditSnapshot(null);
      setConflict(null);
      return;
    }
    if (!editSnapshot) {
      setEditSnapshot({
        base: { stored: liveLayers.stored, revision: resolved.revision ?? null },
        layers: liveLayers,
        feed: liveFeed,
      });
    }
    setDraft(next);
  }

  function clearServerField(path: string) {
    setServerErrors((prev) => {
      const parent = path.includes(".") ? path.split(".", 1)[0] : "";
      if (!Object.hasOwn(prev, path) && (!parent || !Object.hasOwn(prev, parent))) return prev;
      let next = omitKey(prev, path);
      if (parent) next = omitKey(next, parent);
      return next;
    });
  }

  function setGateDraft(spec: GateSpec, nextVal: string) {
    clearServerField(`update_gates.${spec.key}`);
    const eff = formatGateValue(spec.kind, layers.effective.update_gates?.[spec.key]);
    const storedOverride = isStoredOverride(layers.stored, "update_gates", spec.key);
    updateDraft((d) => {
      const nextGates =
        !storedOverride && isGateValueEqual(spec.kind, nextVal, eff)
          ? omitKey({ ...d.gates }, spec.key)
          : { ...d.gates, [spec.key]: nextVal };
      return { ...d, gates: nextGates };
    });
  }

  function resetGateField(spec: GateSpec) {
    clearServerField(`update_gates.${spec.key}`);
    const storedOverride = isStoredOverride(layers.stored, "update_gates", spec.key);
    updateDraft((d) => ({
      ...d,
      gates: storedOverride ? { ...d.gates, [spec.key]: RESET_FIELD } : omitKey({ ...d.gates }, spec.key),
    }));
  }

  const gateErrorPresent = Object.keys(fieldErrors).some((k) => k === "update_gates" || k.startsWith("update_gates."));
  const modeErrorPresent = Object.keys(fieldErrors).some((k) => k.startsWith("modes."));
  const policyErrorPresent = Object.keys(fieldErrors).some((k) => k === "rule_policy" || k.startsWith("rule_policy."));

  const parseErrSummary = gateStringFor(GATE_SPEC_BY_KEY.max_parse_error_ratio, layers, draft) || "—";
  const changeRatioSummary = gateStringFor(GATE_SPEC_BY_KEY.max_change_ratio, layers, draft) || "—";
  const confirmSummary = gateStringFor(GATE_SPEC_BY_KEY.confirm_after, layers, draft) || "—";
  const thresholdSummary = isManual
    ? `Max unreadable ${parseErrSummary}%`
    : `Hold over ${changeRatioSummary}% · Confirm ${confirmSummary}`;

  function resetForm() {
    setDraft({});
    setEditSnapshot(null);
    setConflict(null);
    setServerErrors({});
    setSaveError("");
  }

  async function handleSave(reviewed: IntentConflict<FeedDef> | null) {
    if (hasClientErrors) {
      throw new Error("Fix the highlighted fields before applying changes.");
    }
    setServerErrors({});
    setSaveError("");
    const base = editSnapshot?.base ?? { stored: liveLayers.stored, revision: resolved.revision ?? null };
    const mine = applyFeedSettingsDraft(base.stored, draft, validationOptions);
    try {
      await saveFeed.mutateAsync({
        id: feed.id,
        body: mine,
        compose: () => composeFeedSettingsSave(feed.id, base, mine, reviewed),
      });
      resetForm();
      notify("Feed saved");
    } catch (e) {
      if (e instanceof IntentConflictError) {
        setConflict((prev) =>
          nextIntentConflict(prev, {
            current: e.current,
            currentStored: e.currentStored as FeedDef,
            currentRevision: e.currentRevision,
            fields: e.fields,
          }),
        );
        return;
      }
      if (isIntentChangedError(e)) {
        const latest = await fetchFeedResolved(feed.id).catch(() => null);
        setConflict((prev) =>
          resolveIntentChangedConflict({
            kind: "feed",
            base,
            mine,
            latest,
            fallbackView: resolved,
            prev,
          }),
        );
        return;
      }
      const feedback = mapWriteError(e);
      if (Object.keys(feedback.fields).length > 0) {
        setServerErrors(feedback.fields);
      }
      throw new Error(feedback.message, { cause: e });
    }
  }

  return (
    <InlineEdit
      dirty={dirty}
      error={saveError}
      submitDisabled={hasClientErrors}
      cancel={resetForm}
      saving={saveFeed.isPending || conflictReload.reloading}
      apply={() => handleSave(null)}
      footerNote={
        conflict && (
          <EntityConflictBanner
            title={conflict.count > 1 ? "Feed changed again elsewhere" : "Feed changed elsewhere"}
            message={formatConflictMessage("feed", conflict.fields, conflict.count)}
            busy={saveFeed.isPending}
            reloading={conflictReload.reloading}
            reloadError={conflictReload.reloadError}
            onReload={conflictReload.reload}
            onOverwrite={() => void handleSave(conflict).catch((err: unknown) => setSaveError(errorMessage(err)))}
          />
        )
      }
    >
      <Section title="General">
        <Field label="Name" error={fieldErrors.name}>
          <input
            value={name}
            maxLength={100}
            {...editMark(draft.name !== undefined && draft.name.trim() !== (activeFeed.name ?? "").trim())}
            onChange={(e) => {
              clearServerField("name");
              updateDraft((d) => ({ ...d, name: e.target.value }));
            }}
            onBlur={() => {
              if (!dirty) resetForm();
            }}
          />
        </Field>
        <Toggle
          label="Enabled"
          value={enabled}
          edited={draft.enabled !== undefined && draft.enabled !== (activeFeed.enabled !== false)}
          onChange={(v) => updateDraft((d) => ({ ...d, enabled: v }))}
        />
        <Field label="Category" error={fieldErrors.category} help={FIELD_HELP.category}>
          <Choice
            label="Category"
            value={category}
            edited={draft.category !== undefined && draft.category !== (activeFeed.category ?? "mixed")}
            options={CATEGORY_OPTIONS}
            onChange={(v) => {
              clearServerField("category");
              updateDraft((d) => ({ ...d, category: v as Category }));
            }}
          />
        </Field>
        <Field label="Format" error={fieldErrors.format} help={FIELD_HELP.format}>
          <Choice
            label="Format"
            value={activeFormat ?? "adblock"}
            edited={draft.format !== undefined && draft.format !== activeFeed.format}
            options={allowedFormats}
            onChange={(v) => {
              clearServerField("format");
              const nextFmt = v as FeedFormat;
              updateDraft((d) => (nextFmt === activeFeed.format ? omitKey(d, "format") : { ...d, format: nextFmt }));
            }}
          />
          {moduleFormatHint && <small>{moduleFormatHint}</small>}
          {draft.format !== undefined && draft.format !== activeFeed.format && (
            <small>Changing the format re-parses the feed&apos;s current source under the new parser.</small>
          )}
        </Field>
      </Section>

      <Section title="Format options">
        {showDomainsAs && (
          <InheritedField
            label="Domain matching"
            help="A line that is only a name matches that name alone, or that name and every subdomain beneath it. The same goes for a name with stars, such as ads*.example.com, and *.example.com then covers example.com too. Single labels and public suffixes always match only themselves. Rules such as ||example.com^ keep what they say."
            baseline={DOMAINS_AS[inheritedDomainsAs]?.label ?? inheritedDomainsAs}
            reset={
              domainsAsOverridden
                ? () => {
                    clearServerField("format_options.domains_as");
                    updateDraft((d) =>
                      domainsAsStored ? { ...d, domainsAs: RESET_FIELD } : omitKey(d, "domainsAs"),
                    );
                  }
                : undefined
            }
          >
            <div className="field">
              <Choice
                label="Domain matching"
                value={domainsAsValue}
                edited={domainsAsEdited}
                options={DOMAINS_AS_OPTIONS}
                onChange={(v) => {
                  clearServerField("format_options.domains_as");
                  const nextVal = v as DomainsAs;
                  updateDraft((d) =>
                    !domainsAsStored && nextVal === effDomainsAs
                      ? omitKey(d, "domainsAs")
                      : { ...d, domainsAs: nextVal },
                  );
                }}
              />
              <FieldError message={fieldErrors["format_options.domains_as"]} />
            </div>
          </InheritedField>
        )}
        {showBareIps && (
          <InheritedField
            label="Lines with only an address"
            help="A line that is only an IP address or a CIDR block blocks exactly those addresses, or is ignored. Rules such as ||192.0.2.1^ and hosts lines are not affected."
            baseline={BARE_IPS[inheritedBareIps]?.label ?? inheritedBareIps}
            reset={
              bareIpsOverridden
                ? () => {
                    clearServerField("format_options.bare_ips");
                    updateDraft((d) => (bareIpsStored ? { ...d, bareIps: RESET_FIELD } : omitKey(d, "bareIps")));
                  }
                : undefined
            }
          >
            <div className="field">
              <Choice
                label="Lines with only an address"
                value={bareIpsValue}
                edited={bareIpsEdited}
                options={BARE_IPS_OPTIONS}
                onChange={(v) => {
                  clearServerField("format_options.bare_ips");
                  const nextVal = v as BareIps;
                  updateDraft((d) =>
                    !bareIpsStored && nextVal === effBareIps ? omitKey(d, "bareIps") : { ...d, bareIps: nextVal },
                  );
                }}
              />
              <FieldError message={fieldErrors["format_options.bare_ips"]} />
            </div>
          </InheritedField>
        )}
        {FORMAT_FLAGS.filter(({ key }) =>
          formatOptionApplies(key, activeFormat, status?.applicable, activeFormatInfo, activeFeed.format),
        ).map(({ key, label, help }) => {
          const path = `format_options.${key}`;
          const inherited = layers.inherited.format_options?.[key] ?? false;
          const eff = layers.effective.format_options?.[key] ?? inherited;
          const stored = isStoredOverride(layers.stored, "format_options", key);
          const fieldDraft = draft.formatFlags?.[key];
          const edited = isFieldEdited(fieldDraft, stored, (v) => v === eff);
          const setFlag = (next: FieldDraft<boolean> | undefined) => {
            clearServerField(path);
            updateDraft((d) => {
              const flags = next === undefined ? omitKey({ ...d.formatFlags }, key) : { ...d.formatFlags, [key]: next };
              return Object.keys(flags).length > 0 ? { ...d, formatFlags: flags } : omitKey(d, "formatFlags");
            });
          };
          const reach = key === "literal_punycode" ? null : allRulesText(parsed?.all_rules, key, { all_as_dns: flagOn("all_as_dns"), important_all_as_dns: flagOn("important_all_as_dns") });
          const skipped = key === "literal_punycode" ? (parsed?.warnings?.InvalidPunycode ?? 0) : 0;
          return (
            <InheritedField
              key={key}
              label={label}
              help={help}
              baseline={inherited ? "On" : "Off"}
              reset={fieldIsOverridden(fieldDraft, stored, edited) ? () => setFlag(stored ? RESET_FIELD : undefined) : undefined}
            >
              <Toggle
                label={label}
                value={resolveFieldValue(fieldDraft, eff, inherited)}
                edited={edited}
                onChange={(v) => setFlag(!stored && v === eff ? undefined : v)}
              />
              {reach && (
                <p className="muted">
                  In the last update: {reach}. Each covers the name, everything below it and names whose CNAME leads there.
                </p>
              )}
              {skipped > 0 && <p className="muted">The last update skipped {fmt(skipped)} such names. They are not blocked.</p>}
              <FieldError message={fieldErrors[path]} />
            </InheritedField>
          );
        })}
        <InheritedField
          label="Strict hostnames"
          help="Require valid IDNA2008 hostname literals when parsing entries from this feed."
          baseline={inheritedStrict ? "On" : "Off"}
          reset={
            strictOverridden
              ? () => {
                  clearServerField("format_options.strict_hostnames");
                  updateDraft((d) =>
                    strictStored ? { ...d, strictHostnames: RESET_FIELD } : omitKey(d, "strictHostnames"),
                  );
                }
              : undefined
          }
        >
          <Toggle
            inline
            label="Strict hostnames"
            value={strictValue}
            edited={strictEdited}
            onChange={(v) => {
              clearServerField("format_options.strict_hostnames");
              updateDraft((d) =>
                !strictStored && v === effStrict ? omitKey(d, "strictHostnames") : { ...d, strictHostnames: v },
              );
            }}
          />
        </InheritedField>
      </Section>

      <FeedRulePolicyGroup
        policies={shownPolicies}
        isManual={isManual}
        layers={layers}
        draftPolicy={draft.rulePolicy}
        fieldErrors={fieldErrors}
        open={policyErrorPresent ? true : undefined}
        onClearField={clearServerField}
        onUpdatePolicy={(updater) => updateDraft((d) => ({ ...d, rulePolicy: updater(d.rulePolicy) }))}
      />

      {/* The status says which threshold stopped the newest update. */}
      {!status && <span hidden data-settings-loading="true" />}
      {gates.length > 0 && (
        <SettingsGroup
          title="Update thresholds"
          icon={ShieldCheck}
          summary={thresholdSummary}
          open={gateErrorPresent ? true : undefined}
        >
          {fieldErrors.update_gates && (
            <Note severity="warning">
              <p>{fieldErrors.update_gates}</p>
            </Note>
          )}
          {isManual && (
            <Note>
              <p>
                Manual feeds check unreadable lines on save. Download change, confirmation delay, drop, and
                entry-count limits apply only to provider feeds.
              </p>
            </Note>
          )}
          {gates.map((spec) => (
            <GateInputField
              key={spec.key}
              id={`${idPrefix}-${spec.key}`}
              spec={spec}
              layers={layers}
              draftValue={draft.gates?.[spec.key]}
              error={fieldErrors[`update_gates.${spec.key}`]}
              onChange={(v) => setGateDraft(spec, v)}
              onReset={() => resetGateField(spec)}
              onFocusChange={(focused) => setFocusedGate(focused ? spec.key : null)}
            />
          ))}
        </SettingsGroup>
      )}

      <FeedModesGroup
        idPrefix={idPrefix}
        applicableModes={shownModes}
        layers={layers}
        draftModes={draft.modes}
        fieldErrors={fieldErrors}
        open={modeErrorPresent ? true : undefined}
        onClearField={clearServerField}
        onUpdateModes={(updater) => updateDraft((d) => ({ ...d, modes: updater(d.modes) }))}
      />
    </InlineEdit>
  );
}

function unavailableFeedDelete(reason: string) {
  return (
    <div className="delete-row">
      <UnavailableAction reason={reason}>Delete feed</UnavailableAction>
    </div>
  );
}

function FeedDeleteSection({
  feed,
  active,
  go,
}: Readonly<{
  feed: FeedDef & { id: string };
  active: boolean;
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const deleteFeed = useDeleteEntity("feeds");
  const refsQuery = useReferences("feed", active ? feed.id : undefined);
  const profilesQuery = useEntities("profiles", { enabled: active });

  if (feed.system) return unavailableFeedDelete("Built-in system feeds cannot be deleted.");

  const affectedBundles = (refsQuery.data?.used_by ?? []).filter((u) => u.kind === "bundle");
  const affectedProfiles = profilesWithBundles(profilesQuery.data ?? [], affectedBundles);
  const refsPending = refsQuery.isPending;

  async function handleDelete() {
    try {
      await deleteFeed.mutateAsync(feed.id);
      const parts: string[] = [`Deleted ${feed.name || feed.id}`];
      if (affectedBundles.length > 0) {
        parts.push(
          `removed from ${fmt(affectedBundles.length)} ${affectedBundles.length === 1 ? "bundle" : "bundles"}`,
        );
      }
      if (!profilesQuery.isError && affectedProfiles.length > 0) {
        parts.push(
          `${fmt(affectedProfiles.length)} ${affectedProfiles.length === 1 ? "profile" : "profiles"} affected`,
        );
      }
      if (feed.provider) {
        parts.push("file excluded from provider");
      }
      notify(parts.join("; "));
      go.list();
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  if (refsQuery.isError) {
    return (
      <>
        <ReadErrorNote
          title="Could not check affected bundles"
          error={refsQuery.error}
          onRetry={() => void refsQuery.refetch()}
        />
        {unavailableFeedDelete("Could not check references. Retry loading references before deleting.")}
      </>
    );
  }

  if (refsPending) return unavailableFeedDelete("Checking affected bundles…");

  const bundleNames = affectedBundles.map((b) => escapeControl(b.name || b.id)).join(", ");
  const bundleNoun = affectedBundles.length === 1 ? "bundle" : "bundles";
  const profileNoun = affectedProfiles.length === 1 ? "profile" : "profiles";
  let profileSuffix = "";
  if (profilesQuery.isError) profileSuffix = " Could not check affected profiles.";
  else if (profilesQuery.data) profileSuffix = ` Affects ${fmt(affectedProfiles.length)} ${profileNoun}.`;

  return (
    <div className="delete-row">
      <Action
        label="Delete feed"
        title="Delete this feed?"
        submit="Delete feed"
        danger
        deletesRecord
        apply={handleDelete}
      >
        <p>Delete {escapeControl(feed.name || feed.id)}.</p>
        {feed.provider && (
          <p>
            This provider feed&apos;s file{" "}
            {feed.file ? <code>{escapeControl(feed.file)}</code> : "entry"} will be added to the provider&apos;s exclude
            list so future checks do not re-add it automatically.
          </p>
        )}
        {affectedBundles.length > 0 ? (
          <p>
            It will be removed from {fmt(affectedBundles.length)} {bundleNoun}: {bundleNames}.{profileSuffix}
          </p>
        ) : (
          <p>Not used by any bundle.</p>
        )}
      </Action>
    </div>
  );
}

export function FeedSettingsTab({
  feed,
  status,
  active,
  go,
}: Readonly<{
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  active: boolean;
  go: Go;
}>) {
  const resolvedQuery = useFeedResolved(feed.id, active);

  return (
    <>
      {resolvedQuery.isPending && (
        <LoadingCards
          cards={[
            ["General", 4],
            ["Format options", 5],
            ...(feed.provider ? ([["Rule policy", 0], ["Update thresholds", 0], ["Rule handling", 0]] as const) : []),
          ]}
        >
          Loading feed settings…
        </LoadingCards>
      )}
      {resolvedQuery.error && (
        <ReadErrorNote
          title="Could not load feed settings"
          error={resolvedQuery.error}
          inCard={!resolvedQuery.data}
          onRetry={() => void resolvedQuery.refetch()}
        />
      )}
      {resolvedQuery.data && (
        <FeedSettingsForm
          feed={feed}
          status={status}
          resolved={resolvedQuery.data}
          onReload={resolvedQuery.refetch}
        />
      )}
      <FeedDeleteSection feed={feed} active={active} go={go} />
    </>
  );
}
