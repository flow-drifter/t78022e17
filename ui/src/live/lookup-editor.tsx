import { useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ChevronDown, Database, ListChecks, Plus, Timer, X } from "lucide-react";
import { useSecrets } from "@/api/queries/core";
import type {
  BundleDef,
  EdgeView,
  LookupModuleInfo,
  LookupProviderDef,
  ProxyDef,
  ResolvedView,
  SecretView,
  TrustStoreDef,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import { sameJson } from "@/features/lists/inherit";
import { scopeRefusal } from "@/features/lookup-providers/policy";
import { moved } from "@/features/profiles/model";
import { formatExactDuration, parseCoreDuration } from "@/lib/duration";
import { applyPluginEdits, knownEdits, pluginConfigErrors, untouchedSwitches } from "@/lib/plugin-config";
import { hasOwnLookupForm, moduleChoices } from "@/lib/plugins";
import { matchesPattern } from "@/lib/schema";
import { LOOKUP_FAIL_MODE, options } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { PluginSettings, WaitingSettings, type PluginDraft } from "../../console/plugin-form";
import {
  Choice,
  ClearErrorContext,
  HeaderLink,
  InheritedField,
  MultiChoice,
  Note,
  Section,
  SettingInput,
  SettingsGroup,
  Toggle,
  editMark,
  type Dependency,
} from "../../console/primitives";
import { countLabel, type LinkProps } from "../../console/routes";
import { Schedule } from "../../console/schedule";
import {
  PLAIN_DNS_LOOKUP_WARNING,
  classifyLiveDnsGroups,
  encryptedGroupUnavailableReason,
  isPlainDnsGroup,
  lookupGroupUnavailableReason,
  proxyReachabilityProblem,
} from "./dns-groups";
import { pluginSecretPicker } from "./credential-select";
import { FIELD_HELP } from "./field-help";
import { Field } from "./field";
import { FieldError } from "./field-error";
import { Loading } from "./loading";
import { BundleChoice } from "./profile-policy";
import { asRecord, asString, generateRuleUuidHex, omitKey, parsePresetRef, type PresetRef } from "./helpers";
import { NestedCreateDialog } from "./nested-create";
import { OrderedRow, useOrderedRows, type KeepFocus } from "./ordered-row";
import { buildStoreOptions, isSelectableSecret, secretDisplayName } from "./references";
import type { WriteFeedback } from "./write-feedback";

export type LookupPresetInfo = LookupModuleInfo["presets"][number];

/**
 * Sparse editable intent for a lookup provider matching Core's `View.stored` contract:
 * only fields explicitly stored or edited by the user live in `stored`; everything omitted
 * inherits from Core's preset and code defaults, and unmodeled stored fields (limits, breaker,
 * recheck, after_answer_max_attempts, cache.max_mib, explicit DNS server lists) pass through
 * verbatim.
 */
export interface SelfTestDraft {
  enabled: boolean;
  name: string;
  expect: string;
  cron: string;
}

export interface LookupIntentDraft {
  name: string;
  /** `dns`, `http_json` or the module of a plugin. */
  module: string;
  preset: PresetRef | null;
  trustStore: string | null | undefined;
  stored: Record<string, unknown>;
  clearCachedOnSave: boolean;
  rulesDraft?: DnsRuleDraft[];
  headersDraft?: HeaderDraft[];
  selfTestDraft?: SelfTestDraft;
  /** The edited settings of a plugin's module. */
  pluginDraft?: PluginDraft;
}

export interface DnsRuleDraft {
  id: string;
  verdict: "block" | "clean" | "unknown";
  reason: string;
  rcode: string[];
  /** Codes as text, or only `NO_EDE`. */
  ede: string[];
  ede_text: string;
  answers_in: string;
  cname_suffix: string;
  soa: "" | "true" | "false";
}

export interface HeaderDraft {
  id: string;
  key: string;
  value: string;
}

export interface LookupPresetParamOption {
  value: string;
  label: string;
}

export interface LookupPresetParamSpec {
  key: string;
  label: string;
  description?: string;
  required: boolean;
  defaultValue?: string;
  options?: LookupPresetParamOption[];
  pattern?: string;
}

export interface LookupPresetSchemaInfo {
  specs: LookupPresetParamSpec[];
  deniesUnknown: boolean;
  knownKeys: Set<string>;
}

export interface LookupChoiceQueryState {
  isPending?: boolean;
  isError?: boolean;
  error?: string;
  onRetry?: () => void;
}

const MANAGED_KEYS = new Set([
  "id",
  "name",
  "module",
  "preset",
  "trust_store",
  "cache_generation",
  "last_self_test",
]);

const RESERVED_HTTP_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "upgrade",
  "te",
]);

const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const NO_EDE = "none";
/** Core's own default. */
const DEFAULT_QTYPES = ["A", "AAAA", "HTTPS", "CNAME"];
const QTYPE_OPTIONS = [...DEFAULT_QTYPES, "SVCB", "MX", "TXT", "NS", "PTR", "SRV", "SOA", "CAA", "NAPTR", "DS", "DNSKEY", "TLSA", "SSHFP", "ANY"].map(plainOption);
const RCODE_OPTIONS = ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED"].map(plainOption);
/** The codes of the EDE registry that can tell a refusal or a failure, with the common ones first. */
const EDE_OPTIONS = [
  { value: NO_EDE, label: "No code in the answer" },
  ...(
    [
      [15, "Blocked"],
      [16, "Censored"],
      [17, "Filtered"],
      [18, "Prohibited"],
      [35, "Blocked by upstream DNS server"],
      [4, "Forged answer"],
      [0, "Other error"],
      [3, "Stale answer"],
      [6, "DNSSEC bogus"],
      [7, "Signature expired"],
      [9, "DNSKEY missing"],
      [10, "RRSIGs missing"],
      [13, "Cached error"],
      [14, "Not ready"],
      [19, "Stale NXDOMAIN answer"],
      [20, "Not authoritative"],
      [21, "Not supported"],
      [22, "No reachable authority"],
      [23, "Network error"],
      [28, "Unable to conform to policy"],
      [29, "Synthesized"],
      [31, "Rate limited"],
    ] as const
  ).map(([code, name]) => ({ value: String(code), label: `${code} ${name}` })),
];
const MAX_HTTP_HEADERS = 32;
const BEFORE_TIMEOUT_MIN = 1;
const BEFORE_TIMEOUT_MAX = 10_000;
const AFTER_TIMEOUT_MIN = 1;
const AFTER_TIMEOUT_MAX = 120_000;
const CACHE_TTL_MIN = 0;
const CACHE_TTL_MAX = 2_592_000;

const CACHE_TTL_FIELDS: ReadonlyArray<{ key: string; label: string; fallback: number }> = [
  { key: "block_ttl_s", label: "Block verdict lifetime", fallback: 86_400 },
  { key: "clean_ttl_s", label: "Clean verdict lifetime", fallback: 21_600 },
  { key: "unknown_ttl_s", label: "Unknown verdict lifetime", fallback: 60 },
  { key: "error_ttl_s", label: "Error cache lifetime", fallback: 30 },
];

function plainOption(value: string) {
  return { value, label: value };
}

function stripManagedKeys(raw: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(raw).filter(([k]) => !MANAGED_KEYS.has(k)));
}

export function getNested(root: Record<string, unknown>, path: readonly string[]): unknown {
  let cur: unknown = root;
  for (const key of path) {
    if (cur === null || typeof cur !== "object" || Array.isArray(cur)) return undefined;
    const rec = cur as Record<string, unknown>;
    if (!Object.hasOwn(rec, key)) return undefined;
    cur = rec[key];
  }
  return cur;
}

export function hasNested(root: Record<string, unknown>, path: readonly string[]): boolean {
  let cur: unknown = root;
  for (const key of path) {
    if (cur === null || typeof cur !== "object" || Array.isArray(cur)) return false;
    const rec = cur as Record<string, unknown>;
    if (!Object.hasOwn(rec, key)) return false;
    cur = rec[key];
  }
  return true;
}

export function setNested(
  root: Record<string, unknown>,
  path: readonly string[],
  value: unknown,
): Record<string, unknown> {
  const [head, ...rest] = path;
  if (!head) return root;
  if (rest.length === 0) return { ...root, [head]: value };
  const child = asRecord(root[head]);
  return { ...root, [head]: setNested(child, rest, value) };
}

export function deleteNested(
  root: Record<string, unknown>,
  path: readonly string[],
): Record<string, unknown> {
  const [head, ...rest] = path;
  if (!head || !Object.hasOwn(root, head)) return root;
  if (rest.length === 0) return omitKey(root, head);
  const child = asRecord(root[head]);
  const nextChild = deleteNested(child, rest);
  if (Object.keys(nextChild).length === 0) return omitKey(root, head);
  return { ...root, [head]: nextChild };
}

function resolveJsonPointer(root: Record<string, unknown>, ref: string): Record<string, unknown> | null {
  if (!ref.startsWith("#/")) return null;
  const parts = ref
    .slice(2)
    .split("/")
    .map((p) => p.replaceAll("~1", "/").replaceAll("~0", "~"));
  let cur: unknown = root;
  for (const part of parts) {
    if (cur === null || typeof cur !== "object" || Array.isArray(cur)) return null;
    const rec = cur as Record<string, unknown>;
    if (!Object.hasOwn(rec, part)) return null;
    cur = rec[part];
  }
  return cur !== null && typeof cur === "object" && !Array.isArray(cur) ? (cur as Record<string, unknown>) : null;
}

function derefSchemaNode(root: Record<string, unknown>, raw: unknown): Record<string, unknown> {
  let node = asRecord(raw);
  const seen = new Set<string>();
  for (let depth = 0; depth < 8; depth += 1) {
    const ref = asString(node.$ref);
    if (!ref || seen.has(ref)) break;
    seen.add(ref);
    const target = resolveJsonPointer(root, ref);
    if (!target) break;
    node = { ...target, ...omitKey(node, "$ref") };
  }
  const branches = Array.isArray(node.anyOf) ? node.anyOf : null;
  if (branches) {
    const nonNull = branches
      .map((item) => derefSchemaNode(root, item))
      .filter((item) => item.type !== "null");
    if (nonNull.length === 1 && nonNull[0]) {
      return { ...nonNull[0], ...omitKey(node, "anyOf") };
    }
  }
  return node;
}

function presetParamLabel(key: string, node: Record<string, unknown>): string {
  const title = asString(node.title);
  if (title) return title;
  if (key === "self_test") return "Self-test domain";
  const words = key.replaceAll("_", " ").trim();
  return words ? words.slice(0, 1).toUpperCase() + words.slice(1) : key;
}

function extractSchemaOptions(root: Record<string, unknown>, node: Record<string, unknown>): LookupPresetParamOption[] | undefined {
  if (Array.isArray(node.enum)) {
    const opts = node.enum
      .filter((v): v is string => typeof v === "string")
      .map((value) => ({ value, label: value }));
    if (opts.length > 0) return opts;
  }
  if (Array.isArray(node.oneOf)) {
    const opts: LookupPresetParamOption[] = [];
    for (const item of node.oneOf) {
      const resolved = derefSchemaNode(root, item);
      if (typeof resolved.const === "string") {
        const desc = asString(resolved.title) || asString(resolved.description);
        opts.push({
          value: resolved.const,
          label: desc ? `${resolved.const} — ${desc}` : resolved.const,
        });
      }
    }
    if (opts.length > 0) return opts;
  }
  return undefined;
}

export function extractLookupPresetSchema(paramsSchema: unknown): LookupPresetSchemaInfo {
  const root = asRecord(paramsSchema);
  const top = derefSchemaNode(root, root);
  const props = asRecord(top.properties);
  const reqSet = new Set(
    Array.isArray(top.required) ? top.required.filter((k): k is string => typeof k === "string") : [],
  );
  const specs: LookupPresetParamSpec[] = [];
  const knownKeys = new Set<string>();

  for (const [key, rawProp] of Object.entries(props)) {
    knownKeys.add(key);
    const prop = derefSchemaNode(root, rawProp);
    const defaultValue = typeof prop.default === "string" ? prop.default : undefined;
    const description = asString(prop.description) || undefined;
    const pattern = asString(prop.pattern) || undefined;
    const options = extractSchemaOptions(root, prop);
    specs.push({
      key,
      label: presetParamLabel(key, prop),
      description,
      required: reqSet.has(key),
      defaultValue,
      options,
      pattern,
    });
  }

  return {
    specs,
    deniesUnknown: top.additionalProperties === false,
    knownKeys,
  };
}

export function defaultLookupPresetParams(preset: LookupPresetInfo | undefined): Record<string, unknown> {
  if (!preset) return {};
  const { specs } = extractLookupPresetSchema(preset.params_schema);
  const params: Record<string, unknown> = {};
  for (const spec of specs) {
    if (spec.defaultValue !== undefined) {
      params[spec.key] = spec.defaultValue;
    }
  }
  return params;
}

export function lookupIntentFromResolved(
  provider: LookupProviderDef,
  resolved: ResolvedView,
): LookupIntentDraft {
  const rawStored = asRecord(resolved.stored);
  const now = (key: "name" | "module") => (typeof rawStored[key] === "string" ? rawStored[key] : provider[key]);
  let trustStore: string | null | undefined;
  if (Object.hasOwn(rawStored, "trust_store")) {
    trustStore = typeof rawStored.trust_store === "string" ? rawStored.trust_store : null;
  }
  return {
    name: now("name") || provider.id || "",
    module: now("module") ?? "",
    preset: parsePresetRef(rawStored.preset),
    trustStore,
    stored: stripManagedKeys(rawStored),
    clearCachedOnSave: false,
  };
}

export function resetIntentPath(draft: LookupIntentDraft, path: readonly string[]): LookupIntentDraft {
  const joined = path.join(".");
  return {
    ...draft,
    stored: deleteNested(draft.stored, path),
    rulesDraft: joined === "config.rules" ? undefined : draft.rulesDraft,
    headersDraft: joined === "config.headers" ? undefined : draft.headersDraft,
    selfTestDraft: joined === "config.self_test" ? undefined : draft.selfTestDraft,
  };
}

export function emptyLookupIntent(module = "dns"): LookupIntentDraft {
  if (module === "http_json") {
    return {
      name: "",
      module: "http_json",
      preset: null,
      trustStore: undefined,
      stored: {
        config: {
          method: "GET",
          url: "",
          headers: {},
          verdict: { path: "$.risk_score", block_if: ">= 7.0", clean_if: "< 4.0" },
        },
      },
      clearCachedOnSave: false,
    };
  }
  if (module !== "dns") {
    return { name: "", module, preset: null, trustStore: undefined, stored: { config: {} }, clearCachedOnSave: false };
  }
  return {
    name: "",
    module: "dns",
    preset: null,
    trustStore: undefined,
    stored: {
      config: {
        rules: [
          {
            id: generateRuleUuidHex(),
            verdict: "block",
            when: { rcode: ["NXDOMAIN"] },
          },
        ],
      },
    },
    clearCachedOnSave: false,
  };
}

function headerDraftsFromRaw(raw: unknown): HeaderDraft[] {
  const rec = asRecord(raw);
  return Object.entries(rec).map(([key, value], idx) => ({
    id: `stored-${idx}-${key}`,
    key,
    value: typeof value === "string" ? value : "",
  }));
}

function serializeHeaders(headers: HeaderDraft[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of headers) {
    const trimmedKey = h.key.trim();
    if (!trimmedKey && !h.value.trim()) continue;
    if (trimmedKey) out[trimmedKey] = h.value;
  }
  return out;
}

function normalizePresetForPayload(preset: PresetRef | null): PresetRef | null {
  if (!preset) return null;
  const params: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(preset.params)) {
    if (typeof value === "string") {
      const trimmed = value.trim();
      if (!trimmed) continue;
      params[key] = trimmed;
    } else if (value !== undefined) {
      params[key] = value;
    }
  }
  return { id: preset.id, params };
}

function cleanHttpVerdictNulls(stored: Record<string, unknown>): Record<string, unknown> {
  let next = stored;
  if (getNested(next, ["config", "verdict", "block_if"]) === null) {
    next = deleteNested(next, ["config", "verdict", "block_if"]);
  }
  if (getNested(next, ["config", "verdict", "clean_if"]) === null) {
    next = deleteNested(next, ["config", "verdict", "clean_if"]);
  }
  return next;
}

/** `draft` with only the edits of settings that the plugin has now. Without its schema nobody knows which. */
export const withKnownEdits = (draft: LookupIntentDraft, schema: unknown): LookupIntentDraft =>
  draft.pluginDraft && schema !== undefined ? { ...draft, pluginDraft: { ...draft.pluginDraft, edits: knownEdits(schema, draft.pluginDraft.edits) } } : draft;

/** `draft` of a new provider with the switches of its plugin that need a value and that nobody touched, as they are `shown`. */
export function withUntouchedSwitches(draft: LookupIntentDraft, schema: unknown, shown: Record<string, unknown>): LookupIntentDraft {
  if (hasOwnLookupForm(draft.module)) return draft;
  const switches = Object.keys(untouchedSwitches(schema, draft.pluginDraft?.edits ?? {}));
  const config = { ...asRecord(draft.stored.config), ...Object.fromEntries(switches.map((key) => [key, shown[key] === true])) };
  return { ...draft, stored: { ...draft.stored, config } };
}

export function buildLookupPayload(id: string, draft: LookupIntentDraft): LookupProviderDef {
  let { stored } = draft;
  if (draft.module === "http_json") {
    stored = cleanHttpVerdictNulls(stored);
  }
  if (draft.rulesDraft !== undefined) {
    stored = setNested(stored, ["config", "rules"], serializeDnsRules(draft.rulesDraft));
  }
  if (draft.headersDraft !== undefined) {
    stored = setNested(stored, ["config", "headers"], serializeHeaders(draft.headersDraft));
  }
  if (draft.selfTestDraft !== undefined) {
    if (draft.selfTestDraft.enabled) {
      stored = setNested(stored, ["config", "self_test"], {
        name: draft.selfTestDraft.name.trim(),
        expect: draft.selfTestDraft.expect,
        cron: draft.selfTestDraft.cron.trim() || "0 */6 * * *",
      });
    } else if (draft.preset) {
      stored = setNested(stored, ["config", "self_test"], null);
    } else {
      stored = deleteNested(stored, ["config", "self_test"]);
    }
  }
  if (draft.pluginDraft !== undefined) {
    const { edits, reset } = draft.pluginDraft;
    const kept = Object.entries(asRecord(stored.config)).filter(([key]) => !reset.includes(key));
    // A save refuses the wrong ones (validateLookupDraft). The view of a draft goes without them.
    const valid = Object.fromEntries(Object.entries(edits).filter(([, edit]) => !edit.error));
    stored = { ...stored, config: applyPluginEdits(Object.fromEntries(kept), valid) };
  }
  const body: Record<string, unknown> = {
    ...stored,
    id,
    name: draft.name.trim(),
    module: draft.module,
    preset: normalizePresetForPayload(draft.preset),
  };
  if (draft.module !== "dns" && draft.trustStore !== undefined) {
    body.trust_store = draft.trustStore || null;
  }
  return body;
}

function csvFromUnknown(v: unknown): string {
  if (!Array.isArray(v)) return "";
  return v.map(String).join(", ");
}

function parseCsv(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export interface LookupValidationResult {
  message: string;
  fields: Record<string, string>;
}

export interface ValidateLookupOptions {
  effective?: Record<string, unknown>;
  presets?: readonly LookupPresetInfo[];
  groups?: readonly UpstreamGroupDef[];
  upstreams?: readonly UpstreamDef[];
  proxies?: readonly ProxyDef[];
  edges?: readonly EdgeView[];
  requireEdges?: boolean;
  groupsError?: boolean;
  proxiesError?: boolean;
  /** The description of a plugin's settings. */
  schema?: unknown;
  isNew?: boolean;
}

function displayBadToken(token: string): string {
  const clean = escapeControl(token);
  return clean.length > 32 ? `${clean.slice(0, 32)}…` : clean;
}

function addFieldError(fields: Record<string, string>, key: string, message: string) {
  if (!fields[key]) fields[key] = message;
  else if (!fields[key].includes(message)) fields[key] = `${fields[key]} ${message}`;
}

function validateIntegerBound(
  raw: unknown,
  min: number,
  max: number,
  label: string,
): string | null {
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < min || raw > max) {
    return `${label} must be a whole number between ${min} and ${max}.`;
  }
  return null;
}

function validatePresetParams(
  preset: PresetRef,
  presets: readonly LookupPresetInfo[] | undefined,
  fields: Record<string, string>,
  summaries: string[],
) {
  if (!presets || presets.length === 0) return;
  const info = presets.find((p) => p.id === preset.id);
  if (!info?.params_schema) return;
  const schema = extractLookupPresetSchema(info.params_schema);
  const unknownKeys = Object.keys(preset.params).filter((k) => !schema.knownKeys.has(k));
  if (schema.deniesUnknown && unknownKeys.length > 0) {
    const msg = `Preset “${escapeControl(info.title)}” does not accept parameter(s): ${unknownKeys.map(escapeControl).join(", ")}.`;
    addFieldError(fields, "preset", msg);
    summaries.push(msg);
  }
  for (const spec of schema.specs) {
    const val = asString(preset.params[spec.key]).trim();
    if (spec.required && !val) {
      const msg = `${spec.label} is required for this preset.`;
      addFieldError(fields, `preset.params.${spec.key}`, msg);
      summaries.push(msg);
    } else if (val && spec.pattern && !matchesPattern(spec.pattern, val)) {
      const msg = `${spec.label} does not match the required format.`;
      addFieldError(fields, `preset.params.${spec.key}`, msg);
      summaries.push(msg);
    }
  }
}

function validateHttpHeaderRows(
  headers: readonly HeaderDraft[],
  fields: Record<string, string>,
  summaries: string[],
) {
  const seen = new Map<string, number>();
  let activeCount = 0;

  headers.forEach((row, index) => {
    const key = row.key.trim();
    const hasValue = row.value.trim().length > 0;
    if (!key && !hasValue) return;
    activeCount += 1;

    if (!key) {
      const msg = `Header ${index + 1}: enter a header name or remove this row.`;
      addFieldError(fields, `config.headers.${index}`, msg);
      summaries.push(msg);
      return;
    }
    if (!HEADER_NAME_RE.test(key)) {
      const msg = `Header ${index + 1}: “${displayBadToken(key)}” is not a valid HTTP header name.`;
      addFieldError(fields, `config.headers.${index}`, msg);
      summaries.push(msg);
      return;
    }
    const lower = key.toLowerCase();
    if (RESERVED_HTTP_HEADERS.has(lower)) {
      const msg = `Header ${index + 1}: “${displayBadToken(key)}” is set by Picket and cannot be configured.`;
      addFieldError(fields, `config.headers.${index}`, msg);
      summaries.push(msg);
      return;
    }
    const prior = seen.get(lower);
    if (prior !== undefined) {
      const msg = `Duplicate header “${displayBadToken(key)}” (HTTP header names are case-insensitive). Remove or rename one row.`;
      addFieldError(fields, `config.headers.${prior}`, msg);
      addFieldError(fields, `config.headers.${index}`, msg);
      addFieldError(fields, "config.headers", msg);
      summaries.push(msg);
      return;
    }
    seen.set(lower, index);
  });

  if (activeCount > MAX_HTTP_HEADERS) {
    const msg = `At most ${MAX_HTTP_HEADERS} HTTP headers can be configured.`;
    addFieldError(fields, "config.headers", msg);
    summaries.push(msg);
  }
}

function validateDnsServersGroup(
  draft: LookupIntentDraft,
  effective: Record<string, unknown>,
  options: ValidateLookupOptions,
  fields: Record<string, string>,
  summaries: string[],
) {
  const serversRaw = readEffectiveValue(draft.stored, effective, ["config", "servers"]);
  const hasExplicitList = Array.isArray(serversRaw) && serversRaw.length > 0;
  const groupId = hasExplicitList
    ? ""
    : asString(asRecord(serversRaw).group) || asString(readEffectiveValue(draft.stored, effective, ["config", "group"]));
  if (!groupId && !hasExplicitList) {
    const msg = "Choose an upstream group for this DNS lookup provider.";
    addFieldError(fields, "config.servers.group", msg);
    summaries.push(msg);
    return;
  }
  if (!groupId || options.groupsError || options.groups === undefined) return;
  const group = options.groups.find((g) => g.id === groupId);
  if (!group) {
    const msg = `Upstream group “${escapeControl(groupId)}” does not exist.`;
    addFieldError(fields, "config.servers.group", msg);
    summaries.push(msg);
    return;
  }
  if (options.proxiesError || options.upstreams === undefined || options.proxies === undefined) return;
  const reachReq = { core: true, edges: options.requireEdges ? (options.edges ?? []) : [] };
  const problem = lookupGroupUnavailableReason(group, options.upstreams, options.proxies, reachReq);
  if (problem) {
    const msg = `${problem}. Choose a valid upstream group for this lookup provider.`;
    addFieldError(fields, "config.servers.group", msg);
    summaries.push(msg);
  }
}

function validateDnsDraft(
  draft: LookupIntentDraft,
  effective: Record<string, unknown>,
  options: ValidateLookupOptions,
  fields: Record<string, string>,
  summaries: string[],
) {
  if (draft.preset) {
    validatePresetParams(draft.preset, options.presets, fields, summaries);
  }
  validateDnsServersGroup(draft, effective, options, fields, summaries);
}

function validateHttpRoute(
  draft: LookupIntentDraft,
  effective: Record<string, unknown>,
  options: ValidateLookupOptions,
  fields: Record<string, string>,
  summaries: string[],
) {
  const reachReq = { core: true, edges: options.requireEdges ? (options.edges ?? []) : [] };
  const proxy = asString(readEffectiveValue(draft.stored, effective, ["proxy"]));
  if (proxy) {
    if (options.proxiesError || options.proxies === undefined) return;
    const proxyErr = proxyReachabilityProblem(proxy, options.proxies, reachReq);
    if (proxyErr) {
      const msg = `${proxyErr}. Choose or configure a proxy reachable from the required senders.`;
      addFieldError(fields, "proxy", msg);
      summaries.push(msg);
    }
    return;
  }
  const dnsGroup = asString(readEffectiveValue(draft.stored, effective, ["dns_group"]));
  if (
    !dnsGroup ||
    options.groupsError ||
    options.proxiesError ||
    options.groups === undefined ||
    options.upstreams === undefined ||
    options.proxies === undefined
  ) {
    return;
  }
  const group = options.groups.find((g) => g.id === dnsGroup);
  if (!group) {
    const msg = `Direct DNS group “${escapeControl(dnsGroup)}” does not exist.`;
    addFieldError(fields, "dns_group", msg);
    summaries.push(msg);
    return;
  }
  const problem = encryptedGroupUnavailableReason(group, options.upstreams, options.proxies, reachReq);
  if (problem) {
    const msg = `${problem}. Choose an encrypted upstream group reachable from the required senders.`;
    addFieldError(fields, "dns_group", msg);
    summaries.push(msg);
  }
}

function validateHttpDraft(
  draft: LookupIntentDraft,
  effective: Record<string, unknown>,
  options: ValidateLookupOptions,
  fields: Record<string, string>,
  summaries: string[],
) {
  const url = asString(readEffectiveValue(draft.stored, effective, ["config", "url"])).trim();
  if (!url) {
    const msg = "Enter an HTTPS URL template containing {domain}.";
    addFieldError(fields, "config.url", msg);
    summaries.push(msg);
  }
  const headers =
    draft.headersDraft ?? headerDraftsFromRaw(readEffectiveValue(draft.stored, effective, ["config", "headers"]));
  validateHttpHeaderRows(headers, fields, summaries);

  const verdictPath = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "path"])).trim();
  if (!verdictPath) {
    const msg = "Enter a verdict JSONPath expression (e.g. $.risk_score).";
    addFieldError(fields, "config.verdict.path", msg);
    summaries.push(msg);
  }
  const blockIf = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "block_if"])).trim();
  const cleanIf = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "clean_if"])).trim();
  if (!blockIf && !cleanIf) {
    const msg = "Set a block condition, a clean condition, or both.";
    addFieldError(fields, "config.verdict", msg);
    summaries.push(msg);
  }
  validateHttpRoute(draft, effective, options, fields, summaries);
}

function validatePluginDraft(
  draft: LookupIntentDraft,
  effective: Record<string, unknown>,
  options: ValidateLookupOptions,
  fields: Record<string, string>,
  summaries: string[],
) {
  const errors = pluginConfigErrors(options.schema, asRecord(draft.stored.config), draft.pluginDraft?.edits ?? {}, options.isNew ?? false);
  Object.assign(fields, errors);
  summaries.push(...Object.values(errors));
  validateHttpRoute(draft, effective, options, fields, summaries);
}

function validateSelfTestDraft(
  draft: LookupIntentDraft,
  effective: Record<string, unknown>,
  fields: Record<string, string>,
  summaries: string[],
) {
  const selfTest = resolveSelfTestDraft(draft, effective);
  if (!selfTest.enabled) return;
  if (!selfTest.name.trim()) {
    const msg = "Enter a test domain for the self-test.";
    addFieldError(fields, "config.self_test.name", msg);
    summaries.push(msg);
  }
  if (selfTest.expect !== "block" && selfTest.expect !== "clean") {
    const msg = "Self-test expected verdict must be Block or Clean.";
    addFieldError(fields, "config.self_test.expect", msg);
    summaries.push(msg);
  }
}

function validateStoredIntegerBound(params: {
  stored: Record<string, unknown>;
  path: readonly string[];
  min: number;
  max: number;
  label: string;
  fieldKey: string;
  fields: Record<string, string>;
  summaries: string[];
}) {
  const { stored, path, min, max, label, fieldKey, fields, summaries } = params;
  if (!hasNested(stored, path)) return;
  const err = validateIntegerBound(getNested(stored, path), min, max, label);
  if (err) {
    addFieldError(fields, fieldKey, err);
    summaries.push(err);
  }
}

function validatePolicyDraft(
  draft: LookupIntentDraft,
  effective: Record<string, unknown>,
  fields: Record<string, string>,
  summaries: string[],
) {
  if (hasOwnLookupForm(draft.module)) validateSelfTestDraft(draft, effective, fields, summaries);
  validateStoredIntegerBound({
    stored: draft.stored,
    path: ["before_answer_timeout_ms"],
    min: BEFORE_TIMEOUT_MIN,
    max: BEFORE_TIMEOUT_MAX,
    label: "Before-answer timeout (ms)",
    fieldKey: "before_answer_timeout_ms",
    fields,
    summaries,
  });
  validateStoredIntegerBound({
    stored: draft.stored,
    path: ["after_answer_timeout_ms"],
    min: AFTER_TIMEOUT_MIN,
    max: AFTER_TIMEOUT_MAX,
    label: "Background timeout (ms)",
    fieldKey: "after_answer_timeout_ms",
    fields,
    summaries,
  });
  for (const { key, label } of CACHE_TTL_FIELDS) {
    if (!hasNested(draft.stored, ["cache", key])) continue;
    if (!validateIntegerBound(getNested(draft.stored, ["cache", key]), CACHE_TTL_MIN, CACHE_TTL_MAX, label)) continue;
    const problem = `${label} must be a time up to 30d, such as 1d, 6h or 90s. 0 keeps nothing.`;
    addFieldError(fields, `cache.${key}`, problem);
    summaries.push(problem);
  }
}

export function validateLookupDraft(
  draft: LookupIntentDraft,
  options: ValidateLookupOptions = {},
): LookupValidationResult | null {
  const effective = options.effective ?? {};
  const fields: Record<string, string> = {};
  const summaries: string[] = [];

  if (!draft.name.trim()) {
    const msg = "Enter a name for this lookup provider.";
    fields.name = msg;
    summaries.push(msg);
  }
  if (draft.module === "dns") {
    validateDnsDraft(draft, effective, options, fields, summaries);
  } else if (draft.module === "http_json") {
    validateHttpDraft(draft, effective, options, fields, summaries);
  } else {
    validatePluginDraft(draft, effective, options, fields, summaries);
  }
  validatePolicyDraft(draft, effective, fields, summaries);

  if (summaries.length === 0) return null;
  return { message: summaries.join(" "), fields };
}

function matchHeaderErrorRow(message: string, headers: readonly HeaderDraft[] | undefined): number {
  if (!headers || headers.length === 0) return -1;
  const fromPath = /\bconfig\.headers\.([^\s:;]+)/i.exec(message)?.[1];
  const fromPrefix = /^headers:\s*([^\s:]+?)(?::|\s+is set by the client)/i.exec(message)?.[1];
  const target = (fromPath ?? fromPrefix)?.trim().toLowerCase();
  if (!target) return -1;
  return headers.findIndex((h) => h.key.trim().toLowerCase() === target);
}

function routeConfigIssue(
  message: string,
  module: string,
  headers: readonly HeaderDraft[] | undefined,
  out: Record<string, string>,
) {
  if (/^url:/i.test(message) || /\bconfig\.url\b/i.test(message)) {
    addFieldError(out, "config.url", message);
    return;
  }
  if (/^headers:/i.test(message) || /\bconfig\.headers\b/i.test(message)) {
    const rowIdx = matchHeaderErrorRow(message, headers);
    if (rowIdx >= 0) addFieldError(out, `config.headers.${rowIdx}`, message);
    addFieldError(out, "config.headers", message);
    return;
  }
  if (/^verdict\.path:/i.test(message)) {
    addFieldError(out, "config.verdict.path", message);
    return;
  }
  if (/^verdict\.block_if:/i.test(message)) {
    addFieldError(out, "config.verdict.block_if", message);
    return;
  }
  if (/^verdict\.clean_if:/i.test(message)) {
    addFieldError(out, "config.verdict.clean_if", message);
    return;
  }
  if (/^verdict:/i.test(message)) {
    addFieldError(out, "config.verdict", message);
    return;
  }
  if (/^self_test\.name:/i.test(message)) {
    addFieldError(out, "config.self_test.name", message);
    return;
  }
  if (/^self_test\.cron:/i.test(message)) {
    addFieldError(out, "config.self_test.cron", message);
    return;
  }
  if (/^self_test\b/i.test(message)) {
    addFieldError(out, "config.self_test", message);
    return;
  }
  if (module === "dns" && /\b(?:rules|ede)\b/i.test(message)) {
    addFieldError(out, "config.rules", message);
    return;
  }
  addFieldError(out, "config", message);
}

function mapSingleLookupField(
  field: string,
  message: string,
  entity: string | undefined,
  module: string,
  headers: readonly HeaderDraft[] | undefined,
  out: Record<string, string>,
) {
  if (entity === "upstream_group" && field === "proxy") {
    addFieldError(out, module === "dns" ? "config.servers.group" : "dns_group", message);
    return;
  }
  if (!hasOwnLookupForm(module)) {
    addFieldError(out, field, message);
    return;
  }
  if (field === "config") {
    routeConfigIssue(message, module, headers, out);
    return;
  }
  if (field === "config.servers" || field === "config.servers.group" || field === "servers" || field === "config.transport") {
    addFieldError(out, "config.servers.group", message);
    return;
  }
  if (field === "config.self_test" || field === "self_test") {
    addFieldError(out, "config.self_test", message);
    return;
  }
  addFieldError(out, field, message);
}

export function mapLookupWriteErrors(
  feedback: WriteFeedback,
  module: string,
  headers?: readonly HeaderDraft[],
): Record<string, string> {
  const out: Record<string, string> = {};
  const errorIssues = (feedback.issues ?? []).filter((i) => i.severity === "error");
  if (errorIssues.length > 0) {
    for (const issue of errorIssues) {
      if (!issue.field) continue;
      mapSingleLookupField(issue.field, issue.message, issue.entity, module, headers, out);
    }
    return out;
  }
  for (const [field, message] of Object.entries(feedback.fields)) {
    mapSingleLookupField(field, message, undefined, module, headers, out);
  }
  return out;
}

function parseDnsRules(rawRules: unknown): DnsRuleDraft[] {
  if (!Array.isArray(rawRules)) return [];
  return rawRules.map((item) => {
    const rec = asRecord(item);
    const when = asRecord(rec.when);
    let soaVal: DnsRuleDraft["soa"] = "";
    if (when.soa === true) soaVal = "true";
    else if (when.soa === false) soaVal = "false";
    const verdict = rec.verdict === "clean" || rec.verdict === "unknown" ? rec.verdict : "block";
    return {
      id: asString(rec.id) || generateRuleUuidHex(),
      verdict,
      reason: asString(rec.reason),
      rcode: stringList(when.rcode),
      ede: Array.isArray(when.ede) ? when.ede.map(String) : [when.ede].filter((ede) => ede === NO_EDE),
      ede_text: asString(when.ede_text),
      answers_in: csvFromUnknown(when.answers_in),
      cname_suffix: csvFromUnknown(when.cname_suffix),
      soa: soaVal,
    };
  });
}

function serializeDnsRules(rules: DnsRuleDraft[]): Record<string, unknown>[] {
  return rules.map((r) => {
    const when: Record<string, unknown> = {};
    if (r.rcode.length > 0) when.rcode = r.rcode;
    if (r.ede.includes(NO_EDE)) when.ede = NO_EDE;
    else if (r.ede.length > 0) when.ede = r.ede.map(Number);
    if (r.ede_text.length > 0) when.ede_text = r.ede_text;
    const answers = parseCsv(r.answers_in);
    if (answers.length > 0) when.answers_in = answers;
    const cnames = parseCsv(r.cname_suffix);
    if (cnames.length > 0) when.cname_suffix = cnames;
    if (r.soa === "true") when.soa = true;
    else if (r.soa === "false") when.soa = false;
    const rule: Record<string, unknown> = {
      id: /^[0-9a-f]{32}$/.test(r.id) ? r.id : generateRuleUuidHex(),
      verdict: r.verdict,
      when,
    };
    if (r.reason.trim()) rule.reason = r.reason.trim();
    return rule;
  });
}

function numberValue(raw: string): number | string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : raw;
}

function numString(v: unknown, fallback: number): string {
  if (typeof v === "number") return String(v);
  if (typeof v === "string") return v;
  return String(fallback);
}

function readEffectiveValue(
  stored: Record<string, unknown>,
  effective: Record<string, unknown>,
  path: readonly string[],
): unknown {
  return hasNested(stored, path) ? getNested(stored, path) : getNested(effective, path);
}

/** Whether the setting at `path` differs from the saved draft. A new provider has none, so nothing in it is marked. */
function isEdited(saved: LookupIntentDraft | undefined, draft: LookupIntentDraft, path: readonly string[]): boolean {
  return saved !== undefined && !sameJson(getNested(draft.stored, path), getNested(saved.stored, path));
}

function stringList(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

function buildGroupSelectOptions(
  groups: readonly UpstreamGroupDef[],
  savedGroupId: string,
  emptyLabel: string,
  groupsError: boolean,
): { value: string; label: string }[] {
  const base = [
    { value: "", label: emptyLabel },
    ...groups.map((g) => ({ value: g.id ?? "", label: escapeControl(g.name || g.id || "") })),
  ];
  if (savedGroupId && !groups.some((g) => g.id === savedGroupId)) {
    const suffix = groupsError ? "(unavailable — choices failed to load)" : "(missing)";
    base.push({ value: savedGroupId, label: `${escapeControl(savedGroupId)} ${suffix}` });
  }
  return base;
}

function buildProxySelectOptions(
  proxies: readonly ProxyDef[],
  savedProxyId: string,
  proxiesError: boolean,
): { value: string; label: string }[] {
  const base = [
    { value: "", label: "Direct (no proxy)" },
    ...proxies.map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
  ];
  if (savedProxyId && !proxies.some((p) => p.id === savedProxyId)) {
    const suffix = proxiesError ? "(unavailable — choices failed to load)" : "(missing)";
    base.push({ value: savedProxyId, label: `${escapeControl(savedProxyId)} ${suffix}` });
  }
  return base;
}

function ChoiceLoadErrorNote({
  title,
  state,
}: Readonly<{
  title: string;
  state?: LookupChoiceQueryState;
}>) {
  if (!state?.isError) return null;
  return (
    <Note
      severity="warning"
      title={title}
      action={
        state.onRetry ? (
          <button type="button" className="text-link" onClick={state.onRetry}>
            Retry
          </button>
        ) : undefined
      }
    >
      <p>{state.error || "Choices could not be loaded. Any saved selection will be kept on unrelated edits."}</p>
    </Note>
  );
}

const VERDICT_LABEL: Record<DnsRuleDraft["verdict"], string> = { block: "Block", clean: "Clean", unknown: "Unknown" };
const VERDICT_TONE: Record<DnsRuleDraft["verdict"], string> = { block: "red", clean: "green", unknown: "muted" };

/** A rule in a few words: its reason, else its conditions. */
function ruleTitle(rule: DnsRuleDraft): string {
  const codes = rule.ede.includes(NO_EDE) ? "No EDE" : rule.ede.length > 0 && `EDE ${rule.ede.join(", ")}`;
  const conditions = [
    rule.rcode.join(", "),
    codes,
    rule.ede_text && `EDE text “${rule.ede_text}”`,
    rule.answers_in && `Addresses in ${rule.answers_in}`,
    rule.cname_suffix && `CNAME to ${rule.cname_suffix}`,
    rule.soa && (rule.soa === "true" ? "SOA present" : "No SOA"),
  ];
  return escapeControl(rule.reason.trim() || conditions.filter(Boolean).join(" · ") || "Choose a condition");
}

function DnsRuleCard({
  rule,
  added,
  refused,
  index,
  total,
  keepFocus,
  onPatch,
  onMove,
  onRemove,
}: Readonly<{
  rule: DnsRuleDraft;
  /** Just added, so it starts open and takes the focus. */
  added: boolean;
  /** Core refuses it, so it opens. */
  refused: boolean;
  index: number;
  total: number;
  keepFocus: KeepFocus;
  onPatch: (patch: Partial<DnsRuleDraft>) => void;
  onMove: (step: -1 | 1) => void;
  onRemove: () => void;
}>) {
  const num = index + 1;
  // Opened once: it must not fold again when a change takes the error away.
  const details = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    if (details.current && (added || refused)) details.current.open = true;
    if (added) details.current?.querySelector("summary")?.focus();
  }, [added, refused]);
  return (
    <div className="rule-entry">
      <details ref={details}>
        <summary>
          <span>
            {num}. {ruleTitle(rule)}
          </span>
          <small className={VERDICT_TONE[rule.verdict]}>{VERDICT_LABEL[rule.verdict]}</small>
          <ChevronDown size={15} aria-hidden />
        </summary>
        <Field label="Verdict" help="What Picket takes from an answer that meets every condition below. The first rule whose conditions are met decides, also with Unknown: no further rule of this provider is tried, and other providers can still decide.">
          <Choice
            label={`Rule ${num} verdict`}
            value={rule.verdict}
            options={Object.entries(VERDICT_LABEL).map(([value, label]) => ({ value, label }))}
            onChange={(v) => onPatch({ verdict: v as DnsRuleDraft["verdict"] })}
          />
        </Field>
        <Field label="Match reason" help="Shown with the query and in alerts when this rule decides. Leave it empty for a text made from the conditions." optional>
          <input
            aria-label={`Rule ${num} reason`}
            placeholder="Quad9 malware block"
            value={rule.reason}
            onChange={(e) => onPatch({ reason: e.target.value })}
          />
        </Field>
        <Field label="Response code" help="The answer has one of these response codes. With none chosen, any code matches.">
          <MultiChoice
            label={`Rule ${num} response code`}
            noun="response codes"
            options={RCODE_OPTIONS}
            value={rule.rcode}
            onChange={(rcode) => onPatch({ rcode })}
          />
        </Field>
        <Field
          label="Extended DNS error (EDE)"
          help="Many filtering resolvers say why they refused a name with one of these codes, for example 15 (Blocked). The answer carries at least one of the chosen codes. For a code that is not listed, type its number."
        >
          <MultiChoice
            label={`Rule ${num} extended DNS error`}
            noun="codes"
            options={EDE_OPTIONS}
            value={rule.ede}
            other={(text) => (/^\d{1,5}$/.test(text) && Number(text) <= 65_535 ? String(Number(text)) : undefined)}
            // "No code" is a condition of its own, so choosing it replaces the codes, and the reverse.
            onChange={(ede) => onPatch({ ede: ede.at(-1) === NO_EDE ? [NO_EDE] : ede.filter((code) => code !== NO_EDE) })}
          />
        </Field>
        <Field label="EDE text contains" help="The extra text that comes with an extended DNS error holds this phrase. Upper and lower case count the same." optional>
          <input
            aria-label={`Rule ${num} EDE text`}
            placeholder="malware"
            value={rule.ede_text}
            onChange={(e) => onPatch({ ede_text: e.target.value })}
          />
        </Field>
        <Field label="All answers in (IP/CIDR)" help="The answer has addresses, and every one of them is in these addresses or ranges. Separate them with commas. Resolvers often block with 0.0.0.0 and ::." optional>
          <input
            aria-label={`Rule ${num} answers`}
            placeholder="0.0.0.0, ::/128"
            value={rule.answers_in}
            onChange={(e) => onPatch({ answers_in: e.target.value })}
          />
        </Field>
        <Field label="CNAME suffix" help="The answer leads by CNAME to a name at or below one of these domains, such as a block page. Separate them with commas." optional>
          <input
            aria-label={`Rule ${num} CNAME suffix`}
            placeholder="blockpage.example, sinkhole.example"
            value={rule.cname_suffix}
            onChange={(e) => onPatch({ cname_suffix: e.target.value })}
          />
        </Field>
        <Field label="Authority SOA" help="Whether the authority section of the answer holds an SOA record. A real NXDOMAIN has one, and one made up by a filter often does not.">
          <Choice
            label={`Rule ${num} SOA`}
            value={rule.soa}
            options={[
              { value: "", label: "Ignore SOA" },
              { value: "true", label: "SOA present" },
              { value: "false", label: "No SOA" },
            ]}
            onChange={(v) => onPatch({ soa: v as DnsRuleDraft["soa"] })}
          />
        </Field>
      </details>
      <OrderedRow
        name={`rule ${num}`}
        label=""
        index={index}
        total={total}
        keepFocus={keepFocus}
        onMove={onMove}
        onRemove={onRemove}
      />
    </div>
  );
}

function DnsRulesEditor({
  rules,
  overridden,
  canReset,
  fieldErrors,
  onChange,
  onReset,
}: Readonly<{
  rules: DnsRuleDraft[];
  overridden: boolean;
  canReset: boolean;
  fieldErrors: Record<string, string>;
  onChange: (rules: DnsRuleDraft[]) => void;
  onReset: () => void;
}>) {
  const clearError = useContext(ClearErrorContext);
  const { listRef, addRef, keepFocus } = useOrderedRows<HTMLFieldSetElement, HTMLButtonElement>();
  const [added, setAdded] = useState<string | null>(null);
  const rulesError =
    fieldErrors["config.rules"] ??
    (fieldErrors.config && /\b(?:rules|ede)\b/i.test(fieldErrors.config) ? fieldErrors.config : undefined);

  const refusedRule = /\brules\[(\d+)\]/.exec(rulesError ?? "")?.[1];
  const refused = refusedRule === undefined ? undefined : Number(refusedRule);

  // Without a preset, the rules are only the provider's own.
  const resettable = overridden && canReset;

  function updateRules(next: DnsRuleDraft[]) {
    clearError?.();
    onChange(next);
  }

  return (
    <SettingsGroup
      title="Verdict rules"
      icon={ListChecks}
      summary={countLabel(rules.length, "rule") + (resettable ? " · Overridden" : "")}
      open={rulesError ? true : undefined}
    >
      {resettable && (
        <button
          type="button"
          className="text-link"
          onClick={() => {
            clearError?.();
            onReset();
          }}
        >
          Reset rules to preset
        </button>
      )}
      <p>The first rule whose conditions all match decides.</p>
      <fieldset ref={listRef} tabIndex={-1} aria-label="Verdict rules">
        {rules.map((rule, i) => (
          <DnsRuleCard
            key={rule.id}
            rule={rule}
            added={rule.id === added}
            refused={i === refused}
            index={i}
            total={rules.length}
            keepFocus={keepFocus}
            onPatch={(patch) => updateRules(rules.map((r, idx) => (idx === i ? { ...r, ...patch } : r)))}
            onMove={(step) => updateRules(moved(rules, i, step))}
            onRemove={() => updateRules(rules.filter((_, idx) => idx !== i))}
          />
        ))}
      </fieldset>
      <p>{rules.length > 0 ? "When none matches" : "Without a rule"}, NOERROR and NXDOMAIN are clean, REFUSED is a failed lookup, and other response codes are unknown.</p>
      <FieldError message={rulesError} />
      {rules.length < 32 && (
        <button
          ref={addRef}
          type="button"
          className="text-link"
          onClick={() => {
            const id = generateRuleUuidHex();
            setAdded(id);
            updateRules([
              ...rules,
              {
                id,
                verdict: "block",
                reason: "",
                rcode: [],
                ede: [],
                ede_text: "",
                answers_in: "",
                cname_suffix: "",
                soa: "",
              },
            ]);
          }}
        >
          <Plus size={14} /> Add rule
        </button>
      )}
    </SettingsGroup>
  );
}

function HttpHeadersEditor({
  headers,
  secrets,
  fieldErrors,
  onHeadersChange,
  onOpenNested,
}: Readonly<{
  headers: HeaderDraft[];
  secrets: SecretView[];
  fieldErrors: Record<string, string>;
  onHeadersChange: (headers: HeaderDraft[]) => void;
  onOpenNested: (req: Dependency) => void;
}>) {
  const clearError = useContext(ClearErrorContext);
  const headersError = fieldErrors["config.headers"];

  function update(next: HeaderDraft[]) {
    clearError?.();
    onHeadersChange(next);
  }

  return (
    <Field
      label="Headers"
      help={"Sent with every request, such as an API key. Write ${secret:name} for the value of a secret, so that it is never stored or shown here."}
    >
      {headers.map((h, i) => {
        const rowError = fieldErrors[`config.headers.${i}`];
        const errId = `http-header-${h.id}-error`;
        return (
          <div key={h.id}>
            <div className="provider-order">
              <input
                aria-label={`Header ${i + 1} name`}
                aria-invalid={rowError ? true : undefined}
                aria-describedby={rowError ? errId : undefined}
                placeholder="Authorization"
                value={h.key}
                onChange={(e) =>
                  update(headers.map((item, idx) => (idx === i ? { ...item, key: e.target.value } : item)))
                }
              />
              <input
                aria-label={`Header ${i + 1} value`}
                aria-invalid={rowError ? true : undefined}
                aria-describedby={rowError ? errId : undefined}
                placeholder="Bearer ${secret:api_token}"
                value={h.value}
                onChange={(e) =>
                  update(headers.map((item, idx) => (idx === i ? { ...item, value: e.target.value } : item)))
                }
              />
              <button
                type="button"
                className="icon"
                aria-label={`Remove header ${i + 1}`}
                onClick={() => update(headers.filter((_, idx) => idx !== i))}
              >
                <X size={14} />
              </button>
            </div>
            <FieldError id={errId} message={rowError} />
          </div>
        );
      })}
      <FieldError message={headersError} />
      <div className="live-banner-actions">
        <button
          type="button"
          className="text-link"
          onClick={() => update([...headers, { id: generateRuleUuidHex(), key: "", value: "" }])}
        >
          <Plus size={14} /> Add header
        </button>
        <Choice
          small
          label="Insert secret header"
          inherited="Insert secret reference…"
          value=""
          options={secrets
            .filter(isSelectableSecret)
            .map((s) => ({ value: s.name, label: escapeControl(secretDisplayName(s)) }))}
          create={{ page: "secrets", open: onOpenNested }}
          onChange={(secretName) => {
            if (!secretName) return;
            update([
              ...headers,
              { id: generateRuleUuidHex(), key: "Authorization", value: `Bearer \${secret:${secretName}}` },
            ]);
          }}
        />
      </div>
    </Field>
  );
}

function HttpConfigEditor({
  draft,
  effective,
  secrets,
  fieldErrors,
  onSetStored,
  onHeadersChange,
  children,
}: Readonly<{
  draft: LookupIntentDraft;
  effective: Record<string, unknown>;
  secrets: SecretView[];
  fieldErrors: Record<string, string>;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onHeadersChange: (headers: HeaderDraft[]) => void;
  /** How the requests go out. */
  children: ReactNode;
}>) {
  const method = asString(readEffectiveValue(draft.stored, effective, ["config", "method"])) || "GET";
  const url = asString(readEffectiveValue(draft.stored, effective, ["config", "url"]));
  const headers: HeaderDraft[] =
    draft.headersDraft ?? headerDraftsFromRaw(readEffectiveValue(draft.stored, effective, ["config", "headers"]));
  const verdictPath = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "path"]));
  const verdictBlockIf = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "block_if"]));
  const verdictCleanIf = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "clean_if"]));

  const urlError = fieldErrors["config.url"] ?? fieldErrors.url;
  const verdictPathError = fieldErrors["config.verdict.path"];
  const verdictBlockError = fieldErrors["config.verdict.block_if"];
  const verdictCleanError = fieldErrors["config.verdict.clean_if"];
  const verdictError = fieldErrors["config.verdict"];
  const generalConfigError = fieldErrors.config;

  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);

  return (
    <Section title="HTTP JSON request">
      <Field label="HTTP method" help="GET asks with the address alone. Choose POST only if the service requires it.">
        <Choice
          label="HTTP method"
          value={method}
          options={[
            { value: "GET", label: "GET" },
            { value: "POST", label: "POST" },
          ]}
          onChange={(v) => onSetStored(["config", "method"], v)}
        />
      </Field>
      <Field label="URL template" error={urlError} help="The https address that is asked for each name. {domain} stands where the name goes, after the host.">
        <input
          aria-label="URL template"
          required
          placeholder="https://api.example.net/v1/domain/{domain}"
          value={url}
          onChange={(e) => onSetStored(["config", "url"], e.target.value)}
        />
      </Field>

      <HttpHeadersEditor
        headers={headers}
        secrets={secrets}
        fieldErrors={fieldErrors}
        onHeadersChange={onHeadersChange}
        onOpenNested={setNestedReq}
      />

      <Field label="Verdict JSONPath" error={verdictPathError} help="Where the value to compare stands in the JSON answer, as a JSONPath: $.risk_score, or $.categories[*] for every item of a list.">
        <input
          aria-label="Verdict JSONPath"
          required
          placeholder="$.risk_score"
          value={verdictPath}
          onChange={(e) => onSetStored(["config", "verdict", "path"], e.target.value)}
        />
      </Field>
      <Field label="Block condition" optional error={verdictBlockError} help={'Set this, the clean condition or both. Compared with the value at the JSONPath, and checked first: >= 7.0 for a number, == "malicious" for a text. With several values, one that meets it is enough.'}>
        <input
          aria-label="Block condition"
          aria-invalid={verdictBlockError || verdictError ? true : undefined}
          placeholder='>= 7.0 or == "malicious"'
          value={verdictBlockIf}
          onChange={(e) => {
            onSetStored(["config", "verdict", "block_if"], e.target.value.length > 0 ? e.target.value : null);
          }}
        />
      </Field>
      <Field label="Clean condition" optional error={verdictCleanError} help="Set this, the block condition or both. Checked when the block condition does not hold. A value that meets neither gives the verdict unknown.">
        <input
          aria-label="Clean condition"
          aria-invalid={verdictCleanError || verdictError ? true : undefined}
          placeholder="< 4.0"
          value={verdictCleanIf}
          onChange={(e) => {
            onSetStored(["config", "verdict", "clean_if"], e.target.value.length > 0 ? e.target.value : null);
          }}
        />
      </Field>
      <FieldError message={verdictError} />
      <FieldError message={generalConfigError} />

      {children}
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </Section>
  );
}

/** How a provider's requests go out, where they aren't DNS queries to an upstream group. */
function LookupRouteFields({
  draft,
  effective,
  groups,
  groupsState,
  upstreams,
  proxies,
  proxiesState,
  edges,
  requireEdges,
  trustStores,
  fieldErrors,
  onSetStored,
  onResetStored,
  onTrustStoreChange,
}: Readonly<{
  draft: LookupIntentDraft;
  effective: Record<string, unknown>;
  groups: UpstreamGroupDef[];
  groupsState?: LookupChoiceQueryState;
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  proxiesState?: LookupChoiceQueryState;
  edges: EdgeView[];
  requireEdges: boolean;
  trustStores: readonly TrustStoreDef[] | undefined;
  fieldErrors: Record<string, string>;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onResetStored: (path: readonly string[]) => void;
  onTrustStoreChange: (trustStore: string | null) => void;
}>) {
  const proxy = asString(readEffectiveValue(draft.stored, effective, ["proxy"]));
  const dnsGroup = asString(readEffectiveValue(draft.stored, effective, ["dns_group"]));
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const dnsGroups = useMemo(
    () => classifyLiveDnsGroups({ groups, upstreams, proxies, edges }),
    [groups, upstreams, proxies, edges],
  );
  const groupsError = Boolean(groupsState?.isError);
  const proxiesError = Boolean(proxiesState?.isError);
  const reachReq = useMemo(
    () => ({ core: true, edges: requireEdges ? edges : [] }),
    [requireEdges, edges],
  );
  const selectedProxyProblem =
    proxy && !proxiesError ? proxyReachabilityProblem(proxy, proxies, reachReq) : null;
  const selectedDirectGroupProblem =
    !proxy && dnsGroup && !groupsError && !proxiesError
      ? dnsGroups.unavailable(dnsGroup, { requireEdges })
      : undefined;
  const groupOptions = useMemo(
    () => buildGroupSelectOptions(groups, dnsGroup, "Use default DNS", groupsError),
    [groups, dnsGroup, groupsError],
  );
  const proxyOptions = useMemo(
    () => buildProxySelectOptions(proxies, proxy, proxiesError),
    [proxies, proxy, proxiesError],
  );

  return (
    <>
      <ChoiceLoadErrorNote title="Could not load proxies" state={proxiesState} />
      <InheritedField
        inline
        label="Outbound proxy"
        help="Sends the requests through this proxy. It must be reachable from Core, and from the gateways when they ask the provider themselves."
        source="Direct"
        reset={hasNested(draft.stored, ["proxy"]) ? () => onResetStored(["proxy"]) : undefined}
      >
        <Choice
          label="Outbound proxy"
          value={proxy}
          options={proxyOptions}
          unavailable={(id) => {
            if (!id || id === "$create") return undefined;
            if (proxiesError && id === proxy) return undefined;
            return proxyReachabilityProblem(id, proxies, reachReq) ?? undefined;
          }}
          create={{ page: "proxies", open: setNestedReq, coreRequired: true, edgesRequired: requireEdges }}
          onChange={(v) => onSetStored(["proxy"], v || null)}
        />
      </InheritedField>
      {requireEdges && (
        <p className="hint">
          Attached before answering: every registered gateway runs this provider, so any proxy must be reachable from
          Core and all gateways.
        </p>
      )}
      {selectedProxyProblem && !fieldErrors.proxy && (
        <Note severity="warning" title="Proxy unreachable for this route">
          <p>{selectedProxyProblem}. Select or create a proxy reachable from the required senders, or update its access on Proxies.</p>
        </Note>
      )}
      <FieldError message={fieldErrors.proxy} />

      <ChoiceLoadErrorNote title="Could not load upstream groups" state={groupsState} />
      {proxy && (
        <Note title="Direct DNS group is inactive while using a proxy">
          <p>
            The outbound proxy resolves the provider’s hostname. Any saved direct DNS group is unused while a proxy is
            selected, and will be preserved if you switch back to a direct connection.
          </p>
        </Note>
      )}
      <InheritedField
        inline
        label="DNS group for direct connections"
        source="default DNS"
        help="By default, Core uses its own resolver. A gateway uses the upstream group with the ID “cloudflare” if it has that group, otherwise “cloudflare-security”, otherwise the first group it has."
        reset={hasNested(draft.stored, ["dns_group"]) ? () => onResetStored(["dns_group"]) : undefined}
      >
        <Choice
          label="DNS group"
          value={dnsGroup}
          options={groupOptions}
          unavailable={(id) => {
            if (!id || id === "$create") return undefined;
            if (proxy || (groupsError && id === dnsGroup)) return undefined;
            return dnsGroups.unavailable(id, { requireEdges });
          }}
          create={{ page: "groups", open: setNestedReq, encrypted: true, coreRequired: true, edgesRequired: requireEdges }}
          onChange={(v) => onSetStored(["dns_group"], v || null)}
        />
      </InheritedField>
      {selectedDirectGroupProblem && !fieldErrors.dns_group && (
        <Note severity="warning" title="Direct DNS group unavailable for this route">
          <p>{selectedDirectGroupProblem}. Choose an encrypted upstream group reachable from the required senders.</p>
        </Note>
      )}
      <FieldError message={fieldErrors.dns_group} />

      <Field label="Trust store" help={FIELD_HELP.trustStore} error={fieldErrors.trust_store}>
        <Choice
          label="Trust store"
          value={draft.trustStore ?? ""}
          options={buildStoreOptions(trustStores, draft.trustStore ?? "", "Public roots (Mozilla)")}
          create={{ page: "stores", open: setNestedReq }}
          onChange={(v) => onTrustStoreChange(v || null)}
        />
      </Field>
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
  );
}

/** The settings of a plugin's module, which the plugin describes. */
function PluginLookupSection({
  draft,
  config,
  inherited,
  isNew,
  module,
  modulesState,
  pluginLink,
  fieldErrors,
  onChange,
  children,
}: Readonly<{
  draft: LookupIntentDraft;
  /** The settings in use. */
  config: Record<string, unknown>;
  /** What the settings are without the provider's own. */
  inherited: Record<string, unknown>;
  isNew: boolean;
  /** None: Core doesn't have it. */
  module: LookupModuleInfo | undefined;
  modulesState?: LookupChoiceQueryState;
  pluginLink?: LinkProps;
  fieldErrors: Record<string, string>;
  onChange: (next: PluginDraft) => void;
  /** How the requests go out. */
  children: ReactNode;
}>) {
  const secrets = useSecrets();
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const stored = asRecord(draft.stored.config);
  if (!module) {
    return (
      <Section title="Plugin settings">
        <ChoiceLoadErrorNote title="Could not load lookup modules" state={modulesState} />
        {!modulesState?.isError && (
          <Note severity="warning" title="Module not found">
            <p>Picket has no module named {escapeControl(draft.module)}. The settings of this provider are kept as they are.</p>
          </Note>
        )}
      </Section>
    );
  }
  return (
    <Section title="Plugin settings">
      {module.waiting ? (
        <WaitingSettings
          config={config}
          waiting={module.waiting}
          plugin={{ module: module.id, name: module.name }}
          action={pluginLink && <HeaderLink label="Open plugin" link={pluginLink} />}
        />
      ) : (
        <PluginSettings
          key={module.id}
          schema={module.config_schema}
          config={config}
          stored={isNew ? undefined : stored}
          inherited={inherited}
          draft={draft.pluginDraft ?? { edits: {}, reset: [] }}
          errors={fieldErrors}
          renderSecret={pluginSecretPicker(secrets.data, secrets.isSuccess, setNestedReq)}
          onChange={onChange}
        />
      )}
      {children}
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </Section>
  );
}

function ScopeBundlePicker({
  title,
  help,
  selected,
  overridden,
  edited,
  source,
  loading,
  bundles,
  error,
  onChange,
  onReset,
}: Readonly<{
  title: string;
  help: string;
  selected: string[];
  overridden: boolean;
  edited: boolean;
  source: string;
  /** What the provider inherits is not known yet, so neither is what a change would replace. */
  loading: boolean;
  bundles: readonly BundleDef[] | undefined;
  error?: string;
  onChange: (next: string[]) => void;
  onReset?: () => void;
}>) {
  const clearError = useContext(ClearErrorContext);
  const byId = useMemo(() => new Map((bundles ?? []).map((b) => [b.id ?? "", b])), [bundles]);

  return (
    <InheritedField
      label={title}
      help={help}
      source={source}
      reset={overridden && onReset ? () => {
        clearError?.();
        onReset();
      } : undefined}
    >
      {loading ? (
        <Loading layout="text">Loading inherited bundles…</Loading>
      ) : (
        <BundleChoice
          label={title}
          available={(bundles ?? []).filter((b) => Boolean(b.id))}
          byId={byId}
          selected={selected}
          confirmed={bundles !== undefined}
          empty="No bundles yet."
          edited={edited}
          unavailable={(id) => {
            const bundle = byId.get(id);
            return bundle && !selected.includes(id) ? (scopeRefusal(bundle) ?? undefined) : undefined;
          }}
          onChange={onChange}
        />
      )}
      <FieldError message={error} />
    </InheritedField>
  );
}

function LookupPresetParamsFields({
  preset,
  presetInfo,
  presetProblem,
  fieldErrors,
  onPresetChange,
}: Readonly<{
  preset: PresetRef;
  presetInfo: LookupPresetInfo | undefined;
  presetProblem: string | undefined;
  fieldErrors: Record<string, string>;
  onPresetChange: (next: PresetRef, debounce?: boolean) => void;
}>) {
  const schema = useMemo(
    () => (presetInfo ? extractLookupPresetSchema(presetInfo.params_schema) : null),
    [presetInfo],
  );
  const unknownKeys = useMemo(() => {
    if (!schema?.deniesUnknown) return [];
    return Object.keys(preset.params).filter((k) => !schema.knownKeys.has(k));
  }, [schema, preset.params]);

  function updateParam(key: string, rawValue: string, debounce = false) {
    const nextParams = rawValue.trim()
      ? { ...preset.params, [key]: rawValue }
      : omitKey(preset.params, key);
    onPresetChange({ ...preset, params: nextParams }, debounce);
  }

  const presetError = fieldErrors.preset;
  const showResetParams = Boolean(presetInfo && (unknownKeys.length > 0 || presetProblem));

  return (
    <>
      {presetInfo?.description && <p className="hint">{presetInfo.description}</p>}
      {schema?.specs.map((spec) => {
        const currentValue = asString(preset.params[spec.key]) || (spec.defaultValue ?? "");
        const paramErr = fieldErrors[`preset.params.${spec.key}`];
        if (spec.options && spec.options.length > 0) {
          return (
            <Field key={spec.key} label={spec.label} help={spec.description} error={paramErr}>
              <Choice
                label={spec.label}
                value={currentValue}
                options={spec.options}
                onChange={(v) => updateParam(spec.key, v)}
              />
            </Field>
          );
        }
        return (
          <Field key={spec.key} label={spec.label} help={spec.description} error={paramErr} optional={!spec.required && spec.defaultValue === undefined}>
            <input
              aria-label={spec.label}
              required={spec.required}
              placeholder={spec.key === "self_test" ? "blocked.example" : undefined}
              value={asString(preset.params[spec.key])}
              onChange={(e) => updateParam(spec.key, e.target.value, true)}
            />
          </Field>
        );
      })}
      {(presetProblem || presetError) && (
        <div role="alert">
          <Note
            severity="warning"
            title="Preset configuration problem"
            action={
              showResetParams ? (
                <button
                  type="button"
                  className="text-link"
                  onClick={() =>
                    onPresetChange({ id: preset.id, params: defaultLookupPresetParams(presetInfo) })
                  }
                >
                  Reset preset parameters
                </button>
              ) : undefined
            }
          >
            {presetProblem && <p>{presetProblem}</p>}
            {presetError && presetError !== presetProblem && <p>{presetError}</p>}
          </Note>
        </div>
      )}
    </>
  );
}

function DnsLookupSection({
  draft,
  effective,
  dnsPresets,
  modulesState,
  presetProblem,
  groups,
  groupsState,
  upstreams,
  proxies,
  edges,
  requireEdges,
  fieldErrors,
  onSetStored,
  onResetStored,
  onRulesChange,
  onPresetChange,
}: Readonly<{
  draft: LookupIntentDraft;
  effective: Record<string, unknown>;
  dnsPresets: LookupModuleInfo["presets"];
  modulesState?: LookupChoiceQueryState;
  presetProblem?: string;
  groups: UpstreamGroupDef[];
  groupsState?: LookupChoiceQueryState;
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  edges: EdgeView[];
  requireEdges: boolean;
  fieldErrors: Record<string, string>;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onResetStored: (path: readonly string[]) => void;
  onRulesChange: (rules: DnsRuleDraft[]) => void;
  onPresetChange: (next: PresetRef | null, debounce?: boolean) => void;
}>) {
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const dnsGroups = useMemo(
    () => classifyLiveDnsGroups({ groups, upstreams, proxies, edges }),
    [groups, upstreams, proxies, edges],
  );
  const serversRaw = readEffectiveValue(draft.stored, effective, ["config", "servers"]);
  const hasExplicitServerList = Array.isArray(serversRaw);
  const dnsGroupId = hasExplicitServerList
    ? ""
    : asString(asRecord(serversRaw).group) || asString(readEffectiveValue(draft.stored, effective, ["config", "group"]));
  const selectedGroup = useMemo(() => groups.find((g) => g.id === dnsGroupId), [groups, dnsGroupId]);
  const showPlainDnsWarning = Boolean(selectedGroup && !selectedGroup.proxy && isPlainDnsGroup(selectedGroup, upstreams));
  const qtype = asString(readEffectiveValue(draft.stored, effective, ["config", "qtype"])) || "A";
  const rules = draft.rulesDraft ?? parseDnsRules(readEffectiveValue(draft.stored, effective, ["config", "rules"]));
  const presetId = draft.preset?.id ?? "";
  const activePresetInfo = dnsPresets.find((p) => p.id === presetId);
  const serversError = fieldErrors["config.servers.group"] ?? fieldErrors["config.servers"] ?? fieldErrors.servers;
  const generalConfigError =
    fieldErrors.config && !/\b(?:rules|ede)\b/i.test(fieldErrors.config) ? fieldErrors.config : undefined;

  const groupsError = Boolean(groupsState?.isError);
  const selectedGroupProblem =
    dnsGroupId && !groupsError ? dnsGroups.lookupUnavailable(dnsGroupId, { requireEdges }) : undefined;
  const emptyGroupLabel = hasExplicitServerList
    ? `Keep explicit server list (${serversRaw.length} servers)`
    : "Select an upstream group…";
  const groupOptions = useMemo(
    () => buildGroupSelectOptions(groups, dnsGroupId, emptyGroupLabel, groupsError),
    [groups, dnsGroupId, emptyGroupLabel, groupsError],
  );
  const presetsRead = !modulesState?.isPending && !modulesState?.isError;
  const presetOptions = useMemo(() => {
    const base = [
      { value: "", label: "Custom (no preset)" },
      ...dnsPresets.map((p) => ({ value: p.id, label: escapeControl(p.title) })),
    ];
    if (presetId && !dnsPresets.some((p) => p.id === presetId)) {
      base.push({ value: presetId, label: escapeControl(presetId) + (presetsRead ? " (unknown preset)" : "") });
    }
    return base;
  }, [dnsPresets, presetId, presetsRead]);

  return (
    <>
      <Section title="DNS lookup configuration">
        <ChoiceLoadErrorNote title="Could not load lookup presets" state={modulesState} />
        <Field label="Preset" help="A preset fills in the settings and keeps them up to date with Picket. What you change overrides the preset." error={draft.preset ? undefined : fieldErrors.preset}>
          <Choice
            label="Lookup preset"
            value={presetId}
            options={presetOptions}
            onChange={(id) => {
              if (!id) {
                onPresetChange(null);
                return;
              }
              const target = dnsPresets.find((p) => p.id === id);
              onPresetChange({ id, params: defaultLookupPresetParams(target) });
            }}
          />
        </Field>
        {draft.preset && (
          <LookupPresetParamsFields
            preset={draft.preset}
            presetInfo={activePresetInfo}
            presetProblem={presetProblem}
            fieldErrors={fieldErrors}
            onPresetChange={onPresetChange}
          />
        )}
        <ChoiceLoadErrorNote title="Could not load upstream groups" state={groupsState} />
        <Field
          label="Upstream group"
          help="Every DNS lookup provider queries a shared upstream group. Transport and resolver addresses come from the group."
          error={serversError}
        >
          <Choice
            label="Upstream group"
            value={dnsGroupId}
            options={groupOptions}
            unavailable={(id) => {
              if (!id || id === "$create") return undefined;
              if (groupsError && id === dnsGroupId) return undefined;
              return dnsGroups.lookupUnavailable(id, { requireEdges });
            }}
            create={{ page: "groups", open: setNestedReq, lookup: true, coreRequired: true, edgesRequired: requireEdges }}
            onChange={(groupId) => {
              if (groupId) onSetStored(["config", "servers"], { group: groupId });
              else onResetStored(["config", "servers"]);
            }}
          />
          {requireEdges && (
            <p className="hint">
              Attached before answering: every registered gateway queries this group, so any proxy on the group must be
              reachable from Core and all gateways.
            </p>
          )}
          {showPlainDnsWarning && (
            <Note severity="warning" title="Plain DNS lookup group">
              <p>{PLAIN_DNS_LOOKUP_WARNING}</p>
            </Note>
          )}
          {selectedGroupProblem && !serversError && (
            <Note severity="warning" title="Upstream group unavailable for this route">
              <p>{selectedGroupProblem}. Choose or create an upstream group reachable from the required senders.</p>
            </Note>
          )}
        </Field>
        <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
        <InheritedField
          inline
          label="Query type"
          help="The DNS record Picket requests from the provider. A asks for IPv4 addresses and AAAA asks for IPv6 addresses."
          source={presetId ? "Preset" : "Picket default"}
          reset={hasNested(draft.stored, ["config", "qtype"]) ? () => onResetStored(["config", "qtype"]) : undefined}
        >
          <Choice
            label="Query type"
            value={qtype}
            options={[
              { value: "A", label: "A" },
              { value: "AAAA", label: "AAAA" },
            ]}
            onChange={(v) => onSetStored(["config", "qtype"], v)}
          />
        </InheritedField>
        <FieldError message={generalConfigError} />
      </Section>
      <DnsRulesEditor
        rules={rules}
        overridden={draft.rulesDraft !== undefined || hasNested(draft.stored, ["config", "rules"])}
        canReset={Boolean(presetId)}
        fieldErrors={fieldErrors}
        onChange={onRulesChange}
        onReset={() => onResetStored(["config", "rules"])}
      />
    </>
  );
}

function resolveSelfTestDraft(
  draft: LookupIntentDraft,
  effective: Record<string, unknown>,
): SelfTestDraft {
  if (draft.selfTestDraft !== undefined) return draft.selfTestDraft;
  const stRaw = readEffectiveValue(draft.stored, effective, ["config", "self_test"]);
  const st = stRaw === null ? null : asRecord(stRaw);
  const rawExpect = st ? asString(st.expect) : "";
  return {
    enabled: st !== null && Boolean(asString(st.name)),
    name: st ? asString(st.name) : "",
    expect: rawExpect || "block",
    cron: (st ? asString(st.cron) : "") || "0 */6 * * *",
  };
}

function SelfTestEditorSection({
  draft,
  effective,
  fieldErrors,
  onPatchDraft,
  onResetStored,
}: Readonly<{
  draft: LookupIntentDraft;
  effective: Record<string, unknown>;
  fieldErrors: Record<string, string>;
  onPatchDraft: (patch: Partial<LookupIntentDraft>) => void;
  onResetStored: (path: readonly string[]) => void;
}>) {
  const selfTest = resolveSelfTestDraft(draft, effective);
  const overridden = draft.selfTestDraft !== undefined || hasNested(draft.stored, ["config", "self_test"]);
  const updateSelfTest = (patch: Partial<SelfTestDraft>) =>
    onPatchDraft({ selfTestDraft: { ...selfTest, ...patch } });

  const nameError = fieldErrors["config.self_test.name"];
  const expectError = fieldErrors["config.self_test.expect"];
  const cronError = fieldErrors["config.self_test.cron"];
  const sectionError = fieldErrors["config.self_test"] ?? fieldErrors.self_test;

  const expectOptions = [
    { value: "block", label: "Block" },
    { value: "clean", label: "Clean" },
  ];
  if (selfTest.expect && selfTest.expect !== "block" && selfTest.expect !== "clean") {
    expectOptions.push({ value: selfTest.expect, label: `${escapeControl(selfTest.expect)} (unsupported)` });
  }

  return (
    <Section
      title="Self-test"
      action={
        overridden && draft.preset ? (
          <button type="button" className="text-link" onClick={() => onResetStored(["config", "self_test"])}>
            Reset to preset
          </button>
        ) : undefined
      }
    >
      <Toggle
        label="Enable self-test"
        help="Periodically queries a known domain to verify the provider still returns the expected verdict."
        value={selfTest.enabled}
        onChange={(enabled) => updateSelfTest({ enabled })}
      />
      {selfTest.enabled && (
        <>
          <Field label="Test domain" error={nameError} help="A name whose verdict you know, such as one the provider blocks for tests.">
            <input
              aria-label="Test domain"
              aria-invalid={nameError || sectionError ? true : undefined}
              placeholder="malware.testcategory.com"
              value={selfTest.name}
              onChange={(e) => updateSelfTest({ name: e.target.value })}
            />
          </Field>
          <Field label="Expected verdict" error={expectError} help="An alert opens when the provider gives another verdict for the test domain.">
            <Choice
              label="Expected verdict"
              value={selfTest.expect}
              options={expectOptions}
              onChange={(expect) => updateSelfTest({ expect })}
            />
          </Field>
          <Field label="Schedule" help="How often the test runs. Times are in UTC.">
            <Schedule label="Self-test schedule" value={selfTest.cron} error={cronError} onChange={(cron) => updateSelfTest({ cron })} />
          </Field>
        </>
      )}
      <FieldError message={sectionError} />
    </Section>
  );
}

/** A number of seconds, written as a duration such as 1d or 6h. What isn't one stays as typed, for the check before a save. */
function SecondsInput({
  label,
  value,
  invalid,
  describedBy,
  edited,
  onChange,
}: Readonly<{
  label: string;
  value: number | string;
  invalid: boolean;
  describedBy: string | undefined;
  edited: boolean;
  onChange: (next: number | string) => void;
}>) {
  // Until the box is left, 90 isn't turned into 1m30s under the cursor.
  const [typed, setTyped] = useState<string | null>(null);
  const written = typeof value === "number" ? formatExactDuration(value) : value;
  return (
    <SettingInput
      aria-label={label}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
      value={typed !== null && parseCoreDuration(typed) === value ? typed : written}
      {...editMark(edited)}
      onChange={(e) => {
        setTyped(e.target.value);
        onChange(parseCoreDuration(e.target.value) ?? e.target.value);
      }}
      onBlur={() => setTyped(null)}
    />
  );
}

function LookupPolicySections({
  draft,
  saved,
  effective,
  defaultsReady,
  defaultsLoading,
  defaultsError,
  onRetryDefaults,
  bundles,
  bundlesState,
  fieldErrors,
  onSetStored,
  onResetStored,
}: Readonly<{
  draft: LookupIntentDraft;
  saved?: LookupIntentDraft;
  effective: Record<string, unknown>;
  defaultsReady: boolean;
  defaultsLoading: boolean;
  defaultsError: string;
  onRetryDefaults?: () => void;
  bundles: readonly BundleDef[] | undefined;
  bundlesState?: LookupChoiceQueryState;
  fieldErrors: Record<string, string>;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onResetStored: (path: readonly string[]) => void;
}>) {
  const beforeMs = numString(readEffectiveValue(draft.stored, effective, ["before_answer_timeout_ms"]), 150);
  const afterMs = numString(readEffectiveValue(draft.stored, effective, ["after_answer_timeout_ms"]), 10_000);
  const failMode = asString(readEffectiveValue(draft.stored, effective, ["fail_mode"])) === "closed" ? "closed" : "open";
  const retries = readEffectiveValue(draft.stored, effective, ["retries"]) !== false;

  const includeOverridden = hasNested(draft.stored, ["scope", "include_bundles"]);
  const excludeOverridden = hasNested(draft.stored, ["scope", "exclude_bundles"]);
  const includeBundles = stringList(readEffectiveValue(draft.stored, effective, ["scope", "include_bundles"]));
  const excludeBundles = stringList(readEffectiveValue(draft.stored, effective, ["scope", "exclude_bundles"]));

  const qtypesRaw = readEffectiveValue(draft.stored, effective, ["scope", "qtypes"]);
  const qtypesOverridden = hasNested(draft.stored, ["scope", "qtypes"]);

  const beforeError = fieldErrors["settings.before_answer_timeout_ms"] ?? fieldErrors.before_answer_timeout_ms;
  const afterError = fieldErrors.after_answer_timeout_ms;
  const timeoutsError = fieldErrors.timeouts;
  const cacheSectionError = fieldErrors.cache ?? fieldErrors["cache.max_mib"];
  const scopeError = fieldErrors["settings.scope"] ?? fieldErrors.scope;
  const qtypesError = fieldErrors["scope.qtypes"];
  const defaultSource = draft.preset ? "Preset" : "Picket default";
  const edited = (path: readonly string[]) => isEdited(saved, draft, path);
  // A plugin is asked after the answer only.
  const beforeAnswer = hasOwnLookupForm(draft.module);
  const resetFor = (path: readonly string[]) => (hasNested(draft.stored, path) ? () => onResetStored(path) : undefined);
  /** What a folded group says of the values set here in place of the inherited ones. */
  const overriddenIn = (paths: readonly (readonly string[])[]) => {
    const count = paths.filter((path) => hasNested(draft.stored, path)).length;
    return count > 0 ? `${count} overridden` : undefined;
  };

  return (
    <>
      <SettingsGroup
        title="Timeouts & failure handling"
        icon={Timer}
        summary={overriddenIn([
          ["after_answer_timeout_ms"],
          ...(beforeAnswer ? [["before_answer_timeout_ms"], ["fail_mode"], ["retries"]] : []),
        ])}
        open={beforeError || afterError || timeoutsError ? true : undefined}
      >
        {beforeAnswer && (
          <>
            <InheritedField
              inline
              label="Before-answer timeout (ms)"
              help="How long a device waits for this provider before its answer goes out, where a profile asks before answering. All providers are asked at the same time, so the slowest one sets the wait." reset={resetFor(["before_answer_timeout_ms"])}>
              <SettingInput
                aria-label="Before-answer timeout (ms)"
                aria-invalid={beforeError || timeoutsError ? true : undefined}
                aria-describedby={beforeError ? "lookup-before-timeout-error" : undefined}
                type="number"
                min={BEFORE_TIMEOUT_MIN}
                max={BEFORE_TIMEOUT_MAX}
                step={1}
                value={beforeMs}
                {...editMark(edited(["before_answer_timeout_ms"]))}
                onChange={(e) => onSetStored(["before_answer_timeout_ms"], numberValue(e.target.value))}
              />
            </InheritedField>
            <FieldError id="lookup-before-timeout-error" message={beforeError} />
          </>
        )}
        <InheritedField
          inline
          label="Background timeout (ms)"
          help="Limits how long a provider request can run. A lookup can continue in the background after the gateway answers the client."
          reset={resetFor(["after_answer_timeout_ms"])}
        >
          <SettingInput
            aria-label="Background timeout (ms)"
            aria-invalid={afterError || timeoutsError ? true : undefined}
            aria-describedby={afterError ? "lookup-after-timeout-error" : undefined}
            type="number"
            min={AFTER_TIMEOUT_MIN}
            max={AFTER_TIMEOUT_MAX}
            step={1}
            value={afterMs}
            {...editMark(edited(["after_answer_timeout_ms"]))}
            onChange={(e) => onSetStored(["after_answer_timeout_ms"], numberValue(e.target.value))}
          />
        </InheritedField>
        <FieldError id="lookup-after-timeout-error" message={afterError} />
        <FieldError message={timeoutsError} />
        {beforeAnswer && (
          <>
            <InheritedField
              inline
              label="On before-answer timeout or error"
              help="Whether a name goes through or is blocked when the provider gives no verdict in time." reset={resetFor(["fail_mode"])}>
              <Choice
                label="Failure mode"
                value={failMode}
                edited={edited(["fail_mode"])}
                options={options(LOOKUP_FAIL_MODE)}
                onChange={(v) => onSetStored(["fail_mode"], v)}
              />
            </InheritedField>
            <p className="hint">
              Fail closed blocks before-answer timeouts, errors, and unknown verdicts using the profile’s configured block
              response, not SERVFAIL.
            </p>
            <InheritedField inline label="Retry failed before-answer checks" reset={resetFor(["retries"])}>
              <Toggle
                inline
                label="Retry failed before-answer checks"
                value={retries}
                edited={edited(["retries"])}
                onChange={(v) => onSetStored(["retries"], v)}
              />
            </InheritedField>
            <p className="hint">
              When a before-answer check fails, Core checks the name again in the background. After-answer checks are
              retried whatever this says.
            </p>
          </>
        )}
      </SettingsGroup>

      <SettingsGroup
        title="Verdict cache lifetimes"
        icon={Database}
        summary={overriddenIn(CACHE_TTL_FIELDS.map(({ key }) => ["cache", key]))}
        open={cacheSectionError || CACHE_TTL_FIELDS.some(({ key }) => fieldErrors[`cache.${key}`]) ? true : undefined}
      >
        <p className="hint">How long a verdict is used again without asking, such as 1d, 6h or 90s: up to 30d, and 0 keeps nothing.</p>
        {CACHE_TTL_FIELDS.map(({ key, label, fallback }) => {
          const value = readEffectiveValue(draft.stored, effective, ["cache", key]);
          const err = fieldErrors[`cache.${key}`];
          const errId = `lookup-cache-${key}-error`;
          return (
            <div key={key}>
              <InheritedField inline label={label} reset={resetFor(["cache", key])}>
                <SecondsInput
                  label={label}
                  value={typeof value === "number" || typeof value === "string" ? value : fallback}
                  invalid={Boolean(err || cacheSectionError)}
                  describedBy={err ? errId : undefined}
                  edited={edited(["cache", key])}
                  onChange={(next) => onSetStored(["cache", key], next)}
                />
              </InheritedField>
              <FieldError id={errId} message={err} />
            </div>
          );
        })}
        <FieldError message={cacheSectionError} />
      </SettingsGroup>

      <Section title="Scope">
        {defaultsLoading && (
          <Note title="Loading inherited defaults">
            <Loading layout="text">Resolving default scope and settings from Core…</Loading>
          </Note>
        )}
        {defaultsError && (
          <Note
            severity="warning"
            title="Could not resolve default settings"
            action={
              onRetryDefaults ? (
                <button type="button" className="text-link" onClick={onRetryDefaults}>
                  Retry
                </button>
              ) : undefined
            }
          >
            <p>{defaultsError}</p>
          </Note>
        )}
        <ChoiceLoadErrorNote title="Could not load bundles" state={bundlesState} />
        <ScopeBundlePicker
          title="Only check names in"
          help="Only names in these bundles are looked up. With none chosen, every name is, except those below."
          selected={includeBundles}
          overridden={includeOverridden}
          edited={edited(["scope", "include_bundles"])}
          source={defaultSource}
          loading={!defaultsReady && !includeOverridden}
          bundles={bundles}
          error={fieldErrors["scope.include_bundles"]}
          onChange={(next) => onSetStored(["scope", "include_bundles"], next)}
          onReset={() => onResetStored(["scope", "include_bundles"])}
        />
        <ScopeBundlePicker
          title="Never send names in"
          help="Names in these bundles are never sent to this provider."
          selected={excludeBundles}
          overridden={excludeOverridden}
          edited={edited(["scope", "exclude_bundles"])}
          source={defaultSource}
          loading={!defaultsReady && !excludeOverridden}
          bundles={bundles}
          error={fieldErrors["scope.exclude_bundles"]}
          onChange={(next) => onSetStored(["scope", "exclude_bundles"], next)}
          onReset={() => onResetStored(["scope", "exclude_bundles"])}
        />
        <InheritedField
          inline
          label="Query types"
          help="The client query types that can start a new lookup. Other types can still match a cached block. With none chosen, there are no new lookups. For a type that is not listed, type TYPE and its number."
          source={defaultSource}
          reset={qtypesOverridden ? () => onResetStored(["scope", "qtypes"]) : undefined}
        >
          <MultiChoice
            label="Query types"
            noun="query types"
            options={QTYPE_OPTIONS}
            value={Array.isArray(qtypesRaw) ? stringList(qtypesRaw) : DEFAULT_QTYPES}
            disabled={!defaultsReady && !qtypesOverridden}
            edited={edited(["scope", "qtypes"])}
            other={(text) => /^TYPE\d{1,5}$/i.exec(text)?.[0].toUpperCase()}
            onChange={(next) => onSetStored(["scope", "qtypes"], next)}
          />
        </InheritedField>
        <FieldError id="lookup-scope-qtypes-error" message={qtypesError} />
        <FieldError message={scopeError} />
      </Section>
    </>
  );
}

export function LookupFormFields({
  draft,
  saved,
  nameField,
  effective,
  isNew,
  defaultsReady = true,
  defaultsLoading = false,
  defaultsError = "",
  onRetryDefaults,
  presetProblem,
  modules,
  modulesState,
  groups,
  groupsState,
  upstreams,
  proxies,
  proxiesState,
  edges = [],
  requireEdges = false,
  bundles,
  bundlesState,
  secrets,
  trustStores,
  fieldErrors,
  onModuleChange,
  onPresetChange,
  onSetStored,
  onResetStored,
  onPatchDraft,
  onTrustStoreChange,
  onClearCachedChange,
  config,
  inherited = {},
  pluginLink,
}: Readonly<{
  draft: LookupIntentDraft;
  saved?: LookupIntentDraft;
  /** The name, for the settings card it shares with the category. */
  nameField?: ReactNode;
  effective: Record<string, unknown>;
  isNew: boolean;
  defaultsReady?: boolean;
  defaultsLoading?: boolean;
  defaultsError?: string;
  onRetryDefaults?: () => void;
  presetProblem?: string;
  modules: LookupModuleInfo[];
  modulesState?: LookupChoiceQueryState;
  groups: UpstreamGroupDef[];
  groupsState?: LookupChoiceQueryState;
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  proxiesState?: LookupChoiceQueryState;
  edges?: EdgeView[];
  requireEdges?: boolean;
  bundles: readonly BundleDef[] | undefined;
  bundlesState?: LookupChoiceQueryState;
  secrets: SecretView[];
  trustStores: readonly TrustStoreDef[] | undefined;
  fieldErrors: Record<string, string>;
  onModuleChange: (mod: string) => void;
  onPresetChange: (next: PresetRef | null, debounce?: boolean) => void;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onResetStored: (path: readonly string[]) => void;
  onPatchDraft: (patch: Partial<LookupIntentDraft>) => void;
  onTrustStoreChange: (trustStore: string | null) => void;
  /** None for a copy, which has no cached verdicts yet. */
  onClearCachedChange?: (clear: boolean) => void;
  /** The settings of the module in use, as Core merged them when they were read. A new provider has the inherited ones. */
  config?: Record<string, unknown>;
  /** What the settings of the module are without the provider's own. */
  inherited?: Record<string, unknown>;
  /** Leads to the page of the provider's plugin. */
  pluginLink?: LinkProps;
}>) {
  const dnsPresets = modules.find((m) => m.id === "dns")?.presets ?? [];
  const category = asString(readEffectiveValue(draft.stored, effective, ["category"])) || "security";

  const categoryField = (
    <InheritedField
      inline
      label="Category"
          help={FIELD_HELP.category}
      source={draft.preset ? "Preset" : "Picket default"}
      reset={hasNested(draft.stored, ["category"]) ? () => onResetStored(["category"]) : undefined}
    >
      <Choice
        label="Category"
        value={category}
        edited={isEdited(saved, draft, ["category"])}
        options={[
          { value: "security", label: "Security" },
          { value: "privacy", label: "Privacy" },
          { value: "mixed", label: "Mixed" },
        ]}
        onChange={(v) => onSetStored(["category"], v)}
      />
    </InheritedField>
  );

  const routeFields = (
    <LookupRouteFields
      draft={draft}
      effective={effective}
      groups={groups}
      groupsState={groupsState}
      upstreams={upstreams}
      proxies={proxies}
      proxiesState={proxiesState}
      edges={edges}
      requireEdges={requireEdges}
      trustStores={trustStores}
      fieldErrors={fieldErrors}
      onSetStored={onSetStored}
      onResetStored={onResetStored}
      onTrustStoreChange={onTrustStoreChange}
    />
  );

  return (
    <>
      {isNew && (
        <Field label="Module" help="How the provider is asked: dns sends a DNS query to a filtering resolver, http_json asks a web service, and a plugin asks the service that it was made for.">
          <Choice
            label="Module"
            value={draft.module}
            options={[
              { value: "dns", label: "DNS resolver lookup (dns)" },
              { value: "http_json", label: "HTTP JSON API (http_json)" },
              // One that waits can't check a new provider's settings.
              ...moduleChoices(modules.filter((m) => m.plugin && !m.waiting)),
            ]}
            onChange={onModuleChange}
          />
        </Field>
      )}

      {isNew ? (
        categoryField
      ) : (
        <Section title="Lookup provider settings">
          {nameField}
          {categoryField}
        </Section>
      )}

      {draft.module === "dns" && (
        <DnsLookupSection
          draft={draft}
          effective={effective}
          dnsPresets={dnsPresets}
          modulesState={modulesState}
          presetProblem={presetProblem}
          groups={groups}
          groupsState={groupsState}
          upstreams={upstreams}
          proxies={proxies}
          edges={edges}
          requireEdges={requireEdges}
          fieldErrors={fieldErrors}
          onSetStored={onSetStored}
          onResetStored={onResetStored}
          onRulesChange={(rulesDraft) => onPatchDraft({ rulesDraft })}
          onPresetChange={onPresetChange}
        />
      )}
      {draft.module === "http_json" && (
        <HttpConfigEditor
          draft={draft}
          effective={effective}
          secrets={secrets}
          fieldErrors={fieldErrors}
          onSetStored={onSetStored}
          onHeadersChange={(headersDraft) => onPatchDraft({ headersDraft })}
        >
          {routeFields}
        </HttpConfigEditor>
      )}
      {!hasOwnLookupForm(draft.module) && (
        <PluginLookupSection
          draft={draft}
          config={config ?? inherited}
          inherited={inherited}
          isNew={isNew}
          module={modules.find((m) => m.id === draft.module)}
          modulesState={modulesState}
          pluginLink={pluginLink}
          fieldErrors={fieldErrors}
          onChange={(pluginDraft) => onPatchDraft({ pluginDraft })}
        >
          {routeFields}
        </PluginLookupSection>
      )}

      {hasOwnLookupForm(draft.module) && (
        <SelfTestEditorSection
          draft={draft}
          effective={effective}
          fieldErrors={fieldErrors}
          onPatchDraft={onPatchDraft}
          onResetStored={onResetStored}
        />
      )}

      <LookupPolicySections
        draft={draft}
        saved={saved}
        effective={effective}
        defaultsReady={defaultsReady}
        defaultsLoading={defaultsLoading}
        defaultsError={defaultsError}
        onRetryDefaults={onRetryDefaults}
        bundles={bundles}
        bundlesState={bundlesState}
        fieldErrors={fieldErrors}
        onSetStored={onSetStored}
        onResetStored={onResetStored}
      />

      {!isNew && onClearCachedChange && (
        <Section title="Cached verdicts">
          <Toggle
            label="Clear cached verdicts on save"
            help="Advance the cache generation so Core and gateways re-evaluate names under the updated configuration."
            value={draft.clearCachedOnSave}
            onChange={onClearCachedChange}
          />
        </Section>
      )}
    </>
  );
}
