import { useContext, useMemo, useState, type ReactNode } from "react";
import { ArrowDown, ArrowUp, Plus, Trash2, X } from "lucide-react";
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
import { matchesPattern } from "@/lib/schema";
import { LOOKUP_FAIL_MODE, options } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  ClearErrorContext,
  InheritedField,
  Note,
  Section,
  SettingInput,
  SettingLabel,
  Toggle,
  editMark,
  type Dependency,
} from "../../console/primitives";
import {
  PLAIN_DNS_LOOKUP_WARNING,
  classifyLiveDnsGroups,
  encryptedGroupUnavailableReason,
  isPlainDnsGroup,
  lookupGroupUnavailableReason,
  proxyReachabilityProblem,
} from "./dns-groups";
import { Loading } from "./loading";
import { asRecord, asString, generateRuleUuidHex, omitKey } from "./helpers";
import { NestedCreateDialog } from "./nested-create";
import { isSelectableSecret, secretDisplayName } from "./references";
import type { WriteFeedback } from "./write-feedback";

export type LookupPresetInfo = LookupModuleInfo["presets"][number];

export interface LookupPresetRef {
  id: string;
  params: Record<string, unknown>;
}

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
  module: "dns" | "http_json";
  preset: LookupPresetRef | null;
  trustStore: string | null | undefined;
  stored: Record<string, unknown>;
  clearCachedOnSave: boolean;
  rulesDraft?: DnsRuleDraft[];
  headersDraft?: HeaderDraft[];
  qtypesDraft?: string;
  selfTestDraft?: SelfTestDraft;
}

export interface DnsRuleDraft {
  id: string;
  verdict: "block" | "clean" | "unknown";
  reason: string;
  rcode: string;
  ede: string;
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
const QTYPE_RE = /^[A-Z0-9-]{1,10}$/;
const MAX_HTTP_HEADERS = 32;
const BEFORE_TIMEOUT_MIN = 1;
const BEFORE_TIMEOUT_MAX = 10_000;
const AFTER_TIMEOUT_MIN = 1;
const AFTER_TIMEOUT_MAX = 120_000;
const CACHE_TTL_MIN = 0;
const CACHE_TTL_MAX = 2_592_000;

const CACHE_TTL_FIELDS: ReadonlyArray<{ key: string; label: string; fallback: number }> = [
  { key: "block_ttl_s", label: "Block verdict lifetime (seconds)", fallback: 86_400 },
  { key: "clean_ttl_s", label: "Clean verdict lifetime (seconds)", fallback: 21_600 },
  { key: "unknown_ttl_s", label: "Unknown verdict lifetime (seconds)", fallback: 60 },
  { key: "error_ttl_s", label: "Error cache lifetime (seconds)", fallback: 30 },
];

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

function parsePreset(raw: unknown): LookupPresetRef | null {
  const rec = asRecord(raw);
  const id = asString(rec.id);
  if (!id) return null;
  return { id, params: asRecord(rec.params) };
}

export function lookupIntentFromResolved(
  provider: LookupProviderDef,
  resolved: ResolvedView,
): LookupIntentDraft {
  const rawStored = asRecord(resolved.stored);
  const mod = provider.module === "http_json" ? "http_json" : "dns";
  let trustStore: string | null | undefined = provider.trust_store ?? undefined;
  if (Object.hasOwn(rawStored, "trust_store")) {
    trustStore = typeof rawStored.trust_store === "string" ? rawStored.trust_store : null;
  }
  return {
    name: provider.name || provider.id || "",
    module: mod,
    preset: parsePreset(rawStored.preset ?? provider.preset),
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
    qtypesDraft: joined === "scope.qtypes" ? undefined : draft.qtypesDraft,
    selfTestDraft: joined === "config.self_test" ? undefined : draft.selfTestDraft,
  };
}

export function emptyLookupIntent(module: "dns" | "http_json" = "dns"): LookupIntentDraft {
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

function normalizePresetForPayload(preset: LookupPresetRef | null): LookupPresetRef | null {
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

function storedWithQtypes({ stored, qtypesDraft }: LookupIntentDraft): Record<string, unknown> {
  if (qtypesDraft === undefined) return stored;
  return setNested(
    stored,
    ["scope", "qtypes"],
    parseCsv(qtypesDraft).map((s) => s.toUpperCase()),
  );
}

export function buildLookupPayload(id: string, draft: LookupIntentDraft): LookupProviderDef {
  let stored = storedWithQtypes(draft);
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
  const body: Record<string, unknown> = {
    ...stored,
    id,
    name: draft.name.trim(),
    module: draft.module,
    preset: normalizePresetForPayload(draft.preset),
  };
  if (draft.module === "http_json" && draft.trustStore !== undefined) {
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

export type ParsedEde =
  | { kind: "empty" }
  | { kind: "none" }
  | { kind: "codes"; codes: number[] }
  | { kind: "invalid"; message: string };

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
}

function displayBadToken(token: string): string {
  const clean = escapeControl(token);
  return clean.length > 32 ? `${clean.slice(0, 32)}…` : clean;
}

function parseEdeCode(part: string): number | string {
  if (part.toLowerCase() === "none") {
    return 'Use "none" alone or enter numeric EDE codes (0–65535).';
  }
  if (!/^\d+$/.test(part)) {
    return `Invalid EDE entry “${displayBadToken(part)}”. Enter integers 0–65535 or "none".`;
  }
  const code = Number(part);
  if (code > 65535) {
    return `EDE code “${displayBadToken(part)}” must be between 0 and 65535.`;
  }
  return code;
}

export function parseEdeInput(raw: string): ParsedEde {
  const trimmed = raw.trim();
  if (!trimmed) return { kind: "empty" };
  if (trimmed.toLowerCase() === "none") return { kind: "none" };
  const parts = raw.split(",").map((s) => s.trim());
  if (parts.some((p) => p.length === 0)) {
    return { kind: "invalid", message: 'Enter comma-separated EDE codes (0–65535) or "none".' };
  }
  if (parts.length > 64) {
    return { kind: "invalid", message: "Enter at most 64 EDE codes." };
  }
  const codes: number[] = [];
  for (const part of parts) {
    const parsed = parseEdeCode(part);
    if (typeof parsed === "string") return { kind: "invalid", message: parsed };
    codes.push(parsed);
  }
  return { kind: "codes", codes };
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
  preset: LookupPresetRef,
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
    const msg = `Preset “${escapeControl(preset.id)}” does not accept parameter(s): ${unknownKeys.map(escapeControl).join(", ")}.`;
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

function validateDnsRulesDraft(
  rulesDraft: readonly DnsRuleDraft[] | undefined,
  fields: Record<string, string>,
  summaries: string[],
) {
  if (rulesDraft === undefined) return;
  rulesDraft.forEach((rule, index) => {
    const parsed = parseEdeInput(rule.ede);
    if (parsed.kind === "invalid") {
      fields[`config.rules.${index}.ede`] = parsed.message;
      summaries.push(`Rule ${index + 1}: ${parsed.message}`);
    }
  });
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
  validateDnsRulesDraft(draft.rulesDraft, fields, summaries);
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
  validateSelfTestDraft(draft, effective, fields, summaries);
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
  for (const spec of CACHE_TTL_FIELDS) {
    validateStoredIntegerBound({
      stored: draft.stored,
      path: ["cache", spec.key],
      min: CACHE_TTL_MIN,
      max: CACHE_TTL_MAX,
      label: spec.label,
      fieldKey: `cache.${spec.key}`,
      fields,
      summaries,
    });
  }
  if (draft.qtypesDraft !== undefined) {
    const badQtype = parseCsv(draft.qtypesDraft)
      .map((q) => q.toUpperCase())
      .find((q) => !QTYPE_RE.test(q));
    if (badQtype) {
      const msg = `“${displayBadToken(badQtype)}” is not a valid query type (for example A, AAAA, HTTPS or TYPE65).`;
      addFieldError(fields, "scope.qtypes", msg);
      summaries.push(msg);
    }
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
  } else {
    validateHttpDraft(draft, effective, options, fields, summaries);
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
  module: "dns" | "http_json",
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
  module: "dns" | "http_json",
  headers: readonly HeaderDraft[] | undefined,
  out: Record<string, string>,
) {
  if (entity === "upstream_group" && field === "proxy") {
    addFieldError(out, module === "dns" ? "config.servers.group" : "dns_group", message);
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
  module: "dns" | "http_json",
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
    const edeRaw = when.ede;
    const edeText = typeof edeRaw === "string" ? edeRaw : csvFromUnknown(edeRaw);
    let soaVal: DnsRuleDraft["soa"] = "";
    if (when.soa === true) soaVal = "true";
    else if (when.soa === false) soaVal = "false";
    const verdict = rec.verdict === "clean" || rec.verdict === "unknown" ? rec.verdict : "block";
    return {
      id: asString(rec.id) || generateRuleUuidHex(),
      verdict,
      reason: asString(rec.reason),
      rcode: csvFromUnknown(when.rcode),
      ede: edeText,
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
    const rcodes = parseCsv(r.rcode).map((s) => s.toUpperCase());
    if (rcodes.length > 0) when.rcode = rcodes;
    const ede = parseEdeInput(r.ede);
    if (ede.kind === "none") {
      when.ede = "none";
    } else if (ede.kind === "codes") {
      when.ede = ede.codes;
    } else if (ede.kind === "invalid") {
      // Preserve raw invalid text so serialization never silently drops bad EDE entries.
      when.ede = r.ede.trim();
    }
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
  return saved !== undefined && !sameJson(getNested(storedWithQtypes(draft), path), getNested(saved.stored, path));
}

function stringList(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

function moveRule(rules: DnsRuleDraft[], from: number, to: number): DnsRuleDraft[] {
  if (from < 0 || from >= rules.length || to < 0 || to >= rules.length || from === to) return rules;
  const next = [...rules];
  const [moved] = next.splice(from, 1);
  if (!moved) return rules;
  next.splice(to, 0, moved);
  return next;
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

function DnsRuleCard({
  rule,
  index,
  total,
  edeError,
  onPatch,
  onMove,
  onRemove,
}: Readonly<{
  rule: DnsRuleDraft;
  index: number;
  total: number;
  edeError?: string;
  onPatch: (patch: Partial<DnsRuleDraft>) => void;
  onMove: (to: number) => void;
  onRemove: () => void;
}>) {
  const num = index + 1;
  return (
    <div className="live-subcard">
      <div className="provider-order">
        <span>
          <strong>Rule {num}</strong>
        </span>
        {total > 1 && (
          <>
            <button
              type="button"
              className="icon"
              aria-label={`Move rule ${num} up`}
              disabled={index === 0}
              onClick={() => onMove(index - 1)}
            >
              <ArrowUp size={14} />
            </button>
            <button
              type="button"
              className="icon"
              aria-label={`Move rule ${num} down`}
              disabled={index === total - 1}
              onClick={() => onMove(index + 1)}
            >
              <ArrowDown size={14} />
            </button>
          </>
        )}
        <button
          type="button"
          className="icon"
          aria-label={`Remove rule ${num}`}
          onClick={onRemove}
        >
          <Trash2 size={14} />
        </button>
      </div>
      <div className="field">
        <span>Verdict</span>
        <Choice
          label={`Rule ${num} verdict`}
          value={rule.verdict}
          options={[
            { value: "block", label: "Block" },
            { value: "clean", label: "Clean" },
            { value: "unknown", label: "Unknown" },
          ]}
          onChange={(v) => onPatch({ verdict: v as DnsRuleDraft["verdict"] })}
        />
      </div>
      <div className="field">
        <label htmlFor={`rule-${rule.id}-reason`}>Match reason</label>
        <input
          id={`rule-${rule.id}-reason`}
          aria-label={`Rule ${num} reason`}
          placeholder="Optional readable reason (e.g. Quad9 malware block)"
          value={rule.reason}
          onChange={(e) => onPatch({ reason: e.target.value })}
        />
      </div>
      <div className="field">
        <label htmlFor={`rule-${rule.id}-rcode`}>Response code (RCODE)</label>
        <input
          id={`rule-${rule.id}-rcode`}
          aria-label={`Rule ${num} rcode`}
          placeholder="NOERROR, NXDOMAIN, SERVFAIL, REFUSED"
          value={rule.rcode}
          onChange={(e) => onPatch({ rcode: e.target.value })}
        />
      </div>
      <div className="field">
        <label htmlFor={`rule-${rule.id}-ede`}>Extended DNS error (EDE)</label>
        <input
          id={`rule-${rule.id}-ede`}
          aria-label={`Rule ${num} ede`}
          aria-invalid={edeError ? true : undefined}
          aria-describedby={edeError ? `rule-${rule.id}-ede-error` : undefined}
          placeholder="15, 16 or none"
          value={rule.ede}
          onChange={(e) => onPatch({ ede: e.target.value })}
        />
        {edeError && (
          <span id={`rule-${rule.id}-ede-error`} className="field-error" role="alert">
            {edeError}
          </span>
        )}
      </div>
      <div className="field">
        <label htmlFor={`rule-${rule.id}-ede-text`}>EDE text contains</label>
        <input
          id={`rule-${rule.id}-ede-text`}
          aria-label={`Rule ${num} EDE text`}
          placeholder="Optional phrase in EDE extra text (case-insensitive)"
          value={rule.ede_text}
          onChange={(e) => onPatch({ ede_text: e.target.value })}
        />
      </div>
      <div className="field">
        <label htmlFor={`rule-${rule.id}-answers`}>All answers in (IP/CIDR)</label>
        <input
          id={`rule-${rule.id}-answers`}
          aria-label={`Rule ${num} answers`}
          placeholder="0.0.0.0, ::/128"
          value={rule.answers_in}
          onChange={(e) => onPatch({ answers_in: e.target.value })}
        />
      </div>
      <div className="field">
        <label htmlFor={`rule-${rule.id}-cname-suffix`}>CNAME suffix</label>
        <input
          id={`rule-${rule.id}-cname-suffix`}
          aria-label={`Rule ${num} CNAME suffix`}
          placeholder="blockpage.example, sinkhole.example"
          value={rule.cname_suffix}
          onChange={(e) => onPatch({ cname_suffix: e.target.value })}
        />
      </div>
      <div className="field">
        <span>Authority SOA</span>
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
      </div>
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
  const rulesError =
    fieldErrors["config.rules"] ??
    (fieldErrors.config && /\b(?:rules|ede)\b/i.test(fieldErrors.config) ? fieldErrors.config : undefined);

  function updateRules(next: DnsRuleDraft[]) {
    clearError?.();
    onChange(next);
  }

  return (
    <Section
      title="Verdict rules"
      action={
        overridden && canReset ? (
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
        ) : undefined
      }
    >
      <p>Checked in order; first rule whose conditions all match wins. DNS rules carry readable match reasons without manual scores.</p>
      {rules.map((rule, i) => (
        <DnsRuleCard
          key={rule.id}
          rule={rule}
          index={i}
          total={rules.length}
          edeError={fieldErrors[`config.rules.${i}.ede`]}
          onPatch={(patch) => updateRules(rules.map((r, idx) => (idx === i ? { ...r, ...patch } : r)))}
          onMove={(to) => updateRules(moveRule(rules, i, to))}
          onRemove={() => updateRules(rules.filter((_, idx) => idx !== i))}
        />
      ))}
      {rulesError && (
        <span className="field-error" role="alert">
          {rulesError}
        </span>
      )}
      {rules.length < 32 && (
        <button
          type="button"
          className="text-link"
          onClick={() =>
            updateRules([
              ...rules,
              {
                id: generateRuleUuidHex(),
                verdict: "block",
                reason: "",
                rcode: "",
                ede: "",
                ede_text: "",
                answers_in: "",
                cname_suffix: "",
                soa: "",
              },
            ])
          }
        >
          <Plus size={14} /> Add rule
        </button>
      )}
    </Section>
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
    <div className="field">
      <span>Headers (use ${"{secret:name}"} for credentials resolved on the server)</span>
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
            {rowError && (
              <span id={errId} className="field-error" role="alert">
                {rowError}
              </span>
            )}
          </div>
        );
      })}
      {headersError && (
        <span className="field-error" role="alert">
          {headersError}
        </span>
      )}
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
    </div>
  );
}

function HttpConfigEditor({
  draft,
  effective,
  groups,
  groupsState,
  upstreams,
  proxies,
  proxiesState,
  edges,
  requireEdges,
  secrets,
  trustStores,
  fieldErrors,
  onSetStored,
  onResetStored,
  onHeadersChange,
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
  secrets: SecretView[];
  trustStores: TrustStoreDef[];
  fieldErrors: Record<string, string>;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onResetStored: (path: readonly string[]) => void;
  onHeadersChange: (headers: HeaderDraft[]) => void;
  onTrustStoreChange: (trustStore: string | null) => void;
}>) {
  const method = asString(readEffectiveValue(draft.stored, effective, ["config", "method"])) || "GET";
  const url = asString(readEffectiveValue(draft.stored, effective, ["config", "url"]));
  const headers: HeaderDraft[] =
    draft.headersDraft ?? headerDraftsFromRaw(readEffectiveValue(draft.stored, effective, ["config", "headers"]));
  const verdictPath = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "path"]));
  const verdictBlockIf = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "block_if"]));
  const verdictCleanIf = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "clean_if"]));
  const proxy = asString(readEffectiveValue(draft.stored, effective, ["proxy"]));
  const dnsGroup = asString(readEffectiveValue(draft.stored, effective, ["dns_group"]));

  const urlError = fieldErrors["config.url"] ?? fieldErrors.url;
  const verdictPathError = fieldErrors["config.verdict.path"];
  const verdictBlockError = fieldErrors["config.verdict.block_if"];
  const verdictCleanError = fieldErrors["config.verdict.clean_if"];
  const verdictError = fieldErrors["config.verdict"];
  const generalConfigError = fieldErrors.config;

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
    <Section title="HTTP JSON request">
      <div className="field">
        <span>HTTP method</span>
        <Choice
          label="HTTP method"
          value={method}
          options={[
            { value: "GET", label: "GET" },
            { value: "POST", label: "POST" },
          ]}
          onChange={(v) => onSetStored(["config", "method"], v)}
        />
      </div>
      <div className="field">
        <label htmlFor="http-lookup-url">URL template</label>
        <input
          id="http-lookup-url"
          aria-label="URL template"
          aria-invalid={urlError ? true : undefined}
          aria-describedby={urlError ? "http-lookup-url-error" : undefined}
          required
          placeholder="https://api.example.net/v1/domain/{domain}"
          value={url}
          onChange={(e) => onSetStored(["config", "url"], e.target.value)}
        />
        {urlError && (
          <span id="http-lookup-url-error" className="field-error" role="alert">
            {urlError}
          </span>
        )}
      </div>

      <HttpHeadersEditor
        headers={headers}
        secrets={secrets}
        fieldErrors={fieldErrors}
        onHeadersChange={onHeadersChange}
        onOpenNested={setNestedReq}
      />

      <div className="field">
        <label htmlFor="verdict-path">Verdict JSONPath</label>
        <input
          id="verdict-path"
          aria-label="Verdict JSONPath"
          aria-invalid={verdictPathError ? true : undefined}
          aria-describedby={verdictPathError ? "verdict-path-error" : undefined}
          required
          placeholder="$.risk_score"
          value={verdictPath}
          onChange={(e) => onSetStored(["config", "verdict", "path"], e.target.value)}
        />
        {verdictPathError && (
          <span id="verdict-path-error" className="field-error" role="alert">
            {verdictPathError}
          </span>
        )}
      </div>
      <div className="field">
        <label htmlFor="verdict-block-if">Block condition</label>
        <input
          id="verdict-block-if"
          aria-label="Block condition"
          aria-invalid={verdictBlockError || verdictError ? true : undefined}
          aria-describedby={verdictBlockError ? "verdict-block-if-error" : undefined}
          placeholder='>= 7.0 or == "malicious"'
          value={verdictBlockIf}
          onChange={(e) => {
            onSetStored(["config", "verdict", "block_if"], e.target.value.length > 0 ? e.target.value : null);
          }}
        />
        {verdictBlockError && (
          <span id="verdict-block-if-error" className="field-error" role="alert">
            {verdictBlockError}
          </span>
        )}
      </div>
      <div className="field">
        <label htmlFor="verdict-clean-if">Clean condition</label>
        <input
          id="verdict-clean-if"
          aria-label="Clean condition"
          aria-invalid={verdictCleanError || verdictError ? true : undefined}
          aria-describedby={verdictCleanError ? "verdict-clean-if-error" : undefined}
          placeholder="< 4.0"
          value={verdictCleanIf}
          onChange={(e) => {
            onSetStored(["config", "verdict", "clean_if"], e.target.value.length > 0 ? e.target.value : null);
          }}
        />
        {verdictCleanError && (
          <span id="verdict-clean-if-error" className="field-error" role="alert">
            {verdictCleanError}
          </span>
        )}
      </div>
      {verdictError && (
        <span className="field-error" role="alert">
          {verdictError}
        </span>
      )}
      {generalConfigError && (
        <span className="field-error" role="alert">
          {generalConfigError}
        </span>
      )}

      <ChoiceLoadErrorNote title="Could not load proxies" state={proxiesState} />
      <InheritedField
        inline
        label="Outbound proxy"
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
      {fieldErrors.proxy && <span className="field-error" role="alert">{fieldErrors.proxy}</span>}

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
        help="By default, Core uses its own resolver. A gateway uses the upstream group with the ID “cloudflare” if one of its profiles uses that group, otherwise the first group it has."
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
      {fieldErrors.dns_group && <span className="field-error" role="alert">{fieldErrors.dns_group}</span>}

      <div className="field">
        <span>Trust store</span>
        <Choice
          label="Trust store"
          value={draft.trustStore ?? ""}
          options={[
            { value: "", label: "Public roots (Mozilla)" },
            ...trustStores.map((ts) => ({ value: ts.id, label: escapeControl(ts.name || ts.id) })),
          ]}
          create={{ page: "stores", open: setNestedReq }}
          onChange={(v) => onTrustStoreChange(v || null)}
        />
      </div>
      {fieldErrors.trust_store && <span className="field-error" role="alert">{fieldErrors.trust_store}</span>}
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </Section>
  );
}

function ScopeBundlePicker({
  title,
  selected,
  overridden,
  edited,
  source,
  disabled,
  bundles,
  error,
  emptyOverrideText,
  onChange,
  onReset,
}: Readonly<{
  title: string;
  selected: string[];
  overridden: boolean;
  edited: boolean;
  source: string;
  disabled: boolean;
  bundles: BundleDef[];
  error?: string;
  emptyOverrideText: string;
  onChange: (next: string[]) => void;
  onReset?: () => void;
}>) {
  const clearError = useContext(ClearErrorContext);
  const available = bundles.filter((b) => b.id && !selected.includes(b.id));

  function update(next: string[]) {
    clearError?.();
    onChange(next);
  }

  return (
    <InheritedField
      label={title}
      source={source}
      reset={overridden && onReset ? () => {
        clearError?.();
        onReset();
      } : undefined}
    >
      {selected.length > 0 ? (
        <div className="live-chip-row">
          {selected.map((id) => {
            const b = bundles.find((x) => x.id === id);
            return (
              <span key={id} className="live-chip">
                {escapeControl(b?.name || id)}
                <button
                  type="button"
                  className="icon"
                  disabled={disabled}
                  aria-label={`Remove ${b?.name || id} from ${title}`}
                  onClick={() => update(selected.filter((x) => x !== id))}
                >
                  <X size={12} />
                </button>
              </span>
            );
          })}
        </div>
      ) : (
        <p className="hint">{emptyBundleListHint(overridden, emptyOverrideText, disabled)}</p>
      )}
      {available.length > 0 && (
        <Choice
          label={`Add to ${title}`}
          inherited="Add bundle…"
          value=""
          disabled={disabled}
          edited={edited}
          options={available.map((b) => ({
            value: b.id ?? "",
            label: escapeControl(b.name || b.id || ""),
          }))}
          unavailable={(id) => {
            const b = bundles.find((x) => x.id === id);
            return b ? (scopeRefusal(b) ?? undefined) : undefined;
          }}
          onChange={(id) => {
            if (id) update([...selected, id]);
          }}
        />
      )}
      {error && (
        <span className="field-error" role="alert">
          {error}
        </span>
      )}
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
  preset: LookupPresetRef;
  presetInfo: LookupPresetInfo | undefined;
  presetProblem: string | undefined;
  fieldErrors: Record<string, string>;
  onPresetChange: (next: LookupPresetRef, debounce?: boolean) => void;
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
        const inputId = `lookup-preset-param-${spec.key}`;
        if (spec.options && spec.options.length > 0) {
          return (
            <div key={spec.key} className="field">
              <SettingLabel label={spec.label} help={spec.description} />
              <Choice
                label={spec.label}
                value={currentValue}
                options={spec.options}
                onChange={(v) => updateParam(spec.key, v)}
              />
              {paramErr && (
                <span className="field-error" role="alert">
                  {paramErr}
                </span>
              )}
            </div>
          );
        }
        return (
          <div key={spec.key} className="field">
            <SettingLabel label={spec.label} help={spec.description} htmlFor={inputId} />
            <input
              id={inputId}
              aria-label={spec.label}
              aria-invalid={paramErr ? true : undefined}
              aria-describedby={paramErr ? `${inputId}-error` : undefined}
              required={spec.required}
              placeholder={spec.key === "self_test" ? "Optional domain on your denylist (e.g. blocked.example)" : undefined}
              value={asString(preset.params[spec.key])}
              onChange={(e) => updateParam(spec.key, e.target.value, true)}
            />
            {paramErr && (
              <span id={`${inputId}-error`} className="field-error" role="alert">
                {paramErr}
              </span>
            )}
          </div>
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
  onPresetChange: (next: LookupPresetRef | null, debounce?: boolean) => void;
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
  const presetOptions = useMemo(() => {
    const base = [
      { value: "", label: "Custom (no preset)" },
      ...dnsPresets.map((p) => ({ value: p.id, label: escapeControl(p.title) })),
    ];
    if (presetId && !dnsPresets.some((p) => p.id === presetId)) {
      base.push({ value: presetId, label: `${escapeControl(presetId)} (unknown preset)` });
    }
    return base;
  }, [dnsPresets, presetId]);

  return (
    <>
      <Section title="DNS lookup configuration">
        <ChoiceLoadErrorNote title="Could not load lookup presets" state={modulesState} />
        <div className="field">
          <span>Preset</span>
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
          {!draft.preset && fieldErrors.preset && (
            <span className="field-error" role="alert">
              {fieldErrors.preset}
            </span>
          )}
        </div>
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
        <div className="field">
          <SettingLabel
            label="Upstream group"
            help="Every DNS lookup provider queries a shared upstream group. Transport and resolver addresses come from the group."
          />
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
          {serversError && <span className="field-error" role="alert">{serversError}</span>}
        </div>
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
        {generalConfigError && (
          <span className="field-error" role="alert">
            {generalConfigError}
          </span>
        )}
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
          <div className="field">
            <label htmlFor="selftest-name">Test domain</label>
            <input
              id="selftest-name"
              aria-label="Test domain"
              aria-invalid={nameError || sectionError ? true : undefined}
              aria-describedby={nameError ? "selftest-name-error" : undefined}
              placeholder="malware.testcategory.com"
              value={selfTest.name}
              onChange={(e) => updateSelfTest({ name: e.target.value })}
            />
            {nameError && (
              <span id="selftest-name-error" className="field-error" role="alert">
                {nameError}
              </span>
            )}
          </div>
          <div className="field">
            <span>Expected verdict</span>
            <Choice
              label="Expected verdict"
              value={selfTest.expect}
              options={expectOptions}
              onChange={(expect) => updateSelfTest({ expect })}
            />
            {expectError && (
              <span className="field-error" role="alert">
                {expectError}
              </span>
            )}
          </div>
          <div className="field">
            <label htmlFor="selftest-cron">Schedule (cron)</label>
            <input
              id="selftest-cron"
              aria-label="Self-test schedule"
              aria-invalid={cronError ? true : undefined}
              aria-describedby={cronError ? "selftest-cron-error" : undefined}
              value={selfTest.cron}
              onChange={(e) => updateSelfTest({ cron: e.target.value })}
            />
            {cronError && (
              <span id="selftest-cron-error" className="field-error" role="alert">
                {cronError}
              </span>
            )}
          </div>
        </>
      )}
      {sectionError && (
        <span className="field-error" role="alert">
          {sectionError}
        </span>
      )}
    </Section>
  );
}

function emptyBundleListHint(overridden: boolean, emptyOverrideText: string, disabled: boolean): string {
  if (overridden) return emptyOverrideText;
  return disabled ? "Loading inherited bundles…" : "None (inherited)";
}

function resolveQtypesDisplayText(qtypesDraft: string | undefined, qtypesRaw: unknown, defaultsReady: boolean): string {
  if (qtypesDraft !== undefined) return qtypesDraft;
  if (Array.isArray(qtypesRaw)) return stringList(qtypesRaw).join(", ");
  return defaultsReady ? "A, AAAA, HTTPS, CNAME" : "";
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
  fieldErrors,
  onSetStored,
  onResetStored,
  onPatchDraft,
}: Readonly<{
  draft: LookupIntentDraft;
  saved?: LookupIntentDraft;
  effective: Record<string, unknown>;
  defaultsReady: boolean;
  defaultsLoading: boolean;
  defaultsError: string;
  onRetryDefaults?: () => void;
  bundles: BundleDef[];
  fieldErrors: Record<string, string>;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onResetStored: (path: readonly string[]) => void;
  onPatchDraft: (patch: Partial<LookupIntentDraft>) => void;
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
  const qtypesOverridden = draft.qtypesDraft !== undefined || hasNested(draft.stored, ["scope", "qtypes"]);
  const qtypesText = resolveQtypesDisplayText(draft.qtypesDraft, qtypesRaw, defaultsReady);

  const beforeError = fieldErrors["settings.before_answer_timeout_ms"] ?? fieldErrors.before_answer_timeout_ms;
  const afterError = fieldErrors.after_answer_timeout_ms;
  const timeoutsError = fieldErrors.timeouts;
  const cacheSectionError = fieldErrors.cache ?? fieldErrors["cache.max_mib"];
  const scopeError = fieldErrors["settings.scope"] ?? fieldErrors.scope;
  const qtypesError = fieldErrors["scope.qtypes"];
  const defaultSource = draft.preset ? "Preset" : "Picket default";
  const edited = (path: readonly string[]) => isEdited(saved, draft, path);
  const resetFor = (path: readonly string[]) => (hasNested(draft.stored, path) ? () => onResetStored(path) : undefined);

  return (
    <>
      <Section title="Timeouts & failure handling">
        <Note title="Before-answer budget">
          <p>
            When a profile runs this provider before answering, the effective wait is bounded by the profile’s combined
            before-answer budget (default 150 ms) as well as this provider’s timeout.
          </p>
        </Note>
        <InheritedField inline label="Before-answer timeout (ms)" reset={resetFor(["before_answer_timeout_ms"])}>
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
        {beforeError && (
          <span id="lookup-before-timeout-error" className="field-error" role="alert">
            {beforeError}
          </span>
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
        {afterError && (
          <span id="lookup-after-timeout-error" className="field-error" role="alert">
            {afterError}
          </span>
        )}
        {timeoutsError && (
          <span className="field-error" role="alert">
            {timeoutsError}
          </span>
        )}
        <InheritedField inline label="On before-answer timeout or error" reset={resetFor(["fail_mode"])}>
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
      </Section>

      <Section title="Verdict cache lifetimes">
        <p className="hint">
          Valid range: 0–2,592,000 seconds (up to 30 days). Enter 0 to disable caching for a verdict; use Reset to
          restore the inherited default.
        </p>
        {CACHE_TTL_FIELDS.map(({ key, label, fallback }) => {
          const val = numString(readEffectiveValue(draft.stored, effective, ["cache", key]), fallback);
          const err = fieldErrors[`cache.${key}`];
          const errId = `lookup-cache-${key}-error`;
          return (
            <div key={key}>
              <InheritedField inline label={label} reset={resetFor(["cache", key])}>
                <SettingInput
                  aria-label={label}
                  aria-invalid={err || cacheSectionError ? true : undefined}
                  aria-describedby={err ? errId : undefined}
                  type="number"
                  min={CACHE_TTL_MIN}
                  max={CACHE_TTL_MAX}
                  step={1}
                  value={val}
                  {...editMark(edited(["cache", key]))}
                  onChange={(e) => onSetStored(["cache", key], numberValue(e.target.value))}
                />
              </InheritedField>
              {err && (
                <span id={errId} className="field-error" role="alert">
                  {err}
                </span>
              )}
            </div>
          );
        })}
        {cacheSectionError && (
          <span className="field-error" role="alert">
            {cacheSectionError}
          </span>
        )}
      </Section>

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
        <ScopeBundlePicker
          title="Only check names in (include bundles)"
          selected={includeBundles}
          overridden={includeOverridden}
          edited={edited(["scope", "include_bundles"])}
          source={defaultSource}
          disabled={!defaultsReady && !includeOverridden}
          bundles={bundles}
          error={fieldErrors["scope.include_bundles"]}
          emptyOverrideText="Explicitly empty (overrides inherited include list)"
          onChange={(next) => onSetStored(["scope", "include_bundles"], next)}
          onReset={() => onResetStored(["scope", "include_bundles"])}
        />
        <ScopeBundlePicker
          title="Never send names in (exclude bundles)"
          selected={excludeBundles}
          overridden={excludeOverridden}
          edited={edited(["scope", "exclude_bundles"])}
          source={defaultSource}
          disabled={!defaultsReady && !excludeOverridden}
          bundles={bundles}
          error={fieldErrors["scope.exclude_bundles"]}
          emptyOverrideText="Explicitly empty — overrides inherited exclusions"
          onChange={(next) => onSetStored(["scope", "exclude_bundles"], next)}
          onReset={() => onResetStored(["scope", "exclude_bundles"])}
        />
        <InheritedField
          inline
          label="Query types"
          help="List the client query types that can trigger a new lookup, separated by commas. Other types can still match a cached block. Leave empty to prevent new lookups."
          source={defaultSource}
          reset={qtypesOverridden ? () => onResetStored(["scope", "qtypes"]) : undefined}
        >
          <input
            aria-label="Scope query types"
            aria-invalid={qtypesError || scopeError ? true : undefined}
            aria-describedby={qtypesError ? "lookup-scope-qtypes-error" : undefined}
            disabled={!defaultsReady && !qtypesOverridden}
            placeholder={!defaultsReady && !qtypesOverridden ? "Loading defaults…" : "A, AAAA, HTTPS, CNAME"}
            value={qtypesText}
            {...editMark(edited(["scope", "qtypes"]))}
            onChange={(e) => onPatchDraft({ qtypesDraft: e.target.value })}
          />
        </InheritedField>
        {qtypesOverridden && qtypesText.trim() === "" && (
          <p className="hint">Explicitly empty query type list (overrides default).</p>
        )}
        {qtypesError && (
          <span id="lookup-scope-qtypes-error" className="field-error" role="alert">
            {qtypesError}
          </span>
        )}
        {scopeError && <span className="field-error" role="alert">{scopeError}</span>}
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
  bundles: BundleDef[];
  secrets: SecretView[];
  trustStores: TrustStoreDef[];
  fieldErrors: Record<string, string>;
  onModuleChange: (mod: "dns" | "http_json") => void;
  onPresetChange: (next: LookupPresetRef | null, debounce?: boolean) => void;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onResetStored: (path: readonly string[]) => void;
  onPatchDraft: (patch: Partial<LookupIntentDraft>) => void;
  onTrustStoreChange: (trustStore: string | null) => void;
  onClearCachedChange: (clear: boolean) => void;
}>) {
  const dnsPresets = modules.find((m) => m.id === "dns")?.presets ?? [];
  const category = asString(readEffectiveValue(draft.stored, effective, ["category"])) || "security";

  const categoryField = (
    <InheritedField
      inline
      label="Category"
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

  return (
    <>
      {isNew && (
        <div className="field">
          <span>Module</span>
          <Choice
            label="Module"
            value={draft.module}
            options={[
              { value: "dns", label: "DNS resolver lookup (dns)" },
              { value: "http_json", label: "HTTP JSON API (http_json)" },
            ]}
            onChange={(v) => onModuleChange(v as "dns" | "http_json")}
          />
        </div>
      )}

      {isNew ? (
        categoryField
      ) : (
        <Section title="Lookup provider settings">
          {nameField}
          {categoryField}
        </Section>
      )}

      {draft.module === "dns" ? (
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
      ) : (
        <HttpConfigEditor
          draft={draft}
          effective={effective}
          groups={groups}
          groupsState={groupsState}
          upstreams={upstreams}
          proxies={proxies}
          proxiesState={proxiesState}
          edges={edges}
          requireEdges={requireEdges}
          secrets={secrets}
          trustStores={trustStores}
          fieldErrors={fieldErrors}
          onSetStored={onSetStored}
          onResetStored={onResetStored}
          onHeadersChange={(headersDraft) => onPatchDraft({ headersDraft })}
          onTrustStoreChange={onTrustStoreChange}
        />
      )}

      <SelfTestEditorSection
        draft={draft}
        effective={effective}
        fieldErrors={fieldErrors}
        onPatchDraft={onPatchDraft}
        onResetStored={onResetStored}
      />

      <LookupPolicySections
        draft={draft}
        saved={saved}
        effective={effective}
        defaultsReady={defaultsReady}
        defaultsLoading={defaultsLoading}
        defaultsError={defaultsError}
        onRetryDefaults={onRetryDefaults}
        bundles={bundles}
        fieldErrors={fieldErrors}
        onSetStored={onSetStored}
        onResetStored={onResetStored}
        onPatchDraft={onPatchDraft}
      />

      {!isNew && (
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
