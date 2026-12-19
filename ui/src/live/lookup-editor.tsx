import { useContext, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Plus, Trash2, X } from "lucide-react";
import type {
  BundleDef,
  LookupModuleInfo,
  LookupProviderDef,
  ProxyDef,
  ResolvedView,
  SecretView,
  TrustStoreDef,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import { scopeRefusal } from "@/features/lookup-providers/policy";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  ClearErrorContext,
  InheritedField,
  Note,
  Section,
  SettingInput,
  Toggle,
  editMark,
  type Dependency,
} from "../../console/primitives";
import { classifyLiveDnsGroups, isProxyReachableFromCore } from "./dns-groups";
import { asRecord, asString, generateRuleUuidHex, omitKey } from "./helpers";
import { NestedCreateDialog } from "./nested-create";
import { secretDisplayName } from "./references";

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
  expect: "block" | "clean" | "unknown";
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

const MANAGED_KEYS = new Set([
  "id",
  "name",
  "module",
  "preset",
  "trust_store",
  "cache_generation",
  "last_self_test",
]);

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

function serializeHeaders(headers: HeaderDraft[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of headers) {
    if (h.key.trim()) out[h.key.trim()] = h.value;
  }
  return out;
}

export function buildLookupPayload(id: string, draft: LookupIntentDraft): LookupProviderDef {
  let stored = draft.stored;
  if (draft.rulesDraft !== undefined) {
    stored = setNested(stored, ["config", "rules"], serializeDnsRules(draft.rulesDraft));
  }
  if (draft.headersDraft !== undefined) {
    stored = setNested(stored, ["config", "headers"], serializeHeaders(draft.headersDraft));
  }
  if (draft.qtypesDraft !== undefined) {
    stored = setNested(
      stored,
      ["scope", "qtypes"],
      parseCsv(draft.qtypesDraft).map((s) => s.toUpperCase()),
    );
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
    preset: draft.preset,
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

export function validateLookupDraft(draft: LookupIntentDraft): LookupValidationResult | null {
  if (draft.module !== "dns" || draft.rulesDraft === undefined) return null;
  const fields: Record<string, string> = {};
  const summaries: string[] = [];
  draft.rulesDraft.forEach((rule, index) => {
    const parsed = parseEdeInput(rule.ede);
    if (parsed.kind === "invalid") {
      fields[`config.rules.${index}.ede`] = parsed.message;
      summaries.push(`Rule ${index + 1}: ${parsed.message}`);
    }
  });
  if (summaries.length === 0) return null;
  return { message: summaries.join(" "), fields };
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
  // Core reports DNS config validation issues under field "config" with rules/ede messages.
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

function HttpConfigEditor({
  draft,
  effective,
  groups,
  upstreams,
  proxies,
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
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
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
  const rawHeaders = asRecord(readEffectiveValue(draft.stored, effective, ["config", "headers"]));
  const headers: HeaderDraft[] =
    draft.headersDraft ??
    Object.entries(rawHeaders).map(([key, value], idx) => ({
      id: `stored-${idx}-${key}`,
      key,
      value: typeof value === "string" ? value : "",
    }));
  const verdictPath = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "path"]));
  const verdictBlockIf = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "block_if"]));
  const verdictCleanIf = asString(readEffectiveValue(draft.stored, effective, ["config", "verdict", "clean_if"]));
  const proxy = asString(readEffectiveValue(draft.stored, effective, ["proxy"]));
  const dnsGroup = asString(readEffectiveValue(draft.stored, effective, ["dns_group"]));
  const urlError = fieldErrors["config.url"] ?? fieldErrors.url;
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const dnsGroups = useMemo(
    () => classifyLiveDnsGroups({ groups, upstreams, proxies }),
    [groups, upstreams, proxies],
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
          required
          placeholder="https://api.example.net/v1/domain/{domain}"
          value={url}
          onChange={(e) => onSetStored(["config", "url"], e.target.value)}
        />
        {urlError && <span className="field-error" role="alert">{urlError}</span>}
      </div>
      <div className="field">
        <span>Headers (use ${"{secret:name}"} for credentials resolved on the server)</span>
        {headers.map((h, i) => (
          <div key={h.id} className="provider-order">
            <input
              aria-label={`Header ${i + 1} name`}
              placeholder="Authorization"
              value={h.key}
              onChange={(e) =>
                onHeadersChange(headers.map((item, idx) => (idx === i ? { ...item, key: e.target.value } : item)))
              }
            />
            <input
              aria-label={`Header ${i + 1} value`}
              placeholder="Bearer ${secret:api_token}"
              value={h.value}
              onChange={(e) =>
                onHeadersChange(headers.map((item, idx) => (idx === i ? { ...item, value: e.target.value } : item)))
              }
            />
            <button
              type="button"
              className="icon"
              aria-label={`Remove header ${i + 1}`}
              onClick={() => onHeadersChange(headers.filter((_, idx) => idx !== i))}
            >
              <X size={14} />
            </button>
          </div>
        ))}
        <div className="live-banner-actions">
          <button
            type="button"
            className="text-link"
            onClick={() => onHeadersChange([...headers, { id: generateRuleUuidHex(), key: "", value: "" }])}
          >
            <Plus size={14} /> Add header
          </button>
          <Choice
            small
            label="Insert secret header"
            inherited="Insert secret reference…"
            value=""
            options={secrets.map((s) => ({ value: s.name, label: escapeControl(secretDisplayName(s)) }))}
            create={{ page: "secrets", open: setNestedReq }}
            onChange={(secretName) => {
              if (!secretName) return;
              onHeadersChange([
                ...headers,
                { id: generateRuleUuidHex(), key: "Authorization", value: `Bearer \${secret:${secretName}}` },
              ]);
            }}
          />
        </div>
      </div>

      <div className="field">
        <label htmlFor="verdict-path">Verdict JSONPath</label>
        <input
          id="verdict-path"
          aria-label="Verdict JSONPath"
          required
          placeholder="$.risk_score"
          value={verdictPath}
          onChange={(e) => onSetStored(["config", "verdict", "path"], e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="verdict-block-if">Block condition</label>
        <input
          id="verdict-block-if"
          aria-label="Block condition"
          placeholder='>= 7.0 or == "malicious"'
          value={verdictBlockIf}
          onChange={(e) => {
            if (e.target.value.trim()) onSetStored(["config", "verdict", "block_if"], e.target.value);
            else onResetStored(["config", "verdict", "block_if"]);
          }}
        />
      </div>
      <div className="field">
        <label htmlFor="verdict-clean-if">Clean condition</label>
        <input
          id="verdict-clean-if"
          aria-label="Clean condition"
          placeholder="< 4.0"
          value={verdictCleanIf}
          onChange={(e) => {
            if (e.target.value.trim()) onSetStored(["config", "verdict", "clean_if"], e.target.value);
            else onResetStored(["config", "verdict", "clean_if"]);
          }}
        />
      </div>

      <InheritedField
        inline
        label="Outbound proxy"
        source="Direct"
        reset={hasNested(draft.stored, ["proxy"]) ? () => onResetStored(["proxy"]) : undefined}
      >
        <Choice
          label="Outbound proxy"
          value={proxy}
          options={[
            { value: "", label: "Direct (no proxy)" },
            ...proxies.map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
          ]}
          unavailable={(id) =>
            id && id !== "$create" && !isProxyReachableFromCore(id, proxies) ? "Proxy unavailable to Core" : undefined
          }
          create={{ page: "proxies", open: setNestedReq, coreRequired: true }}
          onChange={(v) => onSetStored(["proxy"], v || null)}
        />
      </InheritedField>
      {fieldErrors.proxy && <span className="field-error" role="alert">{fieldErrors.proxy}</span>}

      <InheritedField
        inline
        label="DNS group for direct connections"
        source="Core DNS default"
        reset={hasNested(draft.stored, ["dns_group"]) ? () => onResetStored(["dns_group"]) : undefined}
      >
        <Choice
          label="DNS group"
          value={dnsGroup}
          options={[
            { value: "", label: "Use Core DNS default" },
            ...groups.map((g) => ({ value: g.id ?? "", label: escapeControl(g.name || g.id || "") })),
          ]}
          unavailable={(id) => dnsGroups.unavailable(id)}
          create={{ page: "groups", open: setNestedReq, encrypted: true }}
          onChange={(v) => onSetStored(["dns_group"], v || null)}
        />
      </InheritedField>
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
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </Section>
  );
}

function ScopeBundlePicker({
  title,
  selected,
  bundles,
  onChange,
}: Readonly<{
  title: string;
  selected: string[];
  bundles: BundleDef[];
  onChange: (next: string[]) => void;
}>) {
  const available = bundles.filter((b) => b.id && !selected.includes(b.id));

  return (
    <div className="field">
      <span>{title}</span>
      {selected.length > 0 && (
        <div className="live-chip-row">
          {selected.map((id) => {
            const b = bundles.find((x) => x.id === id);
            return (
              <span key={id} className="live-chip">
                {escapeControl(b?.name || id)}
                <button
                  type="button"
                  className="icon"
                  aria-label={`Remove ${b?.name || id} from ${title}`}
                  onClick={() => onChange(selected.filter((x) => x !== id))}
                >
                  <X size={12} />
                </button>
              </span>
            );
          })}
        </div>
      )}
      {available.length > 0 && (
        <Choice
          label={`Add to ${title}`}
          inherited="Add bundle…"
          value=""
          options={available.map((b) => ({
            value: b.id ?? "",
            label: escapeControl(b.name || b.id || ""),
          }))}
          unavailable={(id) => {
            const b = bundles.find((x) => x.id === id);
            return b ? (scopeRefusal(b) ?? undefined) : undefined;
          }}
          onChange={(id) => {
            if (id) onChange([...selected, id]);
          }}
        />
      )}
    </div>
  );
}

function DnsLookupSection({
  draft,
  effective,
  dnsPresets,
  groups,
  upstreams,
  proxies,
  fieldErrors,
  onSetStored,
  onResetStored,
  onRulesChange,
  onPresetChange,
}: Readonly<{
  draft: LookupIntentDraft;
  effective: Record<string, unknown>;
  dnsPresets: LookupModuleInfo["presets"];
  groups: UpstreamGroupDef[];
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  fieldErrors: Record<string, string>;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onResetStored: (path: readonly string[]) => void;
  onRulesChange: (rules: DnsRuleDraft[]) => void;
  onPresetChange: (next: LookupPresetRef | null, debounce?: boolean) => void;
}>) {
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const dnsGroups = useMemo(
    () => classifyLiveDnsGroups({ groups, upstreams, proxies }),
    [groups, upstreams, proxies],
  );
  const serversRaw = readEffectiveValue(draft.stored, effective, ["config", "servers"]);
  const hasExplicitServerList = Array.isArray(serversRaw);
  const dnsGroupId = hasExplicitServerList
    ? ""
    : asString(asRecord(serversRaw).group) || asString(readEffectiveValue(draft.stored, effective, ["config", "group"]));
  const qtype = asString(readEffectiveValue(draft.stored, effective, ["config", "qtype"])) || "A";
  const rules = draft.rulesDraft ?? parseDnsRules(readEffectiveValue(draft.stored, effective, ["config", "rules"]));
  const presetId = draft.preset?.id ?? "";
  const presetTransport = asString(draft.preset?.params.transport) === "doh" ? "doh" : "dot";
  const presetProfile = asString(draft.preset?.params.profile);
  const serversError = fieldErrors["config.servers"] ?? fieldErrors.servers;

  let emptyGroupLabel = "Select an upstream group…";
  if (hasExplicitServerList) emptyGroupLabel = `Keep explicit server list (${serversRaw.length} servers)`;
  else if (presetId) emptyGroupLabel = "Use preset servers";

  return (
    <>
      <Section title="DNS lookup configuration">
        <div className="field">
          <span>Preset</span>
          <Choice
            label="Lookup preset"
            value={presetId}
            options={[
              { value: "", label: "Custom (no preset)" },
              ...dnsPresets.map((p) => ({ value: p.id, label: escapeControl(p.title) })),
            ]}
            onChange={(id) => {
              if (!id) {
                onPresetChange(null);
                return;
              }
              const params: Record<string, unknown> = { transport: "dot" };
              if (id === "nextdns") params.profile = "";
              onPresetChange({ id, params });
            }}
          />
        </div>
        {draft.preset && (() => {
          const activePreset = draft.preset;
          return (
            <div className="field">
              <span>Preset transport</span>
              <Choice
                label="Preset transport"
                value={presetTransport}
                options={[
                  { value: "dot", label: "DNS over TLS (DoT)" },
                  { value: "doh", label: "DNS over HTTPS (DoH)" },
                ]}
                onChange={(transport) =>
                  onPresetChange({ ...activePreset, params: { ...activePreset.params, transport } })
                }
              />
            </div>
          );
        })()}
        {draft.preset?.id === "nextdns" && (() => {
          const activePreset = draft.preset;
          return (
            <div className="field">
              <label htmlFor="lookup-nextdns-profile">NextDNS profile ID</label>
              <input
                id="lookup-nextdns-profile"
                aria-label="NextDNS profile ID"
                value={presetProfile}
                onChange={(e) =>
                  onPresetChange({ ...activePreset, params: { ...activePreset.params, profile: e.target.value } }, true)
                }
              />
            </div>
          );
        })()}
        <InheritedField
          inline
          label="Upstream group"
          source={presetId ? "Preset" : "Stored"}
          reset={presetId && hasNested(draft.stored, ["config", "servers"]) ? () => onResetStored(["config", "servers"]) : undefined}
        >
          <Choice
            label="Upstream group"
            value={dnsGroupId}
            options={[
              { value: "", label: emptyGroupLabel },
              ...groups.map((g) => ({ value: g.id ?? "", label: escapeControl(g.name || g.id || "") })),
            ]}
            unavailable={(id) => dnsGroups.lookupUnavailable(id)}
            create={{ page: "groups", open: setNestedReq, lookup: true }}
            onChange={(groupId) => {
              if (groupId) onSetStored(["config", "servers"], { group: groupId });
              else onResetStored(["config", "servers"]);
            }}
          />
        </InheritedField>
        {serversError && <span className="field-error" role="alert">{serversError}</span>}
        <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
        <InheritedField
          inline
          label="Query type"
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
  const expectVal: SelfTestDraft["expect"] =
    st && (st.expect === "clean" || st.expect === "unknown") ? st.expect : "block";
  return {
    enabled: st !== null && Boolean(asString(st.name)),
    name: st ? asString(st.name) : "",
    expect: expectVal,
    cron: (st ? asString(st.cron) : "") || "0 */6 * * *",
  };
}

function SelfTestEditorSection({
  draft,
  effective,
  selfTestError,
  onPatchDraft,
  onResetStored,
}: Readonly<{
  draft: LookupIntentDraft;
  effective: Record<string, unknown>;
  selfTestError: string | undefined;
  onPatchDraft: (patch: Partial<LookupIntentDraft>) => void;
  onResetStored: (path: readonly string[]) => void;
}>) {
  const selfTest = resolveSelfTestDraft(draft, effective);
  const overridden = draft.selfTestDraft !== undefined || hasNested(draft.stored, ["config", "self_test"]);
  const updateSelfTest = (patch: Partial<SelfTestDraft>) =>
    onPatchDraft({ selfTestDraft: { ...selfTest, ...patch } });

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
              placeholder="malware.testcategory.com"
              value={selfTest.name}
              onChange={(e) => updateSelfTest({ name: e.target.value })}
            />
            {selfTestError && <span className="field-error" role="alert">{selfTestError}</span>}
          </div>
          <div className="field">
            <span>Expected verdict</span>
            <Choice
              label="Expected verdict"
              value={selfTest.expect}
              options={[
                { value: "block", label: "Block" },
                { value: "clean", label: "Clean" },
                { value: "unknown", label: "Unknown" },
              ]}
              onChange={(expect) => updateSelfTest({ expect: expect as SelfTestDraft["expect"] })}
            />
          </div>
          <div className="field">
            <label htmlFor="selftest-cron">Schedule (cron)</label>
            <input
              id="selftest-cron"
              aria-label="Self-test schedule"
              value={selfTest.cron}
              onChange={(e) => updateSelfTest({ cron: e.target.value })}
            />
          </div>
        </>
      )}
    </Section>
  );
}

function LookupPolicySections({
  draft,
  effective,
  bundles,
  fieldErrors,
  onSetStored,
  onResetStored,
  onPatchDraft,
}: Readonly<{
  draft: LookupIntentDraft;
  effective: Record<string, unknown>;
  bundles: BundleDef[];
  fieldErrors: Record<string, string>;
  onSetStored: (path: readonly string[], value: unknown) => void;
  onResetStored: (path: readonly string[]) => void;
  onPatchDraft: (patch: Partial<LookupIntentDraft>) => void;
}>) {
  const beforeMs = numString(readEffectiveValue(draft.stored, effective, ["before_answer_timeout_ms"]), 150);
  const afterMs = numString(readEffectiveValue(draft.stored, effective, ["after_answer_timeout_ms"]), 10000);
  const failMode = asString(readEffectiveValue(draft.stored, effective, ["fail_mode"])) === "closed" ? "closed" : "open";
  const retries = readEffectiveValue(draft.stored, effective, ["retries"]) !== false;
  const blockTtl = numString(readEffectiveValue(draft.stored, effective, ["cache", "block_ttl_s"]), 86400);
  const cleanTtl = numString(readEffectiveValue(draft.stored, effective, ["cache", "clean_ttl_s"]), 21600);
  const unknownTtl = numString(readEffectiveValue(draft.stored, effective, ["cache", "unknown_ttl_s"]), 60);
  const errorTtl = numString(readEffectiveValue(draft.stored, effective, ["cache", "error_ttl_s"]), 30);
  const includeBundles = stringList(readEffectiveValue(draft.stored, effective, ["scope", "include_bundles"]));
  const excludeBundles = stringList(readEffectiveValue(draft.stored, effective, ["scope", "exclude_bundles"]));
  const qtypes = stringList(readEffectiveValue(draft.stored, effective, ["scope", "qtypes"]));
  const qtypesText = draft.qtypesDraft ?? (qtypes.length > 0 ? qtypes.join(", ") : "A, AAAA, HTTPS, CNAME");
  const qtypesOverridden = draft.qtypesDraft !== undefined || hasNested(draft.stored, ["scope", "qtypes"]);
  const timeoutError = fieldErrors["settings.before_answer_timeout_ms"] ?? fieldErrors.before_answer_timeout_ms;
  const scopeError = fieldErrors["settings.scope"] ?? fieldErrors.scope;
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
            type="number"
            min={10}
            max={5000}
            value={beforeMs}
            {...editMark(hasNested(draft.stored, ["before_answer_timeout_ms"]))}
            onChange={(e) => onSetStored(["before_answer_timeout_ms"], numberValue(e.target.value))}
          />
        </InheritedField>
        {timeoutError && <span className="field-error" role="alert">{timeoutError}</span>}
        <InheritedField inline label="Background timeout (ms)" reset={resetFor(["after_answer_timeout_ms"])}>
          <SettingInput
            aria-label="Background timeout (ms)"
            type="number"
            min={100}
            max={60000}
            value={afterMs}
            {...editMark(hasNested(draft.stored, ["after_answer_timeout_ms"]))}
            onChange={(e) => onSetStored(["after_answer_timeout_ms"], numberValue(e.target.value))}
          />
        </InheritedField>
        <InheritedField inline label="On before-answer timeout or error" reset={resetFor(["fail_mode"])}>
          <Choice
            label="Failure mode"
            value={failMode}
            edited={hasNested(draft.stored, ["fail_mode"])}
            options={[
              { value: "open", label: "Fail open (allow and recheck in background)" },
              { value: "closed", label: "Fail closed (return SERVFAIL)" },
            ]}
            onChange={(v) => onSetStored(["fail_mode"], v)}
          />
        </InheritedField>
        <InheritedField inline label="Retry failed background checks" reset={resetFor(["retries"])}>
          <Toggle
            inline
            label="Retry failed background checks"
            value={retries}
            edited={hasNested(draft.stored, ["retries"])}
            onChange={(v) => onSetStored(["retries"], v)}
          />
        </InheritedField>
      </Section>

      <Section title="Verdict cache lifetimes">
        <InheritedField inline label="Block verdict lifetime (seconds)" reset={resetFor(["cache", "block_ttl_s"])}>
          <SettingInput
            aria-label="Block verdict lifetime (seconds)"
            type="number"
            min={1}
            max={2592000}
            value={blockTtl}
            {...editMark(hasNested(draft.stored, ["cache", "block_ttl_s"]))}
            onChange={(e) => onSetStored(["cache", "block_ttl_s"], numberValue(e.target.value))}
          />
        </InheritedField>
        <InheritedField inline label="Clean verdict lifetime (seconds)" reset={resetFor(["cache", "clean_ttl_s"])}>
          <SettingInput
            aria-label="Clean verdict lifetime (seconds)"
            type="number"
            min={1}
            max={2592000}
            value={cleanTtl}
            {...editMark(hasNested(draft.stored, ["cache", "clean_ttl_s"]))}
            onChange={(e) => onSetStored(["cache", "clean_ttl_s"], numberValue(e.target.value))}
          />
        </InheritedField>
        <InheritedField inline label="Unknown verdict lifetime (seconds)" reset={resetFor(["cache", "unknown_ttl_s"])}>
          <SettingInput
            aria-label="Unknown verdict lifetime (seconds)"
            type="number"
            min={1}
            max={2592000}
            value={unknownTtl}
            {...editMark(hasNested(draft.stored, ["cache", "unknown_ttl_s"]))}
            onChange={(e) => onSetStored(["cache", "unknown_ttl_s"], numberValue(e.target.value))}
          />
        </InheritedField>
        <InheritedField inline label="Error cache lifetime (seconds)" reset={resetFor(["cache", "error_ttl_s"])}>
          <SettingInput
            aria-label="Error cache lifetime (seconds)"
            type="number"
            min={1}
            max={3600}
            value={errorTtl}
            {...editMark(hasNested(draft.stored, ["cache", "error_ttl_s"]))}
            onChange={(e) => onSetStored(["cache", "error_ttl_s"], numberValue(e.target.value))}
          />
        </InheritedField>
      </Section>

      <Section title="Scope">
        <ScopeBundlePicker
          title="Only check names in (include bundles)"
          selected={includeBundles}
          bundles={bundles}
          onChange={(next) => onSetStored(["scope", "include_bundles"], next)}
        />
        <ScopeBundlePicker
          title="Never send names in (exclude bundles)"
          selected={excludeBundles}
          bundles={bundles}
          onChange={(next) => onSetStored(["scope", "exclude_bundles"], next)}
        />
        <InheritedField
          inline
          label="Query types"
          reset={qtypesOverridden ? () => onResetStored(["scope", "qtypes"]) : undefined}
        >
          <input
            aria-label="Scope query types"
            value={qtypesText}
            {...editMark(qtypesOverridden)}
            onChange={(e) => onPatchDraft({ qtypesDraft: e.target.value })}
          />
        </InheritedField>
        {scopeError && <span className="field-error" role="alert">{scopeError}</span>}
      </Section>
    </>
  );
}

export function LookupFormFields({
  draft,
  effective,
  isNew,
  modules,
  groups,
  upstreams,
  proxies,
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
  effective: Record<string, unknown>;
  isNew: boolean;
  modules: LookupModuleInfo[];
  groups: UpstreamGroupDef[];
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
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
  const selfTestError = fieldErrors["config.self_test"] ?? fieldErrors.self_test;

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

      <InheritedField
        inline
        label="Category"
        source={draft.preset ? "Preset" : "Picket default"}
        reset={hasNested(draft.stored, ["category"]) ? () => onResetStored(["category"]) : undefined}
      >
        <Choice
          label="Category"
          value={category}
          edited={hasNested(draft.stored, ["category"])}
          options={[
            { value: "security", label: "Security" },
            { value: "privacy", label: "Privacy" },
            { value: "mixed", label: "Mixed" },
          ]}
          onChange={(v) => onSetStored(["category"], v)}
        />
      </InheritedField>

      {draft.module === "dns" ? (
        <DnsLookupSection
          draft={draft}
          effective={effective}
          dnsPresets={dnsPresets}
          groups={groups}
          upstreams={upstreams}
          proxies={proxies}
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
          upstreams={upstreams}
          proxies={proxies}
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
        selfTestError={selfTestError}
        onPatchDraft={onPatchDraft}
        onResetStored={onResetStored}
      />

      <LookupPolicySections
        draft={draft}
        effective={effective}
        bundles={bundles}
        fieldErrors={fieldErrors}
        onSetStored={onSetStored}
        onResetStored={onResetStored}
        onPatchDraft={onPatchDraft}
      />

      {!isNew && (
        <Toggle
          label="Clear cached verdicts on save"
          help="Advance the cache generation so Core and gateways re-evaluate names under the updated configuration."
          value={draft.clearCachedOnSave}
          onChange={onClearCachedChange}
        />
      )}
    </>
  );
}
