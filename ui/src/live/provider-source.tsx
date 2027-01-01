import type { ReactNode } from "react";
import { useSecrets } from "@/api/queries/core";
import { useEntities } from "@/api/queries/entities";
import { useDownloadModules } from "@/api/queries/lists";
import type { FeedProviderDef, ModuleInfo, ProxyDef, ResolvedView, SecretView } from "@/api/types";
import builtInSettings from "@/lib/built-in-settings.json";
import { deepEqual, merge3, pickKeys } from "@/lib/merge";
import { describesItself, formSchema, settingText } from "@/lib/plugins";
import { applyPluginEdits, knownEdits, pluginConfigErrors, type PluginEdits } from "@/lib/plugin-config";
import { LITERAL_HEADERS, schemedSecretOf } from "@/lib/secret-refs";
import { ARCHIVE_FORMATS } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { PluginSettings, WaitingInPlace, WaitingSettings } from "../../console/plugin-form";
import { Choice, FactList, HeaderLink, InheritedField, MultiChoice, Note, SettingLabel, Toggle, optionalName, type Dependency, Section } from "../../console/primitives";
import type { LinkProps } from "../../console/routes";
import { CredentialSelect, pluginSecretPicker } from "./credential-select";
import { FIELD_HELP } from "./field-help";
import { Field } from "./field";
import { FieldError } from "./field-error";
import { asRecord, asString, generateRuleUuidHex, omitKey } from "./helpers";
import { ReadErrorNote } from "./read-note";
import {
  buildCoreProxyOptions,
  buildStoreOptions,
  coreProxyProblem,
  coreProxyUnavailableReason,
} from "./references";

// Saved rows keep their original name as the ID through edits. A colon cannot occur
// in an HTTP header name, so new rows have a separate set of keys.
type Header = { id: string; name: string; value: string; scheme?: string; authorization?: boolean };
type SourceField =
  | "url"
  | "owner"
  | "repo"
  | "project"
  | "folder"
  | "branch"
  | "token"
  | "archive"
  | "suricata_version"
  | "base_url"
  | "min_risk_score";

export const MISP_ATTRIBUTE_TYPES = [
  "domain",
  "domain|ip",
  "hostname",
  "hostname|port",
  "ip-dst",
  "ip-dst|port",
  "ip-src",
  "ip-src|port",
] as const;

const GITLAB_SERVER = "https://gitlab.com";

/** What the controls of a built-in module show without a value. */
export const SHOWN_WITHOUT_VALUE: Readonly<Record<string, Readonly<Record<string, unknown>>>> = {
  http: { archive: "auto" },
  gitlab: { base_url: GITLAB_SERVER },
  emerging_threats: { suricata_version: "8.0.7" },
  alphamountain_threat_1000: { min_risk_score: 7 },
  misp: { types: MISP_ATTRIBUTE_TYPES },
};

/**
 * The settings in `stored` that neither the plugin `info` describes nor the built-in module in whose place it is has.
 * No other form shows them, and the built-in module refuses them.
 */
function unknownToBoth(info: ModuleInfo | undefined, stored: Record<string, unknown>): [string, unknown][] {
  if (!info?.plugin || !info.built_in) return [];
  const described = asRecord(asRecord(info.config_schema).properties);
  const builtIn = (builtInSettings as Record<string, readonly string[]>)[info.id] ?? [];
  return Object.entries(stored).filter(([key]) => !Object.hasOwn(described, key) && !builtIn.includes(key));
}

const CREDENTIAL_CONFIG_KEYS = new Set(["token", "headers"]);
const SECRET_REF_FRAGMENT = /\$\{secret:[^}]*\}/;

export interface MispDraft {
  types?: string[];
  to_ids_only?: boolean;
  published_only?: boolean;
}

export interface SourceDraft {
  config?: Partial<Record<SourceField, string>>;
  resetConfig?: readonly string[];
  misp?: MispDraft;
  /** The edited settings of a plugin's module. */
  plugin?: PluginEdits;
  pendingAuthScheme?: string;
  headers?: { base: Record<string, unknown>; rows: Header[] };
  proxy?: string;
  trust_store?: string;
}

export interface SourceInheritance {
  presetId?: string;
  storedConfig: Record<string, unknown>;
  inheritedConfig: Record<string, unknown>;
  provenance?: ResolvedView["provenance"];
  detached?: boolean;
}

export function isSourceDraftDirty(draft: SourceDraft | undefined): boolean {
  if (!draft) return false;
  return hasSourceConfigEdits(draft) || draft.proxy !== undefined || draft.trust_store !== undefined;
}

function literal(name: string) {
  return (LITERAL_HEADERS as readonly string[]).includes(name.trim().toLowerCase());
}

function normalizedHeaders(rows: readonly Header[]) {
  return rows.map(({ id, name, value, authorization }) => ({ id, name, value, authorization }));
}

function headerMap(rows: Header[]) {
  const names = new Set<string>();
  const active = rows.filter((h) => !h.authorization || h.value);
  return Object.fromEntries(
    active.map(({ name, value }) => {
      const key = name.trim();
      if (!key) throw new Error("Enter a header name.");
      if (names.has(key.toLowerCase())) throw new Error("Use each header name only once.");
      names.add(key.toLowerCase());
      if (!literal(key) && !value) throw new Error(`Choose a secret for ${key}.`);
      return [key, value];
    }),
  );
}

function configValue(moduleId: string | undefined, key: string, raw: string) {
  const value = raw.trim();
  if (moduleId === "gitlab" && key === "base_url") return value || GITLAB_SERVER;
  if (key === "min_risk_score") {
    const score = Number(value || "7");
    if (!Number.isFinite(score) || score < 0 || score > 10) {
      throw new Error("Minimum risk score must be a number between 0 and 10.");
    }
    return score;
  }
  if (key === "suricata_version") {
    if (value && !/^\d+(?:\.\d+){1,3}$/.test(value)) {
      throw new Error("Suricata version must be a dotted numeric version (e.g. 8.0.7).");
    }
    return value || "8.0.7";
  }
  return value || null;
}

function savedMispTypes(saved: Record<string, unknown>): string[] {
  if (Array.isArray(saved.types)) {
    return saved.types.filter((t): t is string => typeof t === "string");
  }
  return [...MISP_ATTRIBUTE_TYPES];
}

function sameTypeSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const setA = new Set(a);
  return b.every((t) => setA.has(t));
}

function effectiveFieldValue(saved: Record<string, unknown>, draft: SourceDraft, key: SourceField): string {
  if (draft.config?.[key] !== undefined) return draft.config[key].trim();
  const raw = saved[key];
  return typeof raw === "string" || typeof raw === "number" ? String(raw).trim() : "";
}

const REQUIRED_SOURCE_FIELDS: Record<string, readonly { key: SourceField; message: string }[]> = {
  http: [{ key: "url", message: "Enter a download URL." }],
  misp: [{ key: "url", message: "Enter a MISP base URL." }],
  github: [
    { key: "owner", message: "Enter a repository owner." },
    { key: "repo", message: "Enter a repository name." },
  ],
  gitlab: [{ key: "project", message: "Enter a project path." }],
};

export function validateProviderSourceDraft(
  moduleId: string | undefined,
  provider: FeedProviderDef,
  draft: SourceDraft,
  opts: {
    requireFields?: boolean;
    proxies?: readonly ProxyDef[];
    proxiesConfirmed?: boolean;
    /** The description of a plugin's settings. */
    schema?: unknown;
  } = {},
): Record<string, string> {
  const { requireFields = false, proxies, proxiesConfirmed = false, schema } = opts;
  const errors: Record<string, string> = {};
  const saved = asRecord(provider.config);

  for (const rule of REQUIRED_SOURCE_FIELDS[moduleId ?? ""] ?? []) {
    const shouldCheck = requireFields || draft.config?.[rule.key] !== undefined;
    if (shouldCheck && !effectiveFieldValue(saved, draft, rule.key)) {
      errors[`config.${rule.key}`] = rule.message;
    }
  }
  if (moduleId === "misp" && (draft.misp?.types ?? savedMispTypes(saved)).length === 0) {
    errors["config.types"] = "Select at least one MISP attribute type.";
  }

  Object.assign(errors, pluginConfigErrors(schema, saved, draft.plugin ?? {}, requireFields));

  const proxyError = coreProxyProblem(draft.proxy ?? provider.proxy ?? "", proxies ?? [], proxiesConfirmed);
  if (proxyError) errors.proxy = proxyError;
  return errors;
}

function hasSourceConfigEdits(draft: SourceDraft): boolean {
  return (
    Boolean(draft.config && Object.keys(draft.config).length > 0) ||
    Boolean(draft.resetConfig && draft.resetConfig.length > 0) ||
    Boolean(draft.misp && Object.keys(draft.misp).length > 0) ||
    Boolean(draft.plugin && Object.keys(draft.plugin).length > 0) ||
    draft.headers !== undefined
  );
}

/** `draft` with only the edits of settings that the plugin's form has now. */
export const withKnownEdits = (draft: SourceDraft, schema: unknown): SourceDraft =>
  draft.plugin ? { ...draft, plugin: knownEdits(schema, draft.plugin) } : draft;

function applyMispEdits(changes: Record<string, unknown>, misp: MispDraft | undefined) {
  if (!misp) return;
  if (misp.types !== undefined) {
    if (misp.types.length === 0) throw new Error("Select at least one MISP attribute type.");
    changes.types = [...misp.types];
  }
  if (misp.to_ids_only !== undefined) changes.to_ids_only = misp.to_ids_only;
  if (misp.published_only !== undefined) changes.published_only = misp.published_only;
}

// Apply only edits to Core's latest stored intent. A preset's effective URL, branch
// or headers must not become overrides just because another field was edited.
export function applySource(stored: FeedProviderDef, draft: SourceDraft): FeedProviderDef {
  const { config, resetConfig, misp, headers, plugin, ...route } = draft;
  const next = { ...stored };
  if (route.proxy !== undefined) next.proxy = route.proxy || null;
  if (route.trust_store !== undefined) next.trust_store = route.trust_store || null;
  if (!hasSourceConfigEdits(draft)) return next;

  const changes = { ...asRecord(stored.config) };
  for (const key of resetConfig ?? []) Reflect.deleteProperty(changes, key);
  for (const [key, raw] of Object.entries(config ?? {})) changes[key] = configValue(stored.module, key, raw);
  applyMispEdits(changes, misp);
  if (headers) changes.headers = merge3(headers.base, headerMap(headers.rows), asRecord(changes.headers));
  next.config = applyPluginEdits(changes, plugin ?? {});
  return next;
}

interface FieldInheritanceInfo {
  wrap: boolean;
  fromPreset: boolean;
  source: string;
  overridden: boolean;
  resetInDraft: boolean;
  baselineValue: unknown;
}

function provenanceEntriesFor(provenance: ResolvedView["provenance"] | undefined, key: string) {
  if (!provenance) return [];
  const exact = provenance[`config.${key}`];
  if (exact) return [exact];
  const prefix = `config.${key}.`;
  return Object.entries(provenance)
    .filter(([path]) => path.startsWith(prefix))
    .map(([, entry]) => entry);
}

function fieldInheritanceInfo(
  key: string,
  inheritance: SourceInheritance | undefined,
  draft: SourceDraft,
): FieldInheritanceInfo {
  if (!inheritance?.presetId) {
    return {
      wrap: false,
      fromPreset: false,
      source: "Picket default",
      overridden: false,
      resetInDraft: false,
      baselineValue: undefined,
    };
  }
  const provs = provenanceEntriesFor(inheritance.provenance, key);
  const hasInheritedKey = Object.hasOwn(inheritance.inheritedConfig, key);
  const hasStoredKey = Object.hasOwn(inheritance.storedConfig, key);
  const resetInDraft = Boolean(draft.resetConfig?.includes(key));
  const editedInDraft =
    Boolean(draft.config && Object.hasOwn(draft.config, key)) ||
    Boolean(draft.misp && Object.hasOwn(draft.misp, key)) ||
    (key === "headers" && draft.headers !== undefined);
  // A detached provider hides the preset controls, but a reset made before detaching still
  // saves the baseline (buildDetachedProviderBase), so the field keeps showing it.
  const wrap = !inheritance.detached && (hasInheritedKey || provs.length > 0);
  const fromPreset = provs.some((p) => p.source === "preset" || p.inherited_from === "preset");
  const overridden = editedInDraft || (!resetInDraft && (hasStoredKey || provs.some((p) => p.source === "override")));
  const baselineValue = hasInheritedKey ? inheritance.inheritedConfig[key] : provs[0]?.inherited;
  return {
    wrap,
    fromPreset,
    source: fromPreset ? "Preset" : "Picket default",
    overridden,
    resetInDraft,
    baselineValue,
  };
}

function formatBaselineHint(key: string, value: unknown): string | undefined {
  if (CREDENTIAL_CONFIG_KEYS.has(key)) return undefined;
  if (typeof value === "string") {
    return SECRET_REF_FRAGMENT.test(value) ? undefined : escapeControl(value);
  }
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    const parts = value.map(String);
    return parts.some((p) => SECRET_REF_FRAGMENT.test(p)) ? undefined : parts.map(escapeControl).join(", ");
  }
  return undefined;
}

function resolvedMispBool(
  info: FieldInheritanceInfo,
  draftVal: boolean | undefined,
  savedVal: unknown,
  fallback: boolean,
): { initial: boolean; current: boolean } {
  const initial = typeof savedVal === "boolean" ? savedVal : fallback;
  const baseline = typeof info.baselineValue === "boolean" ? info.baselineValue : fallback;
  return { initial, current: info.resetInDraft ? baseline : (draftVal ?? initial) };
}

function MispFiltersSection({
  saved,
  draft,
  inheritance,
  fieldErrors,
  onChange,
  onResetKey,
}: Readonly<{
  saved: Record<string, unknown>;
  draft: SourceDraft;
  inheritance: SourceInheritance | undefined;
  fieldErrors: Record<string, string>;
  onChange: (next: SourceDraft) => void;
  onResetKey: (key: string) => void;
}>) {
  const typesInfo = fieldInheritanceInfo("types", inheritance, draft);
  const initialTypes = savedMispTypes(saved);
  const baselineTypes = Array.isArray(typesInfo.baselineValue)
    ? typesInfo.baselineValue.filter((t): t is string => typeof t === "string")
    : [...MISP_ATTRIBUTE_TYPES];
  const selectedTypes = typesInfo.resetInDraft ? baselineTypes : (draft.misp?.types ?? initialTypes);

  const toIds = resolvedMispBool(
    fieldInheritanceInfo("to_ids_only", inheritance, draft),
    draft.misp?.to_ids_only,
    saved.to_ids_only,
    true,
  );
  const published = resolvedMispBool(
    fieldInheritanceInfo("published_only", inheritance, draft),
    draft.misp?.published_only,
    saved.published_only,
    false,
  );

  function patchMisp(nextMisp: MispDraft, clearResetKey: string) {
    const cleaned: MispDraft = { ...nextMisp };
    if (cleaned.types !== undefined && sameTypeSet(cleaned.types, initialTypes)) delete cleaned.types;
    if (cleaned.to_ids_only === toIds.initial) delete cleaned.to_ids_only;
    if (cleaned.published_only === published.initial) delete cleaned.published_only;
    const nextReset = (draft.resetConfig ?? []).filter((k) => k !== clearResetKey);
    const nextDraft: SourceDraft = { ...draft };
    if (Object.keys(cleaned).length > 0) nextDraft.misp = cleaned;
    else delete nextDraft.misp;
    if (nextReset.length > 0) nextDraft.resetConfig = nextReset;
    else delete nextDraft.resetConfig;
    onChange(nextDraft);
  }

  const typesControls = (
    <div>
      <MultiChoice
        label="Attribute types"
        noun="attribute types"
        value={selectedTypes}
        onChange={(next) => patchMisp({ ...draft.misp, types: MISP_ATTRIBUTE_TYPES.filter((t) => next.includes(t)) }, "types")}
        options={MISP_ATTRIBUTE_TYPES.map((t) => ({ value: t, label: t }))}
      />
      <FieldError
        message={
          fieldErrors["config.types"] ??
          (selectedTypes.length === 0 ? "Select at least one MISP attribute type." : undefined)
        }
      />
    </div>
  );

  const toIdsControl = (
    <Toggle
      label="IDS-flagged attributes only"
      help="Takes only what MISP marks as good for detection (to_ids). Others are often context, not something to block."
      value={toIds.current}
      onChange={(v) => patchMisp({ ...draft.misp, to_ids_only: v }, "to_ids_only")}
    />
  );

  const publishedControl = (
    <Toggle
      label="Published events only"
      help="Leaves out events that are still being worked on in MISP."
      value={published.current}
      onChange={(v) => patchMisp({ ...draft.misp, published_only: v }, "published_only")}
    />
  );

  return (
    <>
      {wrapMaybeInherited("types", "MISP attribute types", fieldInheritanceInfo("types", inheritance, draft), onResetKey, typesControls, "fieldset")}
      {wrapMaybeInherited("to_ids_only", "IDS-flagged attributes only", fieldInheritanceInfo("to_ids_only", inheritance, draft), onResetKey, toIdsControl, "bare")}
      {wrapMaybeInherited("published_only", "Published events only", fieldInheritanceInfo("published_only", inheritance, draft), onResetKey, publishedControl, "bare")}
    </>
  );
}

function DestinationWarning() {
  return <Note severity="warning">Check the destination before saving. The new URL will receive the selected credentials.</Note>;
}

function CustomHeaderRow({
  row,
  index,
  original,
  secrets,
  secretsConfirmed,
  onChangeRow,
  onRemove,
  onOpenNested,
}: Readonly<{
  row: Header;
  index: number;
  original: unknown;
  secrets: readonly SecretView[] | undefined;
  secretsConfirmed: boolean;
  onChangeRow: (patch: Partial<Header>) => void;
  onRemove: () => void;
  onOpenNested?: (request: Dependency) => void;
}>) {
  return (
    <div className="field">
      <span>Custom header</span>
      <input
        aria-label={`Header ${index + 1} name`}
        value={row.name}
        placeholder="Header name"
        onChange={(e) => {
          const name = e.target.value;
          onChangeRow({ name, value: literal(name) === literal(row.name) ? row.value : "" });
        }}
      />
      {literal(row.name) ? (
        <input
          aria-label={`Header ${index + 1} value`}
          value={row.value}
          onChange={(e) => onChangeRow({ value: e.target.value })}
        />
      ) : (
        <CredentialSelect
          label={`Header ${index + 1} secret`}
          schemeLabel={`Header ${index + 1} scheme`}
          raw={row.value}
          rememberedScheme={row.scheme ?? ""}
          optional={false}
          original={original}
          secrets={secrets}
          secretsConfirmed={secretsConfirmed}
          onChangeValue={(value, scheme) => onChangeRow({ value, scheme })}
          onChangeScheme={(scheme, value) => onChangeRow({ value, scheme })}
          onOpenNested={onOpenNested}
        />
      )}
      <button type="button" className="text-link" onClick={onRemove}>
        Remove header
      </button>
    </div>
  );
}

function ProviderHeadersSection({
  saved,
  draft,
  secrets,
  secretsConfirmed,
  inheritance,
  onChange,
  onResetHeaders,
  onOpenNested,
}: Readonly<{
  saved: Record<string, unknown>;
  draft: SourceDraft;
  secrets: readonly SecretView[] | undefined;
  secretsConfirmed: boolean;
  inheritance: SourceInheritance | undefined;
  onChange: (next: SourceDraft) => void;
  onResetHeaders: () => void;
  onOpenNested?: (request: Dependency) => void;
}>) {
  const headersInfo = fieldInheritanceInfo("headers", inheritance, draft);
  const effectiveBaseHeaders = headersInfo.resetInDraft
    ? asRecord(headersInfo.baselineValue)
    : (draft.headers?.base ?? asRecord(saved.headers));
  const savedHeaders: Header[] = Object.entries(effectiveBaseHeaders).map(([name, value]) => {
    const raw = asString(value);
    return {
      id: name,
      name,
      value: raw,
      scheme: schemedSecretOf(raw)?.scheme ?? "",
      authorization: name.toLowerCase() === "authorization",
    };
  });
  const headers = draft.headers?.rows ?? savedHeaders;
  const auth = headers.find((h) => h.authorization);
  // A copy starts with an empty one where Core keeps the original's hidden, and needs a credential there.
  const optional = !auth || effectiveBaseHeaders[auth.id] !== "";

  // A pending headers reset stays in the draft: the rows are merged onto the baseline, so
  // overrides the reset removed stay removed instead of coming back from the stored headers.
  function changeHeaders(rows: Header[], pendingScheme = draft.pendingAuthScheme) {
    const nextDraft: SourceDraft = { ...draft };
    if (pendingScheme && !rows.some((row) => row.authorization)) nextDraft.pendingAuthScheme = pendingScheme;
    else delete nextDraft.pendingAuthScheme;
    if (deepEqual(normalizedHeaders(rows), normalizedHeaders(savedHeaders))) {
      delete nextDraft.headers;
      onChange(nextDraft);
      return;
    }
    nextDraft.headers = { base: effectiveBaseHeaders, rows };
    onChange(nextDraft);
  }

  function updateAuthRow(nextValue: string, nextScheme: string) {
    if (!auth) {
      if (!nextValue) return;
      changeHeaders([...headers, { id: ":auth", name: "Authorization", value: nextValue, scheme: nextScheme, authorization: true }]);
      return;
    }
    if (!nextValue && !Object.hasOwn(effectiveBaseHeaders, auth.id)) {
      changeHeaders(headers.filter((h) => h !== auth), nextScheme);
      return;
    }
    changeHeaders(headers.map((h) => (h === auth ? { ...h, value: nextValue, scheme: nextScheme } : h)));
  }

  return (
    <>
      {draft.config?.url !== undefined && headers.some((h) => h.value && !literal(h.name)) && (
        <DestinationWarning />
      )}
      {headersInfo.wrap && headersInfo.overridden && (
        <div className="field-source">
          <span>Headers · Overridden</span>
          <button type="button" className="text-link" onClick={onResetHeaders}>
            {headersInfo.fromPreset ? "Reset headers to preset" : "Reset headers to default"}
          </button>
        </div>
      )}
      <Field label="Authorization header secret" optional={optional} help="The secret sent in the Authorization header, for a source that asks for a sign-in. The scheme, such as Bearer, goes before it.">
        <CredentialSelect
          label={optionalName("Credential secret", optional)}
          schemeLabel="Authorization scheme"
          raw={auth?.value ?? ""}
          rememberedScheme={auth?.scheme ?? draft.pendingAuthScheme ?? ""}
          optional
          original={auth && effectiveBaseHeaders[auth.id]}
          secrets={secrets}
          secretsConfirmed={secretsConfirmed}
          onChangeValue={updateAuthRow}
          onChangeScheme={(nextScheme, nextValue) => {
            if (auth) updateAuthRow(nextValue, nextScheme);
            else onChange({ ...draft, pendingAuthScheme: nextScheme });
          }}
          onOpenNested={onOpenNested}
        />
      </Field>
      {headers.map((row, i) =>
        row === auth ? null : (
          <CustomHeaderRow
            key={row.id}
            row={row}
            index={i}
            original={effectiveBaseHeaders[row.id]}
            secrets={secrets}
            secretsConfirmed={secretsConfirmed}
            onChangeRow={(patch) => changeHeaders(headers.map((h) => (h === row ? { ...h, ...patch } : h)))}
            onRemove={() => changeHeaders(headers.filter((h) => h !== row))}
            onOpenNested={onOpenNested}
          />
        ),
      )}
      <button
        type="button"
        className="action secondary"
        onClick={() => changeHeaders([...headers, { id: `:${generateRuleUuidHex()}`, name: "", value: "", scheme: "" }])}
      >
        Add header
      </button>
    </>
  );
}

function ProviderRouteSection({
  proxy,
  trust,
  proxiesQuery,
  storesQuery,
  fieldErrors,
  onChangeRoute,
  onOpenNested,
}: Readonly<{
  proxy: string;
  trust: string;
  proxiesQuery: ReturnType<typeof useEntities<"proxies">>;
  storesQuery: ReturnType<typeof useEntities<"trust-stores">>;
  fieldErrors: Record<string, string>;
  onChangeRoute: (key: "proxy" | "trust_store", value: string) => void;
  onOpenNested?: (request: Dependency) => void;
}>) {
  const proxies = proxiesQuery.data ?? [];
  const proxiesConfirmed = proxiesQuery.isSuccess;
  const proxyOptions = buildCoreProxyOptions(proxies, proxy, proxiesConfirmed);
  const proxyProblem = coreProxyProblem(proxy, proxies, proxiesConfirmed);

  return (
    <>
      {proxiesQuery.isError && (
        <ReadErrorNote
          title="Could not load proxies"
          error={proxiesQuery.error}
          detail="Existing proxy references are preserved."
          onRetry={() => void proxiesQuery.refetch()}
        />
      )}
      <Field label="Proxy" error={fieldErrors.proxy ?? proxyProblem ?? undefined} help={FIELD_HELP.proxy}>
        <Choice
          label="Proxy"
          value={proxy}
          options={proxyOptions}
          unavailable={(id) => coreProxyUnavailableReason(id, proxies, proxiesConfirmed)}
          create={onOpenNested ? { page: "proxies", coreRequired: true, open: onOpenNested } : undefined}
          onChange={(v) => onChangeRoute("proxy", v)}
        />
      </Field>
      <Field label="Trust store" help={FIELD_HELP.trustStore}>
        <Choice
          label="Trust store"
          value={trust}
          options={buildStoreOptions(storesQuery.data, trust, "Mozilla roots (default)")}
          create={onOpenNested ? { page: "stores", open: onOpenNested } : undefined}
          onChange={(v) => onChangeRoute("trust_store", v)}
        />
      </Field>
    </>
  );
}

function wrapMaybeInherited(
  key: string,
  label: string,
  info: FieldInheritanceInfo,
  onResetKey: (key: string) => void,
  content: ReactNode,
  wrapper: "label" | "div" | "fieldset" | "bare" = "label",
  optional = false,
) {
  if (info.wrap) {
    return (
      <InheritedField
        inline
        label={label}
        source={info.source}
        resetLabel={info.fromPreset ? `Reset ${label} to preset` : undefined}
        baseline={formatBaselineHint(key, info.baselineValue)}
        reset={info.overridden ? () => onResetKey(key) : undefined}
      >
        {content}
      </InheritedField>
    );
  }
  if (wrapper === "bare") return content;
  if (wrapper === "fieldset") {
    return (
      <fieldset className="field">
        <legend>{label}</legend>
        {content}
      </fieldset>
    );
  }
  if (wrapper === "label") {
    return (
      <label className="field">
        <span>
          <SettingLabel label={label} optional={optional} />
        </span>
        {content}
      </label>
    );
  }
  return (
    <Field label={label} optional={optional}>
      {content}
    </Field>
  );
}

/** The settings of a plugin's module. Built-in modules have their own fields. */
function PluginSource({
  saved,
  draft,
  schema,
  secrets,
  secretsConfirmed,
  inheritance,
  fieldErrors,
  removable,
  onChange,
  onOpenNested,
}: Readonly<{
  saved: Record<string, unknown>;
  draft: SourceDraft;
  schema: unknown;
  removable?: boolean;
  secrets: readonly SecretView[] | undefined;
  secretsConfirmed: boolean;
  inheritance: SourceInheritance | undefined;
  fieldErrors: Record<string, string>;
  onChange: (next: SourceDraft) => void;
  onOpenNested: ((request: Dependency) => void) | undefined;
}>) {
  const fromPreset = (key: string) =>
    provenanceEntriesFor(inheritance?.provenance, key).some((p) => p.source === "preset" || p.inherited_from === "preset");
  return (
    <PluginSettings
      schema={schema}
      removable={removable}
      config={saved}
      stored={inheritance?.storedConfig}
      inherited={inheritance?.inheritedConfig ?? {}}
      fromPreset={fromPreset}
      draft={{ edits: draft.plugin ?? {}, reset: draft.resetConfig ?? [] }}
      errors={fieldErrors}
      renderSecret={pluginSecretPicker(secrets, secretsConfirmed, onOpenNested)}
      onChange={({ edits, reset }) => {
        const next: SourceDraft = { ...draft, plugin: edits, resetConfig: reset };
        if (Object.keys(edits).length === 0) delete next.plugin;
        if (reset.length === 0) delete next.resetConfig;
        onChange(next);
      }}
    />
  );
}

export function ProviderSource({
  provider,
  waiting,
  pluginLink,
  draft,
  onChange,
  inheritance,
  fieldErrors = {},
  onOpenNested,
}: Readonly<{
  provider: FeedProviderDef;
  /** Why its plugin can't accept a change now: the settings are shown only. */
  waiting?: string | null;
  /** Leads to the page of the provider's plugin. */
  pluginLink?: LinkProps;
  draft: SourceDraft;
  onChange: (next: SourceDraft) => void;
  inheritance?: SourceInheritance;
  fieldErrors?: Record<string, string>;
  onOpenNested?: (request: Dependency) => void;
}>) {
  const { module, config } = provider;
  const saved = asRecord(config);
  const secrets = useSecrets();
  const info = useDownloadModules().data?.find((m) => m.id === module);
  const pluginModule = info && describesItself(info) ? info : undefined;
  // A plugin in the place of a built-in module has that one's fields, and below them those that only it has.
  const extra = info?.plugin && info.built_in ? info.extra_settings : [];
  const unknown = unknownToBoth(info, inheritance?.storedConfig ?? {}).filter(([key]) => !draft.resetConfig?.includes(key));
  const openPlugin = pluginLink && <HeaderLink label="Open plugin" link={pluginLink} />;
  const proxies = useEntities("proxies");
  const stores = useEntities("trust-stores");
  const secretsConfirmed = secrets.isSuccess;
  const pluginSource = { draft, secrets: secrets.data, secretsConfirmed, fieldErrors, onChange, onOpenNested };
  const proxy = draft.proxy ?? provider.proxy ?? "";
  const trust = draft.trust_store ?? provider.trust_store ?? "";

  function resetConfigKey(key: string) {
    const nextConfig = omitKey(draft.config ?? {}, key);
    const nextReset = Array.from(new Set([...(draft.resetConfig ?? []), key]));
    const nextDraft: SourceDraft = { ...draft, resetConfig: nextReset };
    if (Object.keys(nextConfig).length > 0) nextDraft.config = nextConfig;
    else delete nextDraft.config;
    if (key === "headers") delete nextDraft.headers;
    if (draft.misp && (key === "types" || key === "to_ids_only" || key === "published_only")) {
      const nextMisp = { ...draft.misp };
      Reflect.deleteProperty(nextMisp, key);
      if (Object.keys(nextMisp).length > 0) nextDraft.misp = nextMisp;
      else delete nextDraft.misp;
    }
    onChange(nextDraft);
  }

  function field(key: SourceField, fallback = "") {
    const info = fieldInheritanceInfo(key, inheritance, draft);
    const raw = info.resetInDraft ? info.baselineValue : saved[key];
    const initial = typeof raw === "number" || typeof raw === "string" ? String(raw) : fallback;
    const savedRaw = saved[key];
    const savedInitial = typeof savedRaw === "number" || typeof savedRaw === "string" ? String(savedRaw) : fallback;
    return {
      value: info.resetInDraft ? initial : (draft.config?.[key] ?? savedInitial),
      onChange: (value: string) => {
        const nextReset = (draft.resetConfig ?? []).filter((k) => k !== key);
        const next = { ...draft };
        if (nextReset.length > 0) next.resetConfig = nextReset;
        else delete next.resetConfig;
        next.config = value === savedInitial ? omitKey(draft.config ?? {}, key) : { ...draft.config, [key]: value };
        if (!Object.keys(next.config).length) delete next.config;
        onChange(next);
      },
    };
  }

  /** Not beside a preset's value, and not a credential that Core keeps hidden: a copy starts with it empty and needs one. */
  const mayStayEmpty = (key: SourceField) => !fieldInheritanceInfo(key, inheritance, draft).wrap && saved[key] !== "";

  function renderTextField(key: SourceField, label: string, placeholder: string, fallback = "", optional = false) {
    const control = field(key, fallback);
    const err = fieldErrors[`config.${key}`];
    const marked = optional && mayStayEmpty(key);
    const inputEl = (
      <>
        <input
          aria-label={optionalName(label, marked)}
          value={control.value}
          placeholder={placeholder}
          onChange={(e) => control.onChange(e.target.value)}
          {...(key === "min_risk_score" ? { type: "number", min: 0, max: 10, step: "any" } : {})}
        />
        <FieldError message={err} />
      </>
    );
    return wrapMaybeInherited(key, label, fieldInheritanceInfo(key, inheritance, draft), resetConfigKey, inputEl, "label", marked);
  }

  const renderOptionalField = (key: SourceField, label: string, placeholder: string) => renderTextField(key, label, placeholder, "", true);

  function route(key: "proxy" | "trust_store", value: string) {
    const next = { ...draft, [key]: value };
    if (value === (provider[key] ?? "")) Reflect.deleteProperty(next, key);
    onChange(next);
  }

  function renderTokenField(label: string, hint?: string) {
    const token = field("token");
    const marked = mayStayEmpty("token");
    return wrapMaybeInherited(
      "token",
      label,
      fieldInheritanceInfo("token", inheritance, draft),
      resetConfigKey,
      <>
        <CredentialSelect
          label={optionalName("Credential secret", marked)}
          raw={token.value}
          rememberedScheme=""
          optional
          secrets={secrets.data}
          secretsConfirmed={secretsConfirmed}
          onChangeValue={(value) => token.onChange(value)}
          onOpenNested={onOpenNested}
        />
        {hint && <p className="hint">{hint}</p>}
      </>,
      "div",
      marked,
    );
  }

  const archive = field("archive", "auto");

  return (
    <>
      {waiting && info?.built_in && <WaitingInPlace waiting={waiting} plugin={{ module, name: info.name }} action={openPlugin} />}
      {waiting && !info?.built_in && <WaitingSettings config={saved} waiting={waiting} plugin={{ module, name: info?.name }} action={openPlugin} />}
      {!waiting && pluginModule && (
        <PluginSource key={module} {...pluginSource} saved={saved} schema={pluginModule.config_schema} inheritance={inheritance} />
      )}
      {module === "github" && (
        <>
          {renderTextField("owner", "Repository owner", "org-name")}
          {renderTextField("repo", "Repository name", "lists")}
          {renderOptionalField("branch", "Branch", "main")}
          {renderTokenField("GitHub token secret")}
        </>
      )}
      {module === "gitlab" && (
        <>
          {draft.config?.base_url !== undefined && field("token").value && <DestinationWarning />}
          {renderTextField("base_url", "GitLab server", GITLAB_SERVER, GITLAB_SERVER)}
          {renderTextField("project", "Project path", "group/project")}
          {renderOptionalField("branch", "Branch", "main")}
          {renderOptionalField("folder", "Folder", "lists")}
          {renderTokenField(
            "GitLab token secret",
            "A token needs the scopes read_api and read_repository. Without one, gitlab.com allows only a few requests an hour.",
          )}
        </>
      )}
      {module === "emerging_threats" && (
        <>
          {renderTextField("suricata_version", "Suricata version", "8.0.7", "8.0.7")}
          {renderOptionalField("base_url", "Mirror base URL", "https://mirror.example.org")}
        </>
      )}
      {module === "alphamountain_threat_1000" && (
        <>
          {renderOptionalField("url", "CSV URL", "https://files.example.org/threats.csv")}
          {renderTextField("min_risk_score", "Minimum risk score (0–10)", "7", "7")}
        </>
      )}
      {(module === "http" || module === "misp") && (
        <>
          {renderTextField(
            "url",
            module === "misp" ? "MISP base URL" : "Download URL",
            module === "misp" ? "https://misp.example.org" : "https://example.org/list.txt",
          )}
          {module === "http" &&
            wrapMaybeInherited(
              "archive",
              "Archive format",
              fieldInheritanceInfo("archive", inheritance, draft),
              resetConfigKey,
              <Choice label="Archive format" options={ARCHIVE_FORMATS} {...archive} />,
              "div",
            )}
          {module === "misp" && (
            <MispFiltersSection
              saved={saved}
              draft={draft}
              inheritance={inheritance}
              fieldErrors={fieldErrors}
              onChange={onChange}
              onResetKey={resetConfigKey}
            />
          )}
          <ProviderHeadersSection
            saved={saved}
            draft={draft}
            secrets={secrets.data}
            secretsConfirmed={secretsConfirmed}
            inheritance={inheritance}
            onChange={onChange}
            onResetHeaders={() => resetConfigKey("headers")}
            onOpenNested={onOpenNested}
          />
        </>
      )}
      {extra.length > 0 && (
        <Section title="Only with the plugin">
          <p>Picket&rsquo;s own version doesn&rsquo;t know these settings. While one of them is set, you can&rsquo;t go back to it.</p>
          <PluginSource
            key={module}
            {...pluginSource}
            saved={saved}
            schema={formSchema(info)}
            removable
            inheritance={inheritance && { ...inheritance, storedConfig: pickKeys(inheritance.storedConfig, extra) }}
          />
        </Section>
      )}
      {unknown.length > 0 && (
        <Section title="Settings that this plugin doesn't describe">
          <p>Picket&rsquo;s own version doesn&rsquo;t know them either. While one of them is set, you can&rsquo;t go back to it.</p>
          <FactList
            rows={unknown.map(([key, value]) => ({
              label: escapeControl(key),
              value: (
                <>
                  {settingText(value)}{" "}
                  <button type="button" className="text-link" aria-label={`Remove ${escapeControl(key)}`} onClick={() => resetConfigKey(key)}>
                    Remove
                  </button>
                </>
              ),
            }))}
          />
        </Section>
      )}
      <ProviderRouteSection
        proxy={proxy}
        trust={trust}
        proxiesQuery={proxies}
        storesQuery={stores}
        fieldErrors={fieldErrors}
        onChangeRoute={route}
        onOpenNested={onOpenNested}
      />
    </>
  );
}
