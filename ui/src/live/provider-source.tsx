import { type ReactNode, useState } from "react";
import { errorMessage } from "@/api/errors";
import { useSecrets } from "@/api/queries/core";
import { useEntities } from "@/api/queries/entities";
import type { FeedProviderDef, ProxyDef, ResolvedView, SecretView } from "@/api/types";
import { deepEqual, merge3 } from "@/lib/merge";
import { LITERAL_HEADERS, schemedReference, schemedSecretOf } from "@/lib/secret-refs";
import { ARCHIVE_FORMATS } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Choice, InheritedField, Note, Toggle, type Dependency } from "../../console/primitives";
import { asRecord, asString, generateRuleUuidHex, omitKey } from "./helpers";
import { buildSecretOptions, buildStoreOptions } from "./references";

// Saved rows keep their original name as the ID through edits. A colon cannot occur
// in an HTTP header name, so new rows have a separate set of keys.
type Header = { id: string; name: string; value: string; scheme?: string; authorization?: boolean };
type Field =
  | "url"
  | "owner"
  | "repo"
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

const AUTH_SCHEME_OPTIONS = [
  { value: "", label: "Raw (no prefix)" },
  { value: "Bearer", label: "Bearer" },
  { value: "Basic", label: "Basic" },
  { value: "Token", label: "Token" },
] as const;

const CORE_PROXY_MSG = "Core must be able to reach this proxy.";

export interface MispDraft {
  types?: string[];
  to_ids_only?: boolean;
  published_only?: boolean;
}

export interface SourceDraft {
  config?: Partial<Record<Field, string>>;
  resetConfig?: readonly string[];
  misp?: MispDraft;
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
  return (
    Boolean(draft.config && Object.keys(draft.config).length > 0) ||
    Boolean(draft.resetConfig && draft.resetConfig.length > 0) ||
    Boolean(draft.misp && Object.keys(draft.misp).length > 0) ||
    draft.headers !== undefined ||
    draft.proxy !== undefined ||
    draft.trust_store !== undefined
  );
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

function configValue(key: string, raw: string) {
  const value = raw.trim();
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

function effectiveFieldValue(saved: Record<string, unknown>, draft: SourceDraft, key: Field): string {
  if (draft.config?.[key] !== undefined) return draft.config[key].trim();
  const raw = saved[key];
  return typeof raw === "string" || typeof raw === "number" ? String(raw).trim() : "";
}

export function validateProviderSourceDraft(
  moduleId: string | undefined,
  provider: FeedProviderDef,
  draft: SourceDraft,
  opts: {
    requireFields?: boolean;
    proxies?: readonly ProxyDef[];
    proxiesConfirmed?: boolean;
  } = {},
): Record<string, string> {
  const { requireFields = false, proxies, proxiesConfirmed = false } = opts;
  const errors: Record<string, string> = {};
  const saved = asRecord(provider.config);

  const checkRequired = (key: Field) => requireFields || draft.config?.[key] !== undefined;

  if (moduleId === "http" && checkRequired("url") && !effectiveFieldValue(saved, draft, "url")) {
    errors["config.url"] = "Enter a download URL.";
  }
  if (moduleId === "misp") {
    if (checkRequired("url") && !effectiveFieldValue(saved, draft, "url")) {
      errors["config.url"] = "Enter a MISP base URL.";
    }
    const types = draft.misp?.types ?? savedMispTypes(saved);
    if (types.length === 0) {
      errors["config.types"] = "Select at least one MISP attribute type.";
    }
  }
  if (moduleId === "github") {
    if (checkRequired("owner") && !effectiveFieldValue(saved, draft, "owner")) {
      errors["config.owner"] = "Enter a repository owner.";
    }
    if (checkRequired("repo") && !effectiveFieldValue(saved, draft, "repo")) {
      errors["config.repo"] = "Enter a repository name.";
    }
  }

  const selectedProxy = draft.proxy ?? provider.proxy ?? "";
  if (selectedProxy) {
    const known = proxies?.find((p) => p.id === selectedProxy);
    if (known?.reachable_from?.core === false) {
      errors.proxy = `${CORE_PROXY_MSG} Choose a Core-reachable proxy or Direct HTTPS.`;
    } else if (!known && proxiesConfirmed) {
      errors.proxy = "Saved proxy no longer exists. Choose a Core-reachable proxy or Direct HTTPS.";
    }
  }
  return errors;
}

// Apply only edits to Core's latest stored intent. A preset's effective URL, branch
// or headers must not become overrides just because another field was edited.
export function applySource(stored: FeedProviderDef, draft: SourceDraft): FeedProviderDef {
  const { config, resetConfig, misp, headers, ...route } = draft;
  const next = { ...stored };
  if (route.proxy !== undefined) next.proxy = route.proxy || null;
  if (route.trust_store !== undefined) next.trust_store = route.trust_store || null;
  const hasConfigEdits =
    Boolean(config && Object.keys(config).length > 0) ||
    Boolean(resetConfig && resetConfig.length > 0) ||
    Boolean(misp && Object.keys(misp).length > 0) ||
    headers !== undefined;

  if (hasConfigEdits) {
    const changes = { ...asRecord(stored.config) };
    for (const key of resetConfig ?? []) {
      Reflect.deleteProperty(changes, key);
    }
    for (const [key, raw] of Object.entries(config ?? {})) {
      changes[key] = configValue(key, raw);
    }
    if (misp?.types !== undefined) {
      if (misp.types.length === 0) {
        throw new Error("Select at least one MISP attribute type.");
      }
      changes.types = [...misp.types];
    }
    if (misp?.to_ids_only !== undefined) changes.to_ids_only = misp.to_ids_only;
    if (misp?.published_only !== undefined) changes.published_only = misp.published_only;
    if (headers) {
      changes.headers = merge3(headers.base, headerMap(headers.rows), asRecord(changes.headers));
    }
    next.config = changes;
  }
  return next;
}

function fieldInheritanceInfo(
  key: string,
  inheritance: SourceInheritance | undefined,
  draft: SourceDraft,
): { wrap: boolean; source: string; overridden: boolean; resetInDraft: boolean; baselineValue: unknown } {
  if (!inheritance?.presetId || inheritance.detached) {
    return { wrap: false, source: "Picket default", overridden: false, resetInDraft: false, baselineValue: undefined };
  }
  const prov = inheritance.provenance?.[`config.${key}`];
  const hasInheritedKey = Object.hasOwn(inheritance.inheritedConfig, key);
  const hasStoredKey = Object.hasOwn(inheritance.storedConfig, key);
  const resetInDraft = Boolean(draft.resetConfig?.includes(key));
  const editedInDraft =
    Boolean(draft.config && Object.hasOwn(draft.config, key)) ||
    Boolean(draft.misp && Object.hasOwn(draft.misp, key)) ||
    (key === "headers" && draft.headers !== undefined);
  const wrap = hasInheritedKey || Boolean(prov);
  const fromPreset = prov?.source === "preset" || prov?.inherited_from === "preset" || hasInheritedKey;
  const overridden = !resetInDraft && (editedInDraft || hasStoredKey || prov?.source === "override");
  const baselineValue = hasInheritedKey ? inheritance.inheritedConfig[key] : prov?.inherited;
  return {
    wrap,
    source: fromPreset ? "From preset" : "Picket default",
    overridden,
    resetInDraft,
    baselineValue,
  };
}

function formatBaselineHint(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.join(", ");
  return undefined;
}

function schemeOptionsFor(activeScheme: string): { value: string; label: string }[] {
  const base: { value: string; label: string }[] = AUTH_SCHEME_OPTIONS.map((o) => ({ value: o.value, label: o.label }));
  if (activeScheme && !base.some((o) => o.value === activeScheme)) {
    base.push({ value: activeScheme, label: escapeControl(activeScheme) });
  }
  return base;
}

function CredentialSelect({
  label,
  schemeLabel,
  raw,
  rememberedScheme,
  optional,
  original,
  secrets,
  secretsConfirmed,
  onChangeValue,
  onChangeScheme,
  onOpenNested,
}: Readonly<{
  label: string;
  schemeLabel?: string;
  raw: string;
  rememberedScheme: string;
  optional: boolean;
  original?: unknown;
  secrets: readonly SecretView[] | undefined;
  secretsConfirmed: boolean;
  onChangeValue: (value: string, scheme: string) => void;
  onChangeScheme?: (scheme: string, nextValue: string) => void;
  onOpenNested?: (request: Dependency) => void;
}>) {
  const current = schemedSecretOf(raw);
  const name = current?.name ?? "";
  const savedRef = schemedSecretOf(original);
  const activeScheme = current ? current.scheme : rememberedScheme || savedRef?.scheme || "";
  const isCompound = Boolean(raw && !current);
  const options = buildSecretOptions(secrets, [name], optional ? "None" : "Choose a secret", secretsConfirmed);
  // Compound references can be kept verbatim or replaced, never rendered as text.
  if (isCompound) options.push({ value: "*", label: "Keep existing reference" });

  function selectSecret(value: string) {
    if (value === "*") {
      onChangeValue(raw, activeScheme);
      return;
    }
    if (!value) {
      onChangeValue("", activeScheme);
      return;
    }
    if (savedRef && value === savedRef.name && activeScheme === savedRef.scheme) {
      onChangeValue(asString(original), activeScheme);
      return;
    }
    onChangeValue(schemedReference(activeScheme, value), activeScheme);
  }

  return (
    <>
      {schemeLabel && !isCompound && onChangeScheme && (
        <Choice
          label={schemeLabel}
          value={activeScheme}
          options={schemeOptionsFor(activeScheme)}
          onChange={(nextScheme) => {
            const nextValue = name ? schemedReference(nextScheme, name) : "";
            onChangeScheme(nextScheme, nextValue);
          }}
        />
      )}
      <Choice
        label={label}
        value={isCompound ? "*" : name}
        options={options}
        create={onOpenNested ? { page: "secrets", open: onOpenNested } : undefined}
        onChange={selectSecret}
      />
    </>
  );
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
  const idsInfo = fieldInheritanceInfo("to_ids_only", inheritance, draft);
  const pubInfo = fieldInheritanceInfo("published_only", inheritance, draft);

  const initialTypes = savedMispTypes(saved);
  const baselineTypes = Array.isArray(typesInfo.baselineValue)
    ? typesInfo.baselineValue.filter((t): t is string => typeof t === "string")
    : [...MISP_ATTRIBUTE_TYPES];
  const selectedTypes = typesInfo.resetInDraft ? baselineTypes : (draft.misp?.types ?? initialTypes);

  const initialToIds = typeof saved.to_ids_only === "boolean" ? saved.to_ids_only : true;
  const baselineToIds = typeof idsInfo.baselineValue === "boolean" ? idsInfo.baselineValue : true;
  const toIdsOnly = idsInfo.resetInDraft ? baselineToIds : (draft.misp?.to_ids_only ?? initialToIds);

  const initialPublished = typeof saved.published_only === "boolean" ? saved.published_only : false;
  const baselinePublished = typeof pubInfo.baselineValue === "boolean" ? pubInfo.baselineValue : false;
  const publishedOnly = pubInfo.resetInDraft ? baselinePublished : (draft.misp?.published_only ?? initialPublished);

  function patchMisp(nextMisp: MispDraft, clearResetKey: string) {
    const cleaned: MispDraft = { ...nextMisp };
    if (cleaned.types !== undefined && sameTypeSet(cleaned.types, initialTypes)) {
      delete cleaned.types;
    }
    if (cleaned.to_ids_only === initialToIds) delete cleaned.to_ids_only;
    if (cleaned.published_only === initialPublished) delete cleaned.published_only;
    const nextReset = (draft.resetConfig ?? []).filter((k) => k !== clearResetKey);
    const nextDraft: SourceDraft = { ...draft };
    if (Object.keys(cleaned).length > 0) nextDraft.misp = cleaned;
    else delete nextDraft.misp;
    if (nextReset.length > 0) nextDraft.resetConfig = nextReset;
    else delete nextDraft.resetConfig;
    onChange(nextDraft);
  }

  function toggleType(typeName: string) {
    const exists = selectedTypes.includes(typeName);
    const nextTypes = exists
      ? selectedTypes.filter((t) => t !== typeName)
      : MISP_ATTRIBUTE_TYPES.filter((t) => selectedTypes.includes(t) || t === typeName);
    patchMisp({ ...draft.misp, types: nextTypes }, "types");
  }

  const typesControls = (
    <div>
      {MISP_ATTRIBUTE_TYPES.map((t) => (
        <label key={t} className="check-row">
          <input
            type="checkbox"
            checked={selectedTypes.includes(t)}
            onChange={() => toggleType(t)}
          />
          <span>{t}</span>
        </label>
      ))}
      {(fieldErrors["config.types"] || selectedTypes.length === 0) && (
        <span className="field-error" role="alert">
          {fieldErrors["config.types"] ?? "Select at least one MISP attribute type."}
        </span>
      )}
    </div>
  );

  const toIdsControl = (
    <Toggle
      label="IDS-flagged attributes only"
      value={toIdsOnly}
      onChange={(v) => patchMisp({ ...draft.misp, to_ids_only: v }, "to_ids_only")}
    />
  );

  const publishedControl = (
    <Toggle
      label="Published events only"
      value={publishedOnly}
      onChange={(v) => patchMisp({ ...draft.misp, published_only: v }, "published_only")}
    />
  );

  return (
    <>
      {typesInfo.wrap ? (
        <InheritedField
          inline
          label="MISP attribute types"
          source={typesInfo.source}
          baseline={formatBaselineHint(typesInfo.baselineValue)}
          reset={typesInfo.overridden ? () => onResetKey("types") : undefined}
        >
          {typesControls}
        </InheritedField>
      ) : (
        <fieldset className="field">
          <legend>MISP attribute types</legend>
          {typesControls}
        </fieldset>
      )}
      {idsInfo.wrap ? (
        <InheritedField
          inline
          label="IDS-flagged attributes only"
          source={idsInfo.source}
          baseline={formatBaselineHint(idsInfo.baselineValue)}
          reset={idsInfo.overridden ? () => onResetKey("to_ids_only") : undefined}
        >
          {toIdsControl}
        </InheritedField>
      ) : (
        toIdsControl
      )}
      {pubInfo.wrap ? (
        <InheritedField
          inline
          label="Published events only"
          source={pubInfo.source}
          baseline={formatBaselineHint(pubInfo.baselineValue)}
          reset={pubInfo.overridden ? () => onResetKey("published_only") : undefined}
        >
          {publishedControl}
        </InheritedField>
      ) : (
        publishedControl
      )}
    </>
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
  const [pendingAuthScheme, setPendingAuthScheme] = useState("");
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

  function changeHeaders(rows: Header[]) {
    const nextReset = (draft.resetConfig ?? []).filter((k) => k !== "headers");
    const nextDraft: SourceDraft = { ...draft };
    if (nextReset.length > 0) nextDraft.resetConfig = nextReset;
    else delete nextDraft.resetConfig;
    if (deepEqual(normalizedHeaders(rows), normalizedHeaders(savedHeaders))) {
      delete nextDraft.headers;
      onChange(nextDraft);
      return;
    }
    nextDraft.headers = { base: effectiveBaseHeaders, rows };
    onChange(nextDraft);
  }

  function updateAuthRow(nextValue: string, nextScheme: string) {
    setPendingAuthScheme(nextScheme);
    if (!auth) {
      if (!nextValue) return;
      changeHeaders([...headers, { id: ":auth", name: "Authorization", value: nextValue, scheme: nextScheme, authorization: true }]);
      return;
    }
    if (!nextValue && !Object.hasOwn(effectiveBaseHeaders, auth.id)) {
      changeHeaders(headers.filter((h) => h !== auth));
      return;
    }
    changeHeaders(headers.map((h) => (h === auth ? { ...h, value: nextValue, scheme: nextScheme } : h)));
  }

  const authRowContent = (
    <CredentialSelect
      label="Credential secret"
      schemeLabel="Authorization scheme"
      raw={auth?.value ?? ""}
      rememberedScheme={auth?.scheme ?? pendingAuthScheme}
      optional
      original={auth && effectiveBaseHeaders[auth.id]}
      secrets={secrets}
      secretsConfirmed={secretsConfirmed}
      onChangeValue={updateAuthRow}
      onChangeScheme={(nextScheme, nextValue) => {
        setPendingAuthScheme(nextScheme);
        if (auth) {
          changeHeaders(headers.map((h) => (h === auth ? { ...h, value: nextValue, scheme: nextScheme } : h)));
        }
      }}
      onOpenNested={onOpenNested}
    />
  );

  return (
    <>
      {draft.config?.url !== undefined && headers.some((h) => h.value && !literal(h.name)) && (
        <Note severity="warning">Check the destination before saving. The new URL will receive the selected credentials.</Note>
      )}
      {headersInfo.wrap && headersInfo.overridden && (
        <div className="field-source">
          <span>Headers · Overridden</span>
          <button type="button" className="text-link" onClick={onResetHeaders}>
            Reset headers to preset
          </button>
        </div>
      )}
      <div className="field">
        <span>Authorization header secret (optional)</span>
        {authRowContent}
      </div>
      {headers.map((row, i) => {
        if (row === auth) return null;
        const change = (patch: Partial<Header>) =>
          changeHeaders(headers.map((h) => (h === row ? { ...h, ...patch } : h)));
        return (
          <div className="field" key={row.id}>
            <span>Custom header</span>
            <input
              aria-label={`Header ${i + 1} name`}
              value={row.name}
              placeholder="Header name"
              onChange={(e) => {
                const name = e.target.value;
                change({ name, value: literal(name) === literal(row.name) ? row.value : "" });
              }}
            />
            {literal(row.name) ? (
              <input
                aria-label={`Header ${i + 1} value`}
                value={row.value}
                onChange={(e) => change({ value: e.target.value })}
              />
            ) : (
              <CredentialSelect
                label={`Header ${i + 1} secret`}
                schemeLabel={`Header ${i + 1} scheme`}
                raw={row.value}
                rememberedScheme={row.scheme ?? ""}
                optional={false}
                original={effectiveBaseHeaders[row.id]}
                secrets={secrets}
                secretsConfirmed={secretsConfirmed}
                onChangeValue={(value, scheme) => change({ value, scheme })}
                onChangeScheme={(scheme, value) => change({ value, scheme })}
                onOpenNested={onOpenNested}
              />
            )}
            <button type="button" className="text-link" onClick={() => changeHeaders(headers.filter((h) => h !== row))}>
              Remove header
            </button>
          </div>
        );
      })}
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

function buildProviderProxyOptions(
  proxies: readonly ProxyDef[],
  selectedProxy: string,
  proxiesConfirmed: boolean,
): { value: string; label: string }[] {
  const options = [
    { value: "", label: "Direct HTTPS" },
    ...proxies.map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
  ];
  if (selectedProxy && !proxies.some((p) => p.id === selectedProxy)) {
    const suffix = proxiesConfirmed ? " (deleted proxy)" : " (saved proxy)";
    options.push({ value: selectedProxy, label: `${escapeControl(selectedProxy)}${suffix}` });
  }
  return options;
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
  const proxiesConfirmed = proxiesQuery.isSuccess && !proxiesQuery.isFetching;
  const selectedProxyDef = proxy ? proxies.find((p) => p.id === proxy) : undefined;
  const proxyOptions = buildProviderProxyOptions(proxies, proxy, proxiesConfirmed);

  let proxyProblem: string | null = null;
  if (selectedProxyDef?.reachable_from?.core === false) {
    proxyProblem = `${CORE_PROXY_MSG} Choose a Core-reachable proxy or Direct HTTPS.`;
  } else if (proxy && !selectedProxyDef && proxiesConfirmed) {
    proxyProblem = "Saved proxy no longer exists. Choose a Core-reachable proxy or Direct HTTPS.";
  }

  function proxyUnavailableReason(id: string): string | undefined {
    if (!id) return undefined;
    const found = proxies.find((p) => p.id === id);
    if (found) {
      return found.reachable_from?.core === false ? `${CORE_PROXY_MSG} Gateway-only proxy.` : undefined;
    }
    return proxiesConfirmed ? "Proxy no longer exists" : undefined;
  }

  return (
    <>
      {proxiesQuery.isError && (
        <Note
          severity="warning"
          title="Could not load proxies"
          action={
            <button type="button" className="text-link" onClick={() => void proxiesQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(proxiesQuery.error)} Existing proxy references are preserved.</p>
        </Note>
      )}
      <div className="field">
        <span>Proxy</span>
        <Choice
          label="Proxy"
          value={proxy}
          options={proxyOptions}
          unavailable={proxyUnavailableReason}
          create={onOpenNested ? { page: "proxies", coreRequired: true, open: onOpenNested } : undefined}
          onChange={(v) => onChangeRoute("proxy", v)}
        />
        {(fieldErrors.proxy || proxyProblem) && (
          <span className="field-error" role="alert">
            {fieldErrors.proxy ?? proxyProblem}
          </span>
        )}
      </div>
      <div className="field">
        <span>Trust store</span>
        <Choice
          label="Trust store"
          value={trust}
          options={buildStoreOptions(storesQuery.data, trust, "Mozilla roots (default)")}
          create={onOpenNested ? { page: "stores", open: onOpenNested } : undefined}
          onChange={(v) => onChangeRoute("trust_store", v)}
        />
      </div>
    </>
  );
}

function wrapMaybeInherited(
  key: string,
  label: string,
  inheritance: SourceInheritance | undefined,
  draft: SourceDraft,
  onResetKey: (key: string) => void,
  content: ReactNode,
  asLabelWrapper = true,
) {
  const info = fieldInheritanceInfo(key, inheritance, draft);
  if (info.wrap) {
    return (
      <InheritedField
        inline
        label={label}
        source={info.source}
        baseline={formatBaselineHint(info.baselineValue)}
        reset={info.overridden ? () => onResetKey(key) : undefined}
      >
        {content}
      </InheritedField>
    );
  }
  if (asLabelWrapper) {
    return (
      <label className="field">
        <span>{label}</span>
        {content}
      </label>
    );
  }
  return (
    <div className="field">
      <span>{label}</span>
      {content}
    </div>
  );
}

export function ProviderSource({
  provider,
  draft,
  onChange,
  inheritance,
  fieldErrors = {},
  onOpenNested,
}: Readonly<{
  provider: FeedProviderDef;
  draft: SourceDraft;
  onChange: (next: SourceDraft) => void;
  inheritance?: SourceInheritance;
  fieldErrors?: Record<string, string>;
  onOpenNested?: (request: Dependency) => void;
}>) {
  const { module, config } = provider;
  const saved = asRecord(config);
  const secrets = useSecrets();
  const proxies = useEntities("proxies");
  const stores = useEntities("trust-stores");
  const secretsConfirmed = secrets.isSuccess && !secrets.isFetching;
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

  function field(key: Field, fallback = "") {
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

  function renderTextField(key: Field, label: string, placeholder: string, fallback = "") {
    const control = field(key, fallback);
    const err = fieldErrors[`config.${key}`];
    const inputEl = (
      <>
        <input
          aria-label={label}
          value={control.value}
          placeholder={placeholder}
          onChange={(e) => control.onChange(e.target.value)}
          {...(key === "min_risk_score" ? { type: "number", min: 0, max: 10, step: "any" } : {})}
        />
        {err && (
          <span className="field-error" role="alert">
            {err}
          </span>
        )}
      </>
    );
    return wrapMaybeInherited(key, label, inheritance, draft, resetConfigKey, inputEl, true);
  }

  function route(key: "proxy" | "trust_store", value: string) {
    const next = { ...draft, [key]: value };
    if (value === (provider[key] ?? "")) Reflect.deleteProperty(next, key);
    onChange(next);
  }

  const token = field("token");
  const archive = field("archive", "auto");

  return (
    <>
      {module === "github" && (
        <>
          {renderTextField("owner", "Repository owner", "org-name")}
          {renderTextField("repo", "Repository name", "lists")}
          {renderTextField("branch", "Branch (optional)", "main")}
          {wrapMaybeInherited(
            "token",
            "GitHub token secret (optional)",
            inheritance,
            draft,
            resetConfigKey,
            <CredentialSelect
              label="Credential secret"
              raw={token.value}
              rememberedScheme=""
              optional
              secrets={secrets.data}
              secretsConfirmed={secretsConfirmed}
              onChangeValue={(value) => token.onChange(value)}
              onOpenNested={onOpenNested}
            />,
            false,
          )}
        </>
      )}
      {module === "emerging_threats" && (
        <>
          {renderTextField("suricata_version", "Suricata version", "8.0.7", "8.0.7")}
          {renderTextField("base_url", "Mirror base URL (optional)", "https://rules.emergingthreats.net")}
        </>
      )}
      {module === "alphamountain_threat_1000" && (
        <>
          {renderTextField("url", "CSV URL (optional)", "https://files.alphamountain.ai/...")}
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
              inheritance,
              draft,
              resetConfigKey,
              <Choice label="Archive format" options={ARCHIVE_FORMATS} {...archive} />,
              false,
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
