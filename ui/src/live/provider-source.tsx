import { useSecrets } from "@/api/queries/core";
import { useEntities } from "@/api/queries/entities";
import type { FeedProviderDef } from "@/api/types";
import { deepEqual, merge3 } from "@/lib/merge";
import { LITERAL_HEADERS, schemedReference, schemedSecretOf } from "@/lib/secret-refs";
import { ARCHIVE_FORMATS } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Choice, Note } from "../../console/primitives";
import { asRecord, asString, generateRuleUuidHex, omitKey } from "./helpers";
import { buildSecretOptions, buildStoreOptions } from "./references";

// Saved rows keep their original name as the ID through edits. A colon cannot occur
// in an HTTP header name, so new rows have a separate set of keys.
type Header = { id: string; name: string; value: string; authorization?: boolean };
type Field = "url" | "owner" | "repo" | "branch" | "token" | "archive" | "suricata_version" | "base_url" | "min_risk_score";

export interface SourceDraft {
  config?: Partial<Record<Field, string>>;
  headers?: { base: Record<string, unknown>; rows: Header[] };
  proxy?: string;
  trust_store?: string;
}

function literal(name: string) {
  return (LITERAL_HEADERS as readonly string[]).includes(name.trim().toLowerCase());
}

function headerMap(rows: Header[]) {
  const names = new Set<string>();
  const active = rows.filter((h) => !h.authorization || h.value);
  return Object.fromEntries(active.map(({ name, value }) => {
    const key = name.trim();
    if (!key) throw new Error("Enter a header name.");
    if (names.has(key.toLowerCase())) throw new Error("Use each header name only once.");
    names.add(key.toLowerCase());
    if (!literal(key) && !value) throw new Error(`Choose a secret for ${key}.`);
    return [key, value];
  }));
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

// Apply only edits to Core's latest stored intent. A preset's effective URL, branch
// or headers must not become overrides just because another field was edited.
export function applySource(stored: FeedProviderDef, draft: SourceDraft): FeedProviderDef {
  const { config, headers, ...route } = draft;
  const next = { ...stored };
  if (route.proxy !== undefined) next.proxy = route.proxy || null;
  if (route.trust_store !== undefined) next.trust_store = route.trust_store || null;
  if (config || headers) {
    const changes = { ...asRecord(stored.config) };
    for (const [key, raw] of Object.entries(config ?? {})) changes[key] = configValue(key, raw);
    if (headers) {
      changes.headers = merge3(headers.base, headerMap(headers.rows), asRecord(changes.headers));
    }
    next.config = changes;
  }
  return next;
}

export function ProviderSource({
  provider, draft, onChange,
}: Readonly<{
  provider: FeedProviderDef;
  draft: SourceDraft;
  onChange: (next: SourceDraft) => void;
}>) {
  const { module, config } = provider;
  const saved = asRecord(config);
  const secrets = useSecrets();
  const proxies = useEntities("proxies");
  const stores = useEntities("trust-stores");
  const proxy = draft.proxy ?? provider.proxy ?? "";
  const trust = draft.trust_store ?? provider.trust_store ?? "";
  const routes = (proxies.data ?? []).filter((p) => p.reachable_from?.core !== false);
  const baseHeaders = draft.headers?.base ?? asRecord(saved.headers);
  const savedHeaders = Object.entries(baseHeaders).map(([name, value]) => ({
    id: name, name, value: asString(value), authorization: name.toLowerCase() === "authorization",
  }));
  const headers = draft.headers?.rows ?? savedHeaders;
  const auth = headers.find((h) => h.authorization);

  function changeHeaders(rows: Header[]) {
    if (deepEqual(rows, savedHeaders)) {
      const next = { ...draft };
      delete next.headers;
      onChange(next);
    } else onChange({ ...draft, headers: { base: baseHeaders, rows } });
  }

  function field(key: Field, fallback = "") {
    const raw = saved[key];
    const initial = typeof raw === "number" || typeof raw === "string" ? String(raw) : fallback;
    return {
      value: draft.config?.[key] ?? initial,
      onChange: (value: string) => {
        const next = { ...draft };
        next.config = value === initial ? omitKey(draft.config ?? {}, key) : { ...draft.config, [key]: value };
        if (!Object.keys(next.config).length) delete next.config;
        onChange(next);
      },
    };
  }

  function input(key: Field, label: string, placeholder: string, fallback = "") {
    const control = field(key, fallback);
    return (
      <label className="field">
        <span>{label}</span>
        <input value={control.value} placeholder={placeholder} onChange={(e) => control.onChange(e.target.value)}
          {...(key === "min_risk_score" ? { type: "number", min: 0, max: 10, step: "any" } : {})} />
      </label>
    );
  }

  function credential(label: string, raw: string, change: (value: string) => void, optional = false, original?: unknown) {
    const current = schemedSecretOf(raw);
    const name = current?.name ?? "";
    const savedRef = schemedSecretOf(original);
    function select(value: string) {
      if (value === "*") change(raw);
      else if (value && value === savedRef?.name) change(asString(original));
      else change(value && schemedReference(current?.scheme ?? savedRef?.scheme ?? "", value));
    }
    const options = buildSecretOptions(secrets.data, [name], optional ? "None" : "Choose a secret");
    // Compound references can be kept verbatim or replaced, never rendered as text.
    if (raw && !current) options.push({ value: "*", label: "Keep existing reference" });
    return (
      <Choice label={label} value={raw && !current ? "*" : name} options={options} onChange={select} />
    );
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
          {input("owner", "Repository owner", "org-name")}
          {input("repo", "Repository name", "lists")}
          {input("branch", "Branch (optional)", "main")}
          <div className="field">
            <span>GitHub token secret (optional)</span>
            {credential("Credential secret", token.value, token.onChange, true)}
          </div>
        </>
      )}
      {module === "emerging_threats" && (
        <>
          {input("suricata_version", "Suricata version", "8.0.7", "8.0.7")}
          {input("base_url", "Mirror base URL (optional)", "https://rules.emergingthreats.net")}
        </>
      )}
      {module === "alphamountain_threat_1000" && (
        <>
          {input("url", "CSV URL (optional)", "https://files.alphamountain.ai/...")}
          {input("min_risk_score", "Minimum risk score (0–10)", "7", "7")}
        </>
      )}
      {(module === "http" || module === "misp") && (
        <>
          {input("url", module === "misp" ? "MISP base URL" : "Download URL", module === "misp" ? "https://misp.example.org" : "https://example.org/list.txt")}
          {module === "http" && (
            <div className="field">
              <span>Archive format</span>
              <Choice label="Archive format" options={ARCHIVE_FORMATS} {...archive} />
            </div>
          )}
          {draft.config?.url !== undefined && headers.some((h) => h.value && !literal(h.name)) && (
            <Note severity="warning">Check the destination before saving. The new URL will receive the selected credentials.</Note>
          )}
          <div className="field">
            <span>Authorization header secret (optional)</span>
            {credential("Credential secret", auth?.value ?? "", (value) => {
              if (!auth) changeHeaders([...headers, { id: ":auth", name: "Authorization", value, authorization: true }]);
              else if (!value && !Object.hasOwn(baseHeaders, auth.id)) changeHeaders(headers.filter((h) => h !== auth));
              else changeHeaders(headers.map((h) => h === auth ? { ...h, value } : h));
            }, true, auth && baseHeaders[auth.id])}
          </div>
          {headers.map((row, i) => {
            if (row === auth) return null;
            const change = (patch: Partial<Header>) => changeHeaders(headers.map((h) => h === row ? { ...h, ...patch } : h));
            return (
              <div className="field" key={row.id}>
                <span>Custom header</span>
                <input aria-label={`Header ${i + 1} name`} value={row.name} placeholder="Header name" onChange={(e) => {
                  const name = e.target.value;
                  change({ name, value: literal(name) === literal(row.name) ? row.value : "" });
                }} />
                {literal(row.name)
                  ? <input aria-label={`Header ${i + 1} value`} value={row.value} onChange={(e) => change({ value: e.target.value })} />
                  : credential(`Header ${i + 1} secret`, row.value, (value) => change({ value }), false, baseHeaders[row.id])}
                <button type="button" className="text-link" onClick={() => changeHeaders(headers.filter((h) => h !== row))}>
                  Remove header
                </button>
              </div>
            );
          })}
          <button type="button" className="action secondary" onClick={() => changeHeaders([...headers, { id: `:${generateRuleUuidHex()}`, name: "", value: "" }])}>
            Add header
          </button>
        </>
      )}
      <div className="field">
        <span>Proxy</span>
        <Choice label="Proxy" value={proxy} options={[
          { value: "", label: "Direct HTTPS" },
          ...routes.map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
          ...(proxy && !routes.some((p) => p.id === proxy) ? [{ value: proxy, label: escapeControl(proxy) }] : []),
        ]} onChange={(v) => route("proxy", v)} />
      </div>
      <div className="field">
        <span>Trust store</span>
        <Choice label="Trust store" value={trust} options={buildStoreOptions(stores.data, trust, "Mozilla roots (default)")}
          onChange={(v) => route("trust_store", v)} />
      </div>
    </>
  );
}
