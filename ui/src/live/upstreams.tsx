import { useEffect, useId, useMemo, useRef, useState, type ReactNode, type SyntheticEvent } from "react";
import { Autocomplete } from "@base-ui/react/autocomplete";
import { Dialog } from "@base-ui/react/dialog";
import { ArrowDown, ArrowUp, ChevronDown, Globe, Plus, Server, X } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useReferences, useSettings } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import {
  resolveUpstreamDraft,
  resolveUpstreamGroupDraft,
  useUpstreamGroupHealth,
  useUpstreamGroupPresets,
  useUpstreamGroupResolved,
  useUpstreamHealth,
  useUpstreamPresets,
  useUpstreamResolved,
} from "@/api/queries/network";
import type {
  EdgeView,
  GroupMemberHealth,
  ProxyDef,
  ResolvedView,
  TrustStoreDef,
  UpstreamDef,
  UpstreamGroupDef,
  UpstreamPathHealth,
  UpstreamPresetInfo,
} from "@/api/types";
import { UPSTREAM_GROUP_LAYERS, UPSTREAM_LAYERS, overIntent, sameJson } from "@/features/lists/inherit";
import { groupTransport } from "@/features/network/references";
import { isSlug } from "@/lib/ids";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  FactList,
  Identity,
  InheritedField,
  InlineEdit,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  Section,
  SettingInput,
  SettingLabel,
  State,
  Toggle,
  editMark,
  type Dependency,
  type FactRow,
  SavingFields,
} from "../../console/primitives";
import { useScopedDiscardDialog } from "../../console/drafts";
import { useShellOverlay } from "../../console/overlay-context";
import { fmt, lowerLabel, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import {
  classifyLiveDnsGroups,
  encryptedGroupUnavailableReason,
  forwardingGroupUnavailableReason,
  groupConsumerRequirements,
  groupRoutingGuidance,
  lookupGroupUnavailableReason,
  proxyReachabilityProblem,
  type ProposedGroupRequirements,
  type ProxyReachRequirement,
} from "./dns-groups";
import { NestedCreateDialog } from "./nested-create";
import {
  asRecord,
  asString,
  defaultPortForProtocol,
  formatEndpoint,
  healthLabel,
  healthTone,
  liveListCount,
  normalizeOperator,
  omitKey,
  protocolLabel,
  senderOptions,
  shouldSelectLiveRow,
  slugify,
  useLatestAsync,
} from "./helpers";
import { useLiveSession } from "./provider";
import {
  EntityConflictBanner,
  InspectorErrorState,
  LiveDeleteSection,
  LiveReferences,
  SavedWarningsNote,
  buildStoreOptions,
  formatSavedNotice,
  outcomeWarningMessages,
} from "./references";
import { mapWriteError } from "./write-feedback";

const PRESET_OPERATORS = ["cloudflare", "quad9", "nextdns"] as const;
const OPERATOR_PATTERN = /^[a-z0-9._-]{1,64}$/;

function validateCustomOperator(raw: unknown): string | null {
  const normalized = normalizeOperator(asString(raw));
  if (!normalized) return "Enter a value for DNS provider.";
  if (!OPERATOR_PATTERN.test(normalized)) {
    return "Use 1 to 64 letters, digits, dots, underscores or hyphens for DNS provider.";
  }
  return null;
}

// Core reads the port as a 16-bit integer: a blank, fractional or oversized value fails to parse before Core can
// name the field. An omitted port inherits the preset or protocol default.
function validatePort(raw: unknown): string | null {
  if (raw === undefined) return null;
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 1 && raw <= 65535) return null;
  return "Enter a port from 1 to 65535.";
}

interface PresetRef {
  id: string;
  params: Record<string, unknown>;
}

function parsePresetRef(raw: unknown): PresetRef | null {
  const rec = asRecord(raw);
  const id = asString(rec.id);
  if (!id) return null;
  return { id, params: asRecord(rec.params) };
}

function knownOperators(upstreams: UpstreamDef[]): string[] {
  const seen = new Set<string>(PRESET_OPERATORS);
  for (const u of upstreams) {
    const op = normalizeOperator(u.operator ?? "");
    if (op) seen.add(op);
  }
  return [...seen].sort((a, b) => a.localeCompare(b));
}

function protocolOptions() {
  return [
    { value: "dot", label: "DNS over TLS (DoT)" },
    { value: "doh", label: "DNS over HTTPS (DoH)" },
    { value: "udp", label: "Plain DNS (UDP)" },
    { value: "tcp", label: "Plain DNS (TCP)" },
  ];
}

function clearErrorKeys(prev: Record<string, string>, keys: readonly string[]): Record<string, string> {
  let next = prev;
  for (const key of keys) {
    if (Object.hasOwn(next, key)) next = omitKey(next, key);
  }
  return next;
}

function applyOverridesPatch(
  base: Record<string, unknown>,
  patch: Record<string, unknown>,
): Record<string, unknown> {
  const next = { ...base };
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) Reflect.deleteProperty(next, k);
    else next[k] = v;
  }
  return next;
}

function comparableUpstreamStored(stored: unknown): Record<string, unknown> {
  const copy = { ...asRecord(stored) };
  delete copy.owner;
  return copy;
}

function comparableGroupStored(stored: unknown): Record<string, unknown> {
  const copy = { ...asRecord(stored) };
  delete copy.members;
  delete copy.system;
  return copy;
}

function strategyLabel(strategy: string | undefined): string {
  if (strategy === "failover") return "Failover";
  return "Fastest";
}

function UpstreamPathCard({ path }: Readonly<{ path: UpstreamPathHealth }>) {
  const rows: FactRow[] = [
    {
      label: "Status",
      value: <State tone={healthTone(path.state)}>{healthLabel(path.state, path.errors_24h)}</State>,
    },
  ];
  if (path.skipped_reason) {
    rows.push({ label: "Skipped reason", value: escapeControl(path.skipped_reason) });
  }
  if (path.queries_24h > 0 || path.state === "healthy" || path.state === "errors") {
    rows.push(
      { label: "Queries (24h)", value: fmt(path.queries_24h) },
      { label: "Errors (24h)", value: fmt(path.errors_24h) },
      {
        label: "Median response",
        value: path.median_ms != null ? `${path.median_ms.toFixed(1)} ms` : "—",
      },
    );
  }
  return (
    <div className="live-subcard">
      <strong>{escapeControl(path.label)}</strong>
      <FactList rows={rows} />
    </div>
  );
}

function UpstreamHealthSection({
  upstreamId,
  upstream,
  edges,
}: Readonly<{
  upstreamId: string;
  upstream: UpstreamDef;
  edges: EdgeView[];
}>) {
  const [sender, setSender] = useState("core");
  const effectiveSender = sender === "core" || edges.some((e) => e.id === sender) ? sender : "core";
  const healthQuery = useUpstreamHealth(upstreamId, effectiveSender);
  const health = healthQuery.data;

  return (
    <Section title="Endpoint health" action={<small>Last 24 hours</small>}>
      <Choice
        small
        label="Health source"
        value={effectiveSender}
        options={senderOptions(edges)}
        onChange={setSender}
      />
      <FactList
        rows={[
          { label: "Endpoint", value: formatEndpoint(upstream.protocol, upstream.ip, upstream.port) },
          { label: "Provider", value: upstream.operator ? escapeControl(upstream.operator) : "—" },
          ...(upstream.tls_host ? [{ label: "TLS hostname", value: escapeControl(upstream.tls_host) }] : []),
          ...(upstream.protocol === "doh" ? [{ label: "DoH path", value: escapeControl(upstream.path || "/dns-query") }] : []),
        ]}
      />
      {healthQuery.isPending && <p>Loading endpoint health…</p>}
      {healthQuery.error && (
        <Note
          severity="warning"
          title="Could not load endpoint health"
          action={
            <button type="button" className="text-link" onClick={() => void healthQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(healthQuery.error)}</p>
        </Note>
      )}
      {health?.paths.map((p) => <UpstreamPathCard key={`${p.group ?? "direct"}:${p.proxy ?? ""}`} path={p} />)}
    </Section>
  );
}

interface UpstreamDraftState {
  name: string;
  preset: PresetRef | null;
  overrides: Record<string, unknown>;
}

function buildUpstreamPayload(id: string, draft: UpstreamDraftState): Record<string, unknown> {
  const out: Record<string, unknown> = {
    id,
    name: draft.name.trim(),
    preset: draft.preset,
    ...draft.overrides,
  };
  if (draft.preset !== null) {
    // Preset provider identity is derived automatically by Core.
    delete out.operator;
  } else {
    const proto = asString(out.protocol) || "dot";
    out.protocol = proto;
    if (!Object.hasOwn(out, "port") || out.port === undefined) {
      out.port = defaultPortForProtocol(proto);
    }
    if (proto !== "doh") {
      delete out.path;
    }
    if (proto === "udp" || proto === "tcp") {
      delete out.tls_host;
      delete out.trust_store;
    }
    if (typeof out.operator === "string") {
      const normalized = normalizeOperator(out.operator);
      if (normalized) out.operator = normalized;
      else delete out.operator;
    }
  }
  return out;
}

function upstreamStoredOverrides(resolved: ResolvedView): Record<string, unknown> {
  const stored = asRecord(resolved.stored);
  const effective = asRecord(resolved.effective);
  const copy = { ...stored };
  const hasPreset = parsePresetRef(stored.preset) !== null;
  delete copy.id;
  delete copy.name;
  delete copy.preset;
  delete copy.owner;
  if (hasPreset) {
    delete copy.operator;
  } else {
    if (!Object.hasOwn(copy, "protocol") && typeof effective.protocol === "string") {
      copy.protocol = effective.protocol;
    }
    if (!Object.hasOwn(copy, "port") && effective.port !== undefined) {
      copy.port = effective.port;
    }
  }
  return copy;
}

function detachedOverridesFromEffective(
  overrides: Record<string, unknown>,
  effective: Record<string, unknown>,
): Record<string, unknown> {
  const protocol = asString(overrides.protocol ?? effective.protocol) || "dot";
  const ip = asString(overrides.ip ?? effective.ip);
  const rawPort = overrides.port ?? effective.port;
  const parsedPort = typeof rawPort === "number" ? rawPort : Number(rawPort);
  const port = Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : defaultPortForProtocol(protocol);
  const next: Record<string, unknown> = { protocol, ip, port };
  const operator = normalizeOperator(asString(overrides.operator ?? effective.operator));
  if (operator) next.operator = operator;
  if (protocol === "dot" || protocol === "doh") {
    const tlsHost = asString(overrides.tls_host ?? effective.tls_host);
    if (tlsHost) next.tls_host = tlsHost;
    const trustStore = asString(overrides.trust_store ?? effective.trust_store);
    if (trustStore) next.trust_store = trustStore;
    if (protocol === "doh") {
      next.path = asString(overrides.path ?? effective.path) || "/dns-query";
    }
  }
  const blockPageIps = overrides.block_page_ips ?? effective.block_page_ips;
  if (Array.isArray(blockPageIps) && blockPageIps.length > 0) {
    next.block_page_ips = blockPageIps;
  }
  return next;
}

function reconcileSamePresetOverrides(
  prevOverrides: Record<string, unknown>,
  nextPreset: PresetRef,
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...prevOverrides };
  delete next.operator;
  const presetProto = asString(nextPreset.params.transport) || "dot";
  const effProto = asString(next.protocol) || presetProto;
  if (effProto !== "doh") {
    if (presetProto === "doh") next.path = null;
    else delete next.path;
  } else if (next.path === null) {
    delete next.path;
  }
  if (effProto === "udp" || effProto === "tcp") {
    next.tls_host = null;
    next.trust_store = null;
  }
  return next;
}

interface SchemaParamOption {
  value: string;
  label: string;
}

interface SchemaParamSpec {
  key: string;
  label: string;
  description?: string;
  options?: SchemaParamOption[];
  defaultValue?: string;
}

function lookupSchemaPointer(root: Record<string, unknown>, ref: string): Record<string, unknown> {
  if (ref.startsWith("#/")) {
    let cursor: unknown = root;
    const parts = ref.slice(2).split("/");
    for (const rawPart of parts) {
      const part = rawPart.replaceAll("~1", "/").replaceAll("~0", "~");
      cursor = asRecord(cursor)[part];
    }
    const found = asRecord(cursor);
    if (Object.keys(found).length > 0) return found;
  }
  const name = ref.split("/").pop() ?? "";
  const defs = asRecord(root.$defs ?? root.definitions);
  return asRecord(defs[name]);
}

function resolveSchemaDef(root: Record<string, unknown>, prop: Record<string, unknown>): Record<string, unknown> {
  const seen = new Set<string>();
  let current = prop;
  while (typeof current.$ref === "string" && current.$ref.length > 0 && !seen.has(current.$ref)) {
    const ref = current.$ref;
    seen.add(ref);
    const target = lookupSchemaPointer(root, ref);
    const { $ref: _, ...rest } = current;
    current = { ...target, ...rest };
  }
  return current;
}

function formatEnumOption(key: string, val: string): string {
  if (key === "transport" && val === "dot") return "DNS over TLS (DoT)";
  if (key === "transport" && val === "doh") return "DNS over HTTPS (DoH)";
  if (key === "address") return val.toUpperCase();
  return val;
}

function formatConstOption(key: string, val: string, title: string, description: string): string {
  const base = title ? escapeControl(title) : formatEnumOption(key, val);
  return description ? `${base} — ${escapeControl(description)}` : base;
}

function extractSchemaOptions(
  root: Record<string, unknown>,
  key: string,
  prop: Record<string, unknown>,
): SchemaParamOption[] | undefined {
  if (Array.isArray(prop.enum)) {
    const values = prop.enum.filter((v): v is string => typeof v === "string");
    if (values.length > 0) {
      return values.map((v) => ({ value: v, label: formatEnumOption(key, v) }));
    }
  }
  let branches: unknown[] | null = null;
  if (Array.isArray(prop.oneOf)) branches = prop.oneOf;
  else if (Array.isArray(prop.anyOf)) branches = prop.anyOf;
  if (!branches) return undefined;
  const out: SchemaParamOption[] = [];
  for (const rawBranch of branches) {
    const branch = resolveSchemaDef(root, asRecord(rawBranch));
    if (typeof branch.const !== "string") continue;
    out.push({
      value: branch.const,
      label: formatConstOption(key, branch.const, asString(branch.title), asString(branch.description)),
    });
  }
  return out.length > 0 ? out : undefined;
}

function schemaParamsOf(presetInfo: UpstreamPresetInfo | undefined): SchemaParamSpec[] {
  const schema = asRecord(presetInfo?.params_schema);
  const props = asRecord(schema.properties);
  const out: SchemaParamSpec[] = [];
  for (const [key, rawProp] of Object.entries(props)) {
    const prop = resolveSchemaDef(schema, asRecord(rawProp));
    const options = extractSchemaOptions(schema, key, prop);
    const defaultValue = typeof prop.default === "string" ? prop.default : options?.[0]?.value;
    const label = key
      .replaceAll("_", " ")
      .replace(/^[a-z]/, (c) => c.toUpperCase());
    out.push({
      key,
      label,
      description: asString(prop.description) || undefined,
      options,
      defaultValue,
    });
  }
  return out;
}

function defaultParamsFromSchema(presetInfo: UpstreamPresetInfo | undefined): Record<string, unknown> {
  const params: Record<string, unknown> = {};
  for (const spec of schemaParamsOf(presetInfo)) {
    if (spec.defaultValue !== undefined) params[spec.key] = spec.defaultValue;
    else params[spec.key] = "";
  }
  return params;
}

function PresetParamControls({
  preset,
  presets,
  presetProblem,
  presetError,
  previewError,
  onRetryPreview,
  onChange,
}: Readonly<{
  preset: PresetRef | null;
  presets: UpstreamPresetInfo[];
  presetProblem?: string | null;
  presetError?: string;
  previewError?: string;
  onRetryPreview?: () => void;
  onChange: (next: PresetRef | null) => void;
}>) {
  const paramIdPrefix = useId();
  const presetOptions = [
    { value: "", label: "Custom (no preset)" },
    ...presets.map((p) => ({ value: p.id, label: escapeControl(p.title) })),
    ...(preset && !presets.some((p) => p.id === preset.id)
      ? [{ value: preset.id, label: escapeControl(preset.id) }]
      : []),
  ];
  const selectedInfo = preset ? presets.find((p) => p.id === preset.id) : undefined;
  const paramSpecs = schemaParamsOf(selectedInfo);

  function handlePresetSelect(id: string) {
    if (!id) {
      onChange(null);
      return;
    }
    const info = presets.find((p) => p.id === id);
    onChange({ id, params: defaultParamsFromSchema(info) });
  }

  return (
    <>
      <div className="field">
        <span>Preset</span>
        <Choice
          label="Preset"
          value={preset?.id ?? ""}
          options={presetOptions}
          onChange={handlePresetSelect}
        />
        {presetError && (
          <span className="field-error" role="alert">
            {presetError}
          </span>
        )}
      </div>
      {preset &&
        paramSpecs.map((spec) => {
          if (spec.options) {
            const current = asString(preset.params[spec.key]) || (spec.defaultValue ?? "");
            return (
              <div className="field" key={spec.key}>
                <span>{spec.label}</span>
                <Choice
                  label={spec.label}
                  value={current}
                  options={spec.options}
                  onChange={(v) => onChange({ ...preset, params: { ...preset.params, [spec.key]: v } })}
                />
              </div>
            );
          }
          const textValue = Object.hasOwn(preset.params, spec.key)
            ? asString(preset.params[spec.key])
            : (spec.defaultValue ?? "");
          return (
            <div className="field" key={spec.key}>
              <label htmlFor={`${paramIdPrefix}-${spec.key}`}>{spec.label}</label>
              <input
                id={`${paramIdPrefix}-${spec.key}`}
                aria-label={spec.label}
                placeholder={spec.description}
                value={textValue}
                onChange={(e) => onChange({ ...preset, params: { ...preset.params, [spec.key]: e.target.value } })}
              />
            </div>
          );
        })}
      {presetProblem && presetProblem !== presetError && (
        <Note severity="warning" title="Preset problem">
          <p>{escapeControl(presetProblem)}</p>
        </Note>
      )}
      {previewError && (
        <Note
          severity="warning"
          title="Could not preview preset"
          action={
            onRetryPreview && (
              <button type="button" className="text-link" onClick={onRetryPreview}>
                Retry
              </button>
            )
          }
        >
          <p>{escapeControl(previewError)}</p>
        </Note>
      )}
    </>
  );
}

function UpstreamTlsFields({
  protocol,
  tlsHost,
  dohPath,
  trustStore,
  trustStores,
  hasPreset,
  sourceLabel,
  fieldErrors,
  isOverridden,
  onPatchOverrides,
  onResetField,
}: Readonly<{
  protocol: string;
  tlsHost: string;
  dohPath: string;
  trustStore: string;
  trustStores: TrustStoreDef[];
  hasPreset: boolean;
  sourceLabel: string;
  fieldErrors: Record<string, string>;
  isOverridden: (key: string) => boolean;
  onPatchOverrides: (patch: Record<string, unknown>) => void;
  onResetField: (key: string) => void;
}>) {
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  if (protocol !== "dot" && protocol !== "doh") return null;
  return (
    <>
      <InheritedField
        inline
        label="TLS hostname"
        source={sourceLabel}
        reset={hasPreset && isOverridden("tls_host") ? () => onResetField("tls_host") : undefined}
      >
        <SettingInput
          aria-label="TLS hostname"
          placeholder="dns.example.net"
          value={tlsHost}
          {...editMark(isOverridden("tls_host"))}
          onChange={(e) => onPatchOverrides({ tls_host: e.target.value })}
        />
      </InheritedField>
      {fieldErrors.tls_host && <span className="field-error" role="alert">{fieldErrors.tls_host}</span>}

      {protocol === "doh" && (
        <>
          <InheritedField
            inline
            label="DoH path"
            source={sourceLabel}
            reset={hasPreset && isOverridden("path") ? () => onResetField("path") : undefined}
          >
            <SettingInput
              aria-label="DoH path"
              placeholder="/dns-query"
              value={dohPath}
              {...editMark(isOverridden("path"))}
              onChange={(e) => onPatchOverrides({ path: e.target.value })}
            />
          </InheritedField>
          {fieldErrors.path && <span className="field-error" role="alert">{fieldErrors.path}</span>}
        </>
      )}

      <InheritedField
        inline
        label="Trust store"
        source="Mozilla roots"
        reset={isOverridden("trust_store") && trustStore ? () => onResetField("trust_store") : undefined}
      >
        <Choice
          label="Trust store"
          value={trustStore}
          options={buildStoreOptions(trustStores, trustStore, "Public roots (Mozilla)")}
          create={{ page: "stores", open: setNestedReq }}
          onChange={(v) => onPatchOverrides({ trust_store: v || null })}
        />
      </InheritedField>
      {fieldErrors.trust_store && (
        <span className="field-error" role="alert">
          {fieldErrors.trust_store}
        </span>
      )}
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
  );
}

function OperatorFieldControl({
  value,
  edited,
  operators,
  error,
  onChange,
}: Readonly<{
  value: string;
  edited: boolean;
  operators: readonly string[];
  error?: string;
  onChange: (value: string) => void;
}>) {
  const fieldId = useId();
  const active = useShellOverlay();
  const [menuOpen, setMenuOpen] = useState(false);
  if (!active && menuOpen) setMenuOpen(false);
  const existing = useMemo(() => new Set(operators), [operators]);
  const typed = normalizeOperator(value);
  const newName = OPERATOR_PATTERN.test(typed) && !existing.has(typed) ? typed : undefined;
  const options = useMemo(() => (newName ? [...operators, newName] : [...operators]), [operators, newName]);
  const hint = "Use the same name for servers run by the same provider.";
  const help =
    "Picket uses this name to avoid asking a DNS provider to double-check its own answers. Choose an existing name or enter a new one, such as office-dns.";

  return (
    <div className="field">
      <SettingLabel label="DNS provider" help={help} htmlFor={fieldId} />
      <Autocomplete.Root
        modal={false}
        open={active && menuOpen}
        onOpenChange={(next) => setMenuOpen(active && next)}
        items={options}
        value={value}
        onValueChange={(name) => onChange(name.toLowerCase())}
        openOnInputClick
      >
        <Autocomplete.InputGroup className="provider-input">
          <Autocomplete.Input
            id={fieldId}
            aria-required="true"
            aria-label="DNS provider"
            aria-description={hint}
            placeholder="Search or type a new name"
            autoCapitalize="none"
            autoComplete="off"
            spellCheck={false}
            {...editMark(edited)}
          />
          <Autocomplete.Trigger className="icon" aria-label="Show DNS providers">
            <ChevronDown size={14} />
          </Autocomplete.Trigger>
        </Autocomplete.InputGroup>
        <Autocomplete.Portal>
          <Autocomplete.Positioner className="floating" sideOffset={6} align="start" collisionPadding={8}>
            <Autocomplete.Popup className="popup choices provider-options">
              <Autocomplete.List>
                {(provider: string) => (
                  <Autocomplete.Item className="option" key={provider} value={provider}>
                    {provider === newName ? (
                      <span className="blue">+ Use “{provider}” as a new name</span>
                    ) : (
                      provider
                    )}
                  </Autocomplete.Item>
                )}
              </Autocomplete.List>
            </Autocomplete.Popup>
          </Autocomplete.Positioner>
        </Autocomplete.Portal>
      </Autocomplete.Root>
      <small aria-hidden="true">{hint}</small>
      {error && (
        <span className="field-error" role="alert">
          {error}
        </span>
      )}
    </div>
  );
}

function patchDohPathForProtocolChange(
  patch: Record<string, unknown>,
  nextProto: string,
  dohPath: string,
  draft: UpstreamDraftState,
) {
  const hasPreset = draft.preset !== null;
  if (nextProto !== "doh") {
    patch.path = hasPreset ? null : undefined;
    return;
  }
  if (!hasPreset) {
    if (!dohPath) patch.path = "/dns-query";
    return;
  }
  const presetTransport = asString(draft.preset?.params.transport) || "dot";
  if (draft.overrides.path === null) {
    patch.path = presetTransport === "doh" ? undefined : "/dns-query";
  } else if (!dohPath && presetTransport !== "doh") {
    patch.path = "/dns-query";
  }
}

function patchTlsForProtocolChange(
  patch: Record<string, unknown>,
  nextProto: string,
  draft: UpstreamDraftState,
) {
  const hasPreset = draft.preset !== null;
  if (nextProto === "udp" || nextProto === "tcp") {
    patch.tls_host = hasPreset ? null : undefined;
    patch.trust_store = hasPreset ? null : undefined;
    return;
  }
  if (!hasPreset) return;
  if (draft.overrides.tls_host === null) patch.tls_host = undefined;
  if (draft.overrides.trust_store === null) patch.trust_store = undefined;
}

function buildProtocolChangePatch(params: {
  nextProto: string;
  prevProto: string;
  port: string;
  rawPort: unknown;
  dohPath: string;
  draft: UpstreamDraftState;
}): Record<string, unknown> {
  const { nextProto, prevProto, port, rawPort, dohPath, draft } = params;
  const patch: Record<string, unknown> = { protocol: nextProto };
  const parsedPort = typeof rawPort === "number" ? rawPort : Number(rawPort);
  const isEmptyPort = port.trim() === "" || !Number.isFinite(parsedPort);
  if (isEmptyPort || parsedPort === defaultPortForProtocol(prevProto)) {
    patch.port = defaultPortForProtocol(nextProto);
  }
  patchDohPathForProtocolChange(patch, nextProto, dohPath, draft);
  patchTlsForProtocolChange(patch, nextProto, draft);
  return patch;
}

function UpstreamFields({
  draft,
  effective,
  fieldErrors,
  operators,
  trustStores,
  onPatchOverrides,
  onResetField,
}: Readonly<{
  draft: UpstreamDraftState;
  effective: Record<string, unknown>;
  fieldErrors: Record<string, string>;
  operators: string[];
  trustStores: TrustStoreDef[];
  onPatchOverrides: (patch: Record<string, unknown>) => void;
  onResetField: (key: string) => void;
}>) {
  const protocol = asString(draft.overrides.protocol ?? effective.protocol) || "dot";
  const ip = asString(draft.overrides.ip ?? effective.ip);
  const rawPort = draft.overrides.port ?? effective.port ?? defaultPortForProtocol(protocol);
  const port = typeof rawPort === "number" ? String(rawPort) : asString(rawPort);
  const tlsHost = asString(draft.overrides.tls_host ?? effective.tls_host);
  const dohPath = asString(draft.overrides.path ?? effective.path);
  const hasPreset = draft.preset !== null;
  const operator = hasPreset ? "" : asString(draft.overrides.operator);
  const trustStore = asString(draft.overrides.trust_store ?? effective.trust_store);
  const isOverridden = (key: string) => Object.hasOwn(draft.overrides, key);
  const sourceLabel = hasPreset ? "Preset" : "Picket default";

  function handleProtocolChange(nextProto: string) {
    if (nextProto === protocol) return;
    onPatchOverrides(
      buildProtocolChangePatch({
        nextProto,
        prevProto: protocol,
        port,
        rawPort,
        dohPath,
        draft,
      }),
    );
  }

  return (
    <>
      {!hasPreset && (
        <OperatorFieldControl
          value={operator}
          edited={isOverridden("operator")}
          operators={operators}
          error={fieldErrors.operator}
          onChange={(next) => onPatchOverrides({ operator: next })}
        />
      )}

      <InheritedField
        inline
        label="Protocol"
        source={sourceLabel}
        reset={hasPreset && isOverridden("protocol") ? () => onResetField("protocol") : undefined}
      >
        <Choice
          label="Protocol"
          value={protocol}
          options={protocolOptions()}
          edited={isOverridden("protocol")}
          onChange={handleProtocolChange}
        />
      </InheritedField>
      {fieldErrors.protocol && <span className="field-error" role="alert">{fieldErrors.protocol}</span>}

      <InheritedField
        inline
        label="IP address"
        source={sourceLabel}
        reset={hasPreset && isOverridden("ip") ? () => onResetField("ip") : undefined}
      >
        <SettingInput
          aria-label="IP address"
          placeholder="1.1.1.1 or 2606:4700:4700::1111"
          value={ip}
          {...editMark(isOverridden("ip"))}
          onChange={(e) => onPatchOverrides({ ip: e.target.value })}
        />
      </InheritedField>
      {fieldErrors.ip && <span className="field-error" role="alert">{fieldErrors.ip}</span>}

      <InheritedField
        inline
        label="Port"
        source={sourceLabel}
        reset={hasPreset && isOverridden("port") ? () => onResetField("port") : undefined}
      >
        <SettingInput
          aria-label="Port"
          type="number"
          min={1}
          max={65535}
          value={port}
          {...editMark(isOverridden("port"))}
          onChange={(e) => {
            const parsed = Number(e.target.value);
            onPatchOverrides({ port: Number.isFinite(parsed) && e.target.value !== "" ? parsed : e.target.value });
          }}
        />
      </InheritedField>
      {fieldErrors.port && <span className="field-error" role="alert">{fieldErrors.port}</span>}

      <UpstreamTlsFields
        protocol={protocol}
        tlsHost={tlsHost}
        dohPath={dohPath}
        trustStore={trustStore}
        trustStores={trustStores}
        hasPreset={hasPreset}
        sourceLabel={sourceLabel}
        fieldErrors={fieldErrors}
        isOverridden={isOverridden}
        onPatchOverrides={onPatchOverrides}
        onResetField={onResetField}
      />
    </>
  );
}

function useSaveNotices() {
  const [saveError, setSaveError] = useState("");
  const [savedWarnings, setSavedWarnings] = useState<string[]>([]);
  const [staleEntity, setStaleEntity] = useState<StaleEntity | null>(null);
  function clearSaveNotices() {
    setSaveError("");
    setSavedWarnings([]);
    setStaleEntity(null);
  }
  return { saveError, setSaveError, savedWarnings, setSavedWarnings, staleEntity, setStaleEntity, clearSaveNotices };
}

function UpstreamSettingsForm({
  upstream,
  resolved,
  presets,
  upstreams,
  trustStores,
  onReload,
}: Readonly<{
  upstream: UpstreamDef;
  resolved: ResolvedView;
  presets: UpstreamPresetInfo[];
  upstreams: UpstreamDef[];
  trustStores: TrustStoreDef[];
  onReload: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveUpstream = useSaveEntity("upstreams");
  const previewTask = useLatestAsync();
  const upstreamId = upstream.id ?? "";
  const initialDraft = useMemo<UpstreamDraftState>(
    () => ({
      name: upstream.name || upstreamId,
      preset: parsePresetRef(asRecord(resolved.stored).preset),
      overrides: upstreamStoredOverrides(resolved),
    }),
    [upstream, upstreamId, resolved],
  );
  const [draftOverride, setDraftOverride] = useState<UpstreamDraftState | null>(null);
  /** What editing began from: the stored intent, and the body that saves the form unchanged. */
  const [editBase, setEditBase] = useState<{ stored: Record<string, unknown>; body: Record<string, unknown> } | null>(null);
  const [previewOverride, setPreviewOverride] = useState<Record<string, unknown> | null>(null);
  const [presetProblemOverride, setPresetProblemOverride] = useState<string | null | undefined>(undefined);
  const [previewError, setPreviewError] = useState("");
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const { saveError, setSaveError, savedWarnings, setSavedWarnings, staleEntity, setStaleEntity, clearSaveNotices } =
    useSaveNotices();
  const operators = useMemo(() => knownOperators(upstreams), [upstreams]);
  const draft = draftOverride ?? initialDraft;
  const preview = previewOverride ?? asRecord(resolved.effective);
  const presetProblem = presetProblemOverride !== undefined ? presetProblemOverride : (resolved.preset_problem ?? null);
  const dirty = draftOverride !== null;

  function snapshotBaseIfClean() {
    if (editBase === null) {
      setEditBase({ stored: comparableUpstreamStored(resolved.stored), body: buildUpstreamPayload(upstreamId, initialDraft) });
    }
  }

  function refreshPreview(next: UpstreamDraftState) {
    setPreviewError("");
    if (next.preset === null) {
      previewTask.cancel();
      setPreviewOverride(next.overrides);
      setPresetProblemOverride(null);
      return;
    }
    const portError = validatePort(next.overrides.port);
    if (portError) {
      previewTask.cancel();
      setFieldErrors((prev) => ({ ...prev, port: portError }));
      return;
    }
    void previewTask.run(
      (signal) => resolveUpstreamDraft(buildUpstreamPayload(upstreamId, next), signal),
      (view) => {
        setPreviewOverride(asRecord(view.effective));
        setPresetProblemOverride(view.preset_problem ?? null);
        setPreviewError("");
      },
      (err) => {
        setPreviewError(errorMessage(err));
      },
    );
  }

  function handlePresetChange(nextPreset: PresetRef | null) {
    snapshotBaseIfClean();
    previewTask.cancel();
    clearSaveNotices();
    setFieldErrors({});
    setPreviewError("");
    const samePreset = draft.preset !== null && nextPreset !== null && draft.preset.id === nextPreset.id;
    let nextOverrides: Record<string, unknown>;
    if (nextPreset === null) {
      nextOverrides = detachedOverridesFromEffective(draft.overrides, preview);
    } else if (samePreset) {
      nextOverrides = reconcileSamePresetOverrides(draft.overrides, nextPreset);
    } else {
      nextOverrides = {};
    }
    const next: UpstreamDraftState = {
      name: draft.name,
      preset: nextPreset,
      overrides: nextOverrides,
    };
    setDraftOverride(next);
    if (nextPreset) {
      refreshPreview(next);
    } else {
      setPresetProblemOverride(null);
      setPreviewOverride(nextOverrides);
    }
  }

  function handlePatchOverrides(patch: Record<string, unknown>) {
    snapshotBaseIfClean();
    clearSaveNotices();
    const nextOverrides = applyOverridesPatch(draft.overrides, patch);
    const next: UpstreamDraftState = { ...draft, overrides: nextOverrides };
    setDraftOverride(next);
    setFieldErrors((prev) => clearErrorKeys(prev, Object.keys(patch)));
    refreshPreview(next);
  }

  function handleResetField(key: string) {
    snapshotBaseIfClean();
    clearSaveNotices();
    const next: UpstreamDraftState = { ...draft, overrides: omitKey(draft.overrides, key) };
    setDraftOverride(next);
    setFieldErrors((prev) => clearErrorKeys(prev, [key]));
    refreshPreview(next);
  }

  function resetForm() {
    previewTask.cancel();
    setDraftOverride(null);
    setEditBase(null);
    setPreviewOverride(null);
    setPresetProblemOverride(undefined);
    setPreviewError("");
    setFieldErrors({});
    setSaveError("");
    setSavedWarnings([]);
    setStaleEntity(null);
  }

  async function applySave(overwrite: boolean) {
    setSaveError("");
    setSavedWarnings([]);
    setFieldErrors({});
    setStaleEntity(null);
    if (!draft.name.trim()) {
      setFieldErrors({ name: "Enter a name for the upstream." });
      return;
    }
    // An invalid port also stops the preset preview, so check it before a preset problem that may be stale.
    const portError = validatePort(draft.overrides.port);
    if (portError) {
      setFieldErrors({ port: portError });
      return;
    }
    if (draft.preset === null) {
      const opError = validateCustomOperator(draft.overrides.operator);
      if (opError) {
        setFieldErrors({ operator: opError });
        return;
      }
    } else if (presetProblem) {
      setFieldErrors({ preset: presetProblem });
      return;
    }
    const body = buildUpstreamPayload(upstreamId, draft) as unknown as UpstreamDef;
    const base = editBase;
    try {
      const outcome = await saveUpstream.mutateAsync({
        id: upstreamId,
        body,
        check:
          !overwrite && base !== null
            ? async () => {
                const current = await unwrap(
                  client.GET("/api/ui/v1/upstreams/{id}/resolved", { params: { path: { id: upstreamId } } }),
                );
                if (!sameJson(comparableUpstreamStored(current.stored), base.stored)) {
                  throw new StaleEntity(current);
                }
              }
            : undefined,
        over: overwrite ? (current) => overIntent(base?.body, body, current, UPSTREAM_LAYERS) : undefined,
      });
      const warnings = outcomeWarningMessages(outcome);
      previewTask.cancel();
      setDraftOverride(null);
      setEditBase(null);
      setPreviewOverride(null);
      setPresetProblemOverride(undefined);
      setPreviewError("");
      setSavedWarnings(warnings);
      notify(formatSavedNotice("Upstream saved", warnings));
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleEntity) {
        setStaleEntity(mapped.staleEntity);
        return;
      }
      setSaveError(mapped.message);
      throw new Error(mapped.message, { cause: e });
    }
  }

  return (
    <>
      <SavedWarningsNote warnings={savedWarnings} onDismiss={() => setSavedWarnings([])} />
      <InlineEdit
        noValidate
        dirty={dirty}
        error={saveError}
        cancel={resetForm}
        saving={saveUpstream.isPending}
        apply={() => applySave(false)}
        footerNote={
          staleEntity && (
            <EntityConflictBanner
              title="Upstream changed elsewhere"
              message={staleEntity.message}
              busy={saveUpstream.isPending}
              onReload={() => {
                resetForm();
                onReload();
              }}
              onOverwrite={() => void applySave(true).catch((err: unknown) => setSaveError(errorMessage(err)))}
            />
          )
        }
      >
        <div className="field">
          <label htmlFor="upstream-name">Name</label>
          <input
            id="upstream-name"
            aria-label="Name"
            required
            value={draft.name}
            onChange={(e) => {
              snapshotBaseIfClean();
              clearSaveNotices();
              setFieldErrors((prev) => clearErrorKeys(prev, ["name"]));
              setDraftOverride({ ...draft, name: e.target.value });
            }}
          />
          {fieldErrors.name && (
            <span className="field-error" role="alert">
              {fieldErrors.name}
            </span>
          )}
        </div>
        <PresetParamControls
          preset={draft.preset}
          presets={presets}
          presetProblem={presetProblem}
          presetError={fieldErrors.preset}
          previewError={previewError}
          onRetryPreview={draft.preset ? () => refreshPreview(draft) : undefined}
          onChange={handlePresetChange}
        />
        <UpstreamFields
          draft={draft}
          effective={preview}
          fieldErrors={fieldErrors}
          operators={operators}
          trustStores={trustStores}
          onPatchOverrides={handlePatchOverrides}
          onResetField={handleResetField}
        />
      </InlineEdit>
    </>
  );
}

function NewUpstreamDialog({
  open,
  onOpenChange,
  presets,
  upstreams,
  trustStores,
  onCreated,
}: Readonly<{
  open: boolean;
  onOpenChange: (open: boolean) => void;
  presets: UpstreamPresetInfo[];
  upstreams: UpstreamDef[];
  trustStores: TrustStoreDef[];
  onCreated: (id: string) => void;
}>) {
  const { notify } = useLiveSession();
  const saveUpstream = useSaveEntity("upstreams");
  const previewTask = useLatestAsync();
  const [name, setName] = useState("");
  const [idOverride, setIdOverride] = useState("");
  const [preset, setPreset] = useState<PresetRef | null>(null);
  const [overrides, setOverrides] = useState<Record<string, unknown>>({ protocol: "dot", port: 853 });
  const [preview, setPreview] = useState<Record<string, unknown>>({ protocol: "dot", port: 853 });
  const [presetProblem, setPresetProblem] = useState<string | null>(null);
  const [previewError, setPreviewError] = useState("");
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const operators = useMemo(() => knownOperators(upstreams), [upstreams]);
  const computedId = idOverride.trim() || slugify(name);

  function resetForm() {
    previewTask.cancel();
    setName("");
    setIdOverride("");
    setPreset(null);
    setOverrides({ protocol: "dot", port: 853 });
    setPreview({ protocol: "dot", port: 853 });
    setPresetProblem(null);
    setPreviewError("");
    setFieldErrors({});
    setError("");
  }

  function refreshPreview(nextPreset: PresetRef | null, nextOverrides: Record<string, unknown>) {
    setPreviewError("");
    if (nextPreset === null) {
      previewTask.cancel();
      setPreview(nextOverrides);
      setPresetProblem(null);
      return;
    }
    const portError = validatePort(nextOverrides.port);
    if (portError) {
      previewTask.cancel();
      setFieldErrors((prev) => ({ ...prev, port: portError }));
      return;
    }
    void previewTask.run(
      (signal) =>
        resolveUpstreamDraft(
          buildUpstreamPayload(computedId || "new-upstream", {
            name: name || "New upstream",
            preset: nextPreset,
            overrides: nextOverrides,
          }),
          signal,
        ),
      (view) => {
        setPreview(asRecord(view.effective));
        setPresetProblem(view.preset_problem ?? null);
        setPreviewError("");
      },
      (err) => {
        setPreviewError(errorMessage(err));
      },
    );
  }

  function handlePresetChange(nextPreset: PresetRef | null) {
    previewTask.cancel();
    setFieldErrors({});
    setError("");
    setPreviewError("");
    const samePreset = preset !== null && nextPreset !== null && preset.id === nextPreset.id;
    let nextOverrides: Record<string, unknown>;
    if (nextPreset === null) {
      nextOverrides = preset !== null ? detachedOverridesFromEffective(overrides, preview) : overrides;
    } else if (samePreset) {
      nextOverrides = reconcileSamePresetOverrides(overrides, nextPreset);
    } else {
      nextOverrides = {};
    }
    setPreset(nextPreset);
    setOverrides(nextOverrides);
    if (nextPreset) {
      refreshPreview(nextPreset, nextOverrides);
    } else {
      setPresetProblem(null);
      setPreview(nextOverrides);
    }
  }

  async function handleSubmit(e: SyntheticEvent) {
    e.preventDefault();
    setError("");
    setFieldErrors({});
    if (!name.trim()) {
      setFieldErrors({ name: "Enter a name for the upstream." });
      return;
    }
    if (!isSlug(computedId) || computedId.includes("--")) {
      setFieldErrors({ id: 'Upstream ID must be a lowercase slug without "--".' });
      return;
    }
    // An invalid port also stops the preset preview, so check it before a preset problem that may be stale.
    const portError = validatePort(overrides.port);
    if (portError) {
      setFieldErrors({ port: portError });
      return;
    }
    if (preset === null) {
      const opError = validateCustomOperator(overrides.operator);
      if (opError) {
        setFieldErrors({ operator: opError });
        return;
      }
    } else if (presetProblem) {
      setFieldErrors({ preset: presetProblem });
      return;
    }
    const body = buildUpstreamPayload(computedId, { name, preset, overrides }) as unknown as UpstreamDef;
    try {
      const outcome = await saveUpstream.mutateAsync({ body });
      const warnings = outcomeWarningMessages(outcome);
      notify(formatSavedNotice("Upstream created", warnings));
      resetForm();
      onOpenChange(false);
      onCreated(computedId);
    } catch (err) {
      const mapped = mapWriteError(err);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      setError(mapped.message);
    }
  }

  const active = useShellOverlay();
  return (
    <Dialog.Root
      open={open && active}
      onOpenChange={(next) => {
        if (!active) return;
        if (!next) resetForm();
        onOpenChange(next);
      }}
    >
      <Dialog.Portal keepMounted={open}>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="popup editor" inert={!active || undefined} finalFocus={active ? undefined : false}>
          <div className="editor-head">
            <Dialog.Title>New upstream</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close dialog">
              <X />
            </Dialog.Close>
          </div>
          <form noValidate onSubmit={(e) => void handleSubmit(e)}>
            <SavingFields saving={saveUpstream.isPending}>
              <div className="field">
                <label htmlFor="new-upstream-name">Name</label>
                <input
                  id="new-upstream-name"
                  aria-label="Name"
                  required
                  placeholder="e.g. Quad9 primary"
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value);
                    setError("");
                    setFieldErrors((prev) => clearErrorKeys(prev, ["name", "id"]));
                  }}
                />
                {fieldErrors.name && (
                  <span className="field-error" role="alert">
                    {fieldErrors.name}
                  </span>
                )}
              </div>
              <div className="field">
                <label htmlFor="new-upstream-id">ID</label>
                <input
                  id="new-upstream-id"
                  aria-label="ID"
                  placeholder={computedId}
                  value={idOverride}
                  onChange={(e) => {
                    setIdOverride(e.target.value);
                    setError("");
                    setFieldErrors((prev) => clearErrorKeys(prev, ["id"]));
                  }}
                />
                {fieldErrors.id && (
                  <span className="field-error" role="alert">
                    {fieldErrors.id}
                  </span>
                )}
              </div>
              <PresetParamControls
                preset={preset}
                presets={presets}
                presetProblem={presetProblem}
                presetError={fieldErrors.preset}
                previewError={previewError}
                onRetryPreview={preset ? () => refreshPreview(preset, overrides) : undefined}
                onChange={handlePresetChange}
              />
              <UpstreamFields
                draft={{ name, preset, overrides }}
                effective={preview}
                fieldErrors={fieldErrors}
                operators={operators}
                trustStores={trustStores}
                onPatchOverrides={(patch) => {
                  const nextOverrides = applyOverridesPatch(overrides, patch);
                  setOverrides(nextOverrides);
                  setError("");
                  setFieldErrors((prev) => clearErrorKeys(prev, Object.keys(patch)));
                  refreshPreview(preset, nextOverrides);
                }}
                onResetField={(k) => {
                  const copy = omitKey(overrides, k);
                  setOverrides(copy);
                  setError("");
                  setFieldErrors((prev) => clearErrorKeys(prev, [k]));
                  refreshPreview(preset, copy);
                }}
              />
            </SavingFields>
            {error && (
              <div role="alert">
                <Note severity="warning" title="Could not create upstream">
                  <p>{error}</p>
                </Note>
              </div>
            )}
            <div className="editor-footer">
              <Dialog.Close className="secondary action">Cancel</Dialog.Close>
              <button type="submit" className="primary action" disabled={saveUpstream.isPending}>
                Create upstream
              </button>
            </div>
          </form>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function LiveUpstreamsPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  go,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  go: Go;
}>) {
  const upstreamsQuery = useEntities("upstreams");
  const presetsQuery = useUpstreamPresets();
  const trustStoresQuery = useEntities("trust-stores");
  const [creating, setCreating] = useState(false);

  const upstreams = upstreamsQuery.data ?? [];
  const needle = search.trim().toLowerCase();
  const visible = upstreams.filter((u) => {
    if (!needle) return true;
    return [u.name, u.id, u.ip, u.operator, u.protocol]
      .filter((v): v is string => typeof v === "string")
      .some((v) => v.toLowerCase().includes(needle));
  });

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.upstreams)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => setCreating(true)}>
          <Plus size={14} /> New upstream
        </button>
      </div>
      {upstreamsQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load upstreams">
            <p>{errorMessage(upstreamsQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void upstreamsQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Upstreams" className="grid upstreams">
          <thead>
            <tr>
              <th>Upstream</th>
              <th>Endpoint</th>
              <th className="col-secondary">Provider</th>
              <th className="col-secondary">Source</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((u) => {
              const id = u.id ?? "";
              const preset = parsePresetRef(u.preset);
              let sourceText = "Custom";
              if (u.owner) sourceText = `Group · ${escapeControl(u.owner)}`;
              else if (preset) sourceText = `Preset · ${escapeControl(preset.id)}`;
              return (
                <tr
                  key={id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Server size={16} />
                      <span>{escapeControl(u.name || id)}</span>
                    </a>
                  </td>
                  <td>{formatEndpoint(u.protocol, u.ip, u.port)}</td>
                  <td className="col-secondary">{u.operator ? escapeControl(u.operator) : "—"}</td>
                  <td className="col-secondary">{sourceText}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {upstreamsQuery.isPending && <p className="log-empty">Loading upstreams…</p>}
        {!upstreamsQuery.isPending && !upstreamsQuery.error && visible.length === 0 && (
          <p className="log-empty">
            {upstreams.length > 0 ? "No matching upstreams." : "No upstreams configured."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveListCount(visible.length, upstreams.length, "upstream", "upstreams")}</output>
      </footer>
      <NewUpstreamDialog
        open={creating}
        onOpenChange={setCreating}
        presets={presetsQuery.data ?? []}
        upstreams={upstreams}
        trustStores={trustStoresQuery.data ?? []}
        onCreated={(id) => go("upstreams", id)}
      />
    </>
  );
}

export function LiveUpstreamInspector({
  upstreamId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  upstreamId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const upstreamsQuery = useEntities("upstreams");
  const trustStoresQuery = useEntities("trust-stores");
  const presetsQuery = useUpstreamPresets();
  const edgesQuery = useEdges();
  const resolvedQuery = useUpstreamResolved(upstreamId);
  const refsQuery = useReferences("upstream", upstreamId);
  const deleteUpstream = useDeleteEntity("upstreams");

  const upstreams = upstreamsQuery.data ?? [];
  const upstream = upstreams.find((u) => u.id === upstreamId);

  function renderBody() {
    if (upstreamsQuery.isPending) return <div className="tab-body"><p>Loading upstream…</p></div>;
    if (upstreamsQuery.isError && !upstream) {
      return (
        <div className="tab-body">
          <InspectorErrorState
            title="Could not load upstream"
            error={upstreamsQuery.error}
            onRetry={() => void upstreamsQuery.refetch()}
          />
        </div>
      );
    }
    if (!upstream) {
      return (
        <div className="tab-body">
          <Note severity="warning" title="Upstream not found">
            <p>Core has no upstream named {escapeControl(upstreamId)}.</p>
          </Note>
        </div>
      );
    }

    const overview = (
      <>
        <Identity icon={<Server size={22} />} title={escapeControl(upstream.name || upstreamId)}>
          <span>{protocolLabel(upstream.protocol)}</span>
          {upstream.owner && <> · Managed by group {escapeControl(upstream.owner)}</>}
        </Identity>
        {upstream.owner && (
          <Note title="Preset member">
            <p>
              This endpoint is managed by group{" "}
              <a className="text-link" {...go.link("groups", upstream.owner)}>
                {escapeControl(upstream.owner)}
              </a>
              . Exclude or edit it from the group.
            </p>
          </Note>
        )}
        <UpstreamHealthSection upstreamId={upstreamId} upstream={upstream} edges={edgesQuery.data ?? []} />
        <LiveReferences
          kind="upstream"
          id={upstreamId}
          go={go}
          emptyUsedBy="Not referenced by any upstream group."
        />
        {!upstream.owner && (
          <LiveDeleteSection
            noun="upstream"
            name={upstream.name || upstreamId}
            references={refsQuery.data}
            referencesPending={refsQuery.isPending}
            referencesError={refsQuery.isError}
            onRetryReferences={() => void refsQuery.refetch()}
            onDelete={async () => {
              await deleteUpstream.mutateAsync(upstreamId);
              go("upstreams");
              notify("Upstream deleted");
            }}
          />
        )}
      </>
    );

    let settings: ReactNode;
    if (upstream.owner) {
      settings = (
        <Note title="Managed by upstream group">
          <p>Preset members inherit their configuration from their owning upstream group.</p>
        </Note>
      );
    } else if (resolvedQuery.data) {
      settings = (
        <UpstreamSettingsForm
          key={upstreamId}
          upstream={upstream}
          resolved={resolvedQuery.data}
          presets={presetsQuery.data ?? []}
          upstreams={upstreams}
          trustStores={trustStoresQuery.data ?? []}
          onReload={() => void resolvedQuery.refetch()}
        />
      );
    } else if (resolvedQuery.error) {
      settings = (
        <InspectorErrorState
          title="Could not load upstream settings"
          error={resolvedQuery.error}
          onRetry={() => void resolvedQuery.refetch()}
        />
      );
    } else {
      settings = <p>Loading upstream settings…</p>;
    }

    return (
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          { label: "Settings", content: settings },
        ]}
      />
    );
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(upstream?.name || upstreamId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{renderBody()}</div>
    </>
  );
}

interface PresetMemberSummary {
  slot: string;
  id: string;
  excluded: boolean;
  label: string;
  upstream?: UpstreamDef;
}

function extractPresetMembers(effective: Record<string, unknown>): PresetMemberSummary[] {
  const raw = effective.preset_members;
  if (!Array.isArray(raw)) return [];
  const out: PresetMemberSummary[] = [];
  for (const item of raw) {
    const rec = asRecord(item);
    const slot = asString(rec.slot);
    if (!slot) continue;
    const up = asRecord(rec.upstream);
    const id = asString(rec.id) || slot;
    const proto = protocolLabel(asString(up.protocol));
    const ip = asString(up.ip);
    const upstream: UpstreamDef | undefined =
      Object.keys(up).length > 0
        ? {
            ...(up as UpstreamDef),
            id: asString(up.id) || id,
          }
        : undefined;
    out.push({
      slot,
      id,
      excluded: Boolean(rec.left_out ?? rec.excluded),
      label: ip ? `${slot.toUpperCase()} · ${proto} ${ip}` : slot.toUpperCase(),
      upstream,
    });
  }
  return out;
}

function GroupMemberHealthRow({
  member,
  index,
  failover,
  go,
}: Readonly<{
  member: GroupMemberHealth;
  index: number;
  failover: boolean;
  go: Go;
}>) {
  const prefix = failover ? `${index + 1}. ` : "";
  const detailParts: string[] = [healthLabel(member.state, member.errors_24h)];
  if (member.median_ms != null) detailParts.push(`${member.median_ms.toFixed(1)} ms`);
  if (member.skipped_reason) detailParts.push(escapeControl(member.skipped_reason));
  return (
    <LinkRow
      go={go}
      page="upstreams"
      id={member.upstream_id}
      label={`${prefix}${escapeControl(member.name || member.upstream_id)} (${formatEndpoint(member.protocol, member.ip, member.port)})`}
      meta={<State tone={healthTone(member.state)}>{detailParts.join(" · ")}</State>}
      icon={<Server size={16} />}
    />
  );
}

function GroupHealthSection({
  groupId,
  edges,
  go,
}: Readonly<{
  groupId: string;
  edges: EdgeView[];
  go: Go;
}>) {
  const [sender, setSender] = useState("core");
  const effectiveSender = sender === "core" || edges.some((e) => e.id === sender) ? sender : "core";
  const healthQuery = useUpstreamGroupHealth(groupId, effectiveSender);
  const health = healthQuery.data;
  const failover = health?.strategy === "failover";

  return (
    <Section title={failover ? "Failover order & health" : "Member health"} action={<small>Last 24 hours</small>}>
      <Choice
        small
        label="Health source"
        value={effectiveSender}
        options={senderOptions(edges)}
        onChange={setSender}
      />
      {healthQuery.isPending && <p>Loading group health…</p>}
      {healthQuery.error && (
        <Note
          severity="warning"
          title="Could not load group health"
          action={
            <button type="button" className="text-link" onClick={() => void healthQuery.refetch()}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(healthQuery.error)}</p>
        </Note>
      )}
      {health && (
        <>
          <FactList
            rows={[
              { label: "Route", value: health.proxy_name ? `Via ${escapeControl(health.proxy_name)}` : "Direct" },
              { label: "Strategy", value: strategyLabel(health.strategy) },
            ]}
          />
          {health.proxy_skipped_reason && (
            <Note severity="warning" title="Proxy path skipped">
              <p>{escapeControl(health.proxy_skipped_reason)}</p>
            </Note>
          )}
          {health.members.map((m, i) => (
            <GroupMemberHealthRow key={m.upstream_id} member={m} index={i} failover={failover} go={go} />
          ))}
        </>
      )}
    </Section>
  );
}

type GroupStrategy = "fastest" | "failover";

interface GroupDraftState {
  name: string;
  preset: PresetRef | null;
  exclude: string[];
  upstreams: string[];
  strategy?: GroupStrategy;
  optimistic?: boolean;
  proxy?: string | null;
}

function buildGroupPayload(id: string, draft: GroupDraftState): Record<string, unknown> {
  const body: Record<string, unknown> = {
    id,
    name: draft.name.trim(),
    preset: draft.preset,
    exclude: draft.exclude,
    upstreams: draft.upstreams,
  };
  if (draft.strategy !== undefined) body.strategy = draft.strategy;
  if (draft.optimistic !== undefined) body.optimistic = draft.optimistic;
  if (draft.proxy !== undefined) body.proxy = draft.proxy;
  return body;
}

function moveItem(items: string[], from: number, to: number): string[] {
  const copy = [...items];
  const [item] = copy.splice(from, 1);
  if (item !== undefined) copy.splice(to, 0, item);
  return copy;
}

function pruneExcludedSlots(
  exclude: string[],
  effective: Record<string, unknown>,
  presetProblem: string | null | undefined,
): string[] {
  if (presetProblem || exclude.length === 0) return exclude;
  const resolvedSlots = new Set(extractPresetMembers(effective).map((m) => m.slot));
  if (resolvedSlots.size === 0) return exclude;
  return exclude.filter((slot) => resolvedSlots.has(slot));
}

function computeGroupConsumerProblem(params: {
  combinedMembers: string[];
  combinedUpstreams: UpstreamDef[];
  effProxy: string;
  proxies: ProxyDef[];
  reachReq: ProxyReachRequirement;
  encryptedRequired: boolean;
  coreRequired: boolean;
  ignoreMissingProxy: boolean;
}): string | null {
  const {
    combinedMembers,
    combinedUpstreams,
    effProxy,
    proxies,
    reachReq,
    encryptedRequired,
    coreRequired,
    ignoreMissingProxy,
  } = params;
  if (combinedMembers.length === 0) return null;
  const checkedProxy = ignoreMissingProxy ? null : effProxy || null;
  const target = { upstreams: combinedMembers, proxy: checkedProxy };
  if (encryptedRequired) {
    return encryptedGroupUnavailableReason(target, combinedUpstreams, proxies, reachReq);
  }
  if (coreRequired) {
    return lookupGroupUnavailableReason(target, combinedUpstreams, proxies, reachReq);
  }
  return forwardingGroupUnavailableReason(target, combinedUpstreams, proxies, reachReq);
}

function isRedundantGuidanceError(err: string, consumerProblem: string): boolean {
  const normErr = err.replace(/\.$/, "").toLowerCase();
  const normConsumer = consumerProblem.replace(/\.$/, "").toLowerCase();
  return normErr === normConsumer || normErr.startsWith(normConsumer);
}

function mergeLiveGroupErrors(params: {
  consumerProblem: string | null;
  guidanceErrors: readonly string[];
  showEmptyError: boolean;
  ignoreMissingProxy: boolean;
}): string[] {
  const { consumerProblem, guidanceErrors, showEmptyError, ignoreMissingProxy } = params;
  const out: string[] = [];
  if (consumerProblem) out.push(consumerProblem);
  for (const err of guidanceErrors) {
    if (!showEmptyError && err.startsWith("Add at least one upstream")) continue;
    if (ignoreMissingProxy && err.startsWith("Selected proxy")) continue;
    if (consumerProblem && isRedundantGuidanceError(err, consumerProblem)) continue;
    if (!out.includes(err)) out.push(err);
  }
  return out;
}

type MembershipFocusTarget =
  | { kind: "remove"; id: string }
  | { kind: "moveUp"; id: string }
  | { kind: "moveDown"; id: string }
  | { kind: "add" };

function focusButtonIfEnabled(el: HTMLElement | null | undefined): boolean {
  if (!el || (el instanceof HTMLButtonElement && el.disabled)) return false;
  el.focus();
  return true;
}

function restoreMembershipFocus(
  target: MembershipFocusTarget,
  refs: {
    moveUp: Map<string, HTMLButtonElement>;
    moveDown: Map<string, HTMLButtonElement>;
    remove: Map<string, HTMLButtonElement>;
    addWrapper: HTMLDivElement | null;
    container: HTMLDivElement | null;
  },
) {
  const candidates: (HTMLElement | null | undefined)[] = [];
  if (target.kind === "moveUp") {
    candidates.push(refs.moveUp.get(target.id), refs.moveDown.get(target.id), refs.remove.get(target.id));
  } else if (target.kind === "moveDown") {
    candidates.push(refs.moveDown.get(target.id), refs.moveUp.get(target.id), refs.remove.get(target.id));
  } else if (target.kind === "remove") {
    candidates.push(refs.remove.get(target.id));
  }
  candidates.push(refs.addWrapper?.querySelector<HTMLElement>('[role="combobox"], button'), refs.container);
  for (const candidate of candidates) {
    if (focusButtonIfEnabled(candidate)) return;
  }
}

function GroupMembershipControls({
  upstreams,
  activePresetCount,
  effStrategy,
  standaloneUpstreams,
  onChangeUpstreams,
}: Readonly<{
  upstreams: string[];
  activePresetCount: number;
  effStrategy: GroupStrategy;
  standaloneUpstreams: UpstreamDef[];
  onChangeUpstreams: (next: string[]) => void;
}>) {
  const membershipRef = useRef<HTMLDivElement | null>(null);
  const addWrapperRef = useRef<HTMLDivElement | null>(null);
  const removeBtnRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const moveUpBtnRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const moveDownBtnRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const pendingFocusRef = useRef<MembershipFocusTarget | null>(null);

  const availableToAdd = standaloneUpstreams.filter((u) => u.id && !upstreams.includes(u.id));

  useEffect(() => {
    const target = pendingFocusRef.current;
    if (!target) return;
    pendingFocusRef.current = null;
    restoreMembershipFocus(target, {
      moveUp: moveUpBtnRefs.current,
      moveDown: moveDownBtnRefs.current,
      remove: removeBtnRefs.current,
      addWrapper: addWrapperRef.current,
      container: membershipRef.current,
    });
  }, [upstreams]);

  function handleMove(id: string, from: number, to: number, direction: "up" | "down") {
    const next = moveItem(upstreams, from, to);
    if (direction === "up") {
      pendingFocusRef.current = to === 0 ? { kind: "moveDown", id } : { kind: "moveUp", id };
    } else {
      pendingFocusRef.current = to === next.length - 1 ? { kind: "moveUp", id } : { kind: "moveDown", id };
    }
    onChangeUpstreams(next);
  }

  function handleRemove(id: string, index: number) {
    const next = upstreams.filter((x) => x !== id);
    const neighbor = next[index] ?? next[index - 1];
    pendingFocusRef.current = neighbor ? { kind: "remove", id: neighbor } : { kind: "add" };
    onChangeUpstreams(next);
  }

  function handleAdd(id: string) {
    if (!id) return;
    if (availableToAdd.length <= 1) {
      pendingFocusRef.current = { kind: "remove", id };
    }
    onChangeUpstreams([...upstreams, id]);
  }

  function setMapRef(map: Map<string, HTMLButtonElement>, key: string, el: HTMLButtonElement | null) {
    if (el) map.set(key, el);
    else map.delete(key);
  }

  return (
    <div ref={membershipRef} tabIndex={-1}>
      {upstreams.length === 0 ? (
        <p>No extra standalone upstreams added.</p>
      ) : (
        upstreams.map((id, i) => {
          const u = standaloneUpstreams.find((x) => x.id === id);
          return (
            <div key={id} className="provider-order">
              <span>
                {effStrategy === "failover" ? `${activePresetCount + i + 1}. ` : ""}
                {escapeControl(u?.name || id)}
              </span>
              {upstreams.length > 1 && (
                <>
                  <button
                    ref={(el) => setMapRef(moveUpBtnRefs.current, id, el)}
                    type="button"
                    className="icon"
                    aria-label={`Move ${u?.name || id} up`}
                    disabled={i === 0}
                    onClick={() => handleMove(id, i, i - 1, "up")}
                  >
                    <ArrowUp size={14} />
                  </button>
                  <button
                    ref={(el) => setMapRef(moveDownBtnRefs.current, id, el)}
                    type="button"
                    className="icon"
                    aria-label={`Move ${u?.name || id} down`}
                    disabled={i === upstreams.length - 1}
                    onClick={() => handleMove(id, i, i + 1, "down")}
                  >
                    <ArrowDown size={14} />
                  </button>
                </>
              )}
              <button
                ref={(el) => setMapRef(removeBtnRefs.current, id, el)}
                type="button"
                className="icon"
                aria-label={`Remove ${u?.name || id}`}
                onClick={() => handleRemove(id, i)}
              >
                <X size={14} />
              </button>
            </div>
          );
        })
      )}
      {availableToAdd.length > 0 && (
        <div ref={addWrapperRef}>
          <Choice
            label="Add upstream"
            inherited="Add standalone upstream…"
            value=""
            options={availableToAdd.map((u) => ({
              value: u.id ?? "",
              label: `${escapeControl(u.name || u.id || "")} (${formatEndpoint(u.protocol, u.ip, u.port)})`,
            }))}
            onChange={handleAdd}
          />
        </div>
      )}
    </div>
  );
}

function buildGroupProxyOptions(
  proxies: readonly ProxyDef[],
  effProxy: string,
  proxiesError: unknown,
): { value: string; label: string }[] {
  const options = [
    { value: "", label: "Direct (no proxy)" },
    ...proxies.map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
  ];
  if (effProxy && !proxies.some((p) => p.id === effProxy)) {
    options.push({
      value: effProxy,
      label: proxiesError
        ? `${escapeControl(effProxy)} (unavailable — choices failed to load)`
        : `${escapeControl(effProxy)} (missing)`,
    });
  }
  return options;
}

function GroupEditorFields({
  draft,
  effective,
  presetMembers,
  presets,
  standaloneUpstreams,
  allUpstreams,
  proxies,
  edges = [],
  proxiesError,
  onRetryProxies,
  presetProblem,
  previewError,
  onRetryPreview,
  fieldErrors,
  encryptedRequired = false,
  coreRequired = false,
  edgesRequired = false,
  showEmptyError = true,
  onChange,
  onPresetChange,
}: Readonly<{
  draft: GroupDraftState;
  effective: Record<string, unknown>;
  presetMembers: PresetMemberSummary[];
  presets: UpstreamPresetInfo[];
  standaloneUpstreams: UpstreamDef[];
  allUpstreams: UpstreamDef[];
  proxies: ProxyDef[];
  edges?: readonly EdgeView[];
  proxiesError?: unknown;
  onRetryProxies?: () => void;
  presetProblem?: string | null;
  previewError?: string;
  onRetryPreview?: () => void;
  fieldErrors: Record<string, string>;
  encryptedRequired?: boolean;
  coreRequired?: boolean;
  edgesRequired?: boolean;
  showEmptyError?: boolean;
  onChange: (patch: Partial<GroupDraftState>) => void;
  onPresetChange: (next: PresetRef | null) => void;
}>) {
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const activePresetMembers = presetMembers.filter((m) => !draft.exclude.includes(m.slot));
  const activePresetIds = activePresetMembers.map((m) => m.id);
  const combinedMembers = [...activePresetIds, ...draft.upstreams];
  const combinedUpstreams: UpstreamDef[] = [
    ...allUpstreams,
    ...activePresetMembers.flatMap((m) => (m.upstream ? [m.upstream] : [])),
  ];
  const transport = groupTransport(combinedMembers, combinedUpstreams);
  const effProxy = draft.proxy !== undefined ? (draft.proxy ?? "") : asString(effective.proxy);
  const requireCoreProxy = coreRequired || encryptedRequired;
  const requireEdgeProxy = edgesRequired && edges.length > 0;
  const reachReq: ProxyReachRequirement = {
    core: requireCoreProxy,
    edges: requireEdgeProxy ? edges : [],
  };
  const ignoreMissingProxy = Boolean(proxiesError && effProxy && !proxies.some((p) => p.id === effProxy));
  const consumerProblem = computeGroupConsumerProblem({
    combinedMembers,
    combinedUpstreams,
    effProxy,
    proxies,
    reachReq,
    encryptedRequired,
    coreRequired,
    ignoreMissingProxy,
  });
  const guidance = groupRoutingGuidance(
    { upstreams: combinedMembers, proxy: effProxy || null },
    combinedUpstreams,
    proxies,
    reachReq,
  );
  const routeErrors = mergeLiveGroupErrors({
    consumerProblem,
    guidanceErrors: guidance.errors,
    showEmptyError: showEmptyError || presetMembers.length > 0 || Boolean(effProxy),
    ignoreMissingProxy,
  });
  const effStrategyRaw = draft.strategy ?? asString(effective.strategy);
  const effStrategy: GroupStrategy = effStrategyRaw === "failover" ? "failover" : "fastest";
  const effOptimistic = draft.optimistic ?? (effective.optimistic !== false);
  const sourceLabel = draft.preset ? "Preset" : "Picket default";
  const proxyOptions = buildGroupProxyOptions(proxies, effProxy, proxiesError);

  function toggleSlot(slot: string, included: boolean) {
    const nextExclude = included
      ? draft.exclude.filter((s) => s !== slot)
      : [...new Set([...draft.exclude, slot])];
    onChange({ exclude: nextExclude });
  }

  function proxyUnavailable(val: string): string | undefined {
    if (!val || val === "$create") return undefined;
    if (proxiesError && !proxies.some((p) => p.id === val)) return undefined;
    if (transport === "plain") return "Proxied groups require DoT or DoH upstreams";
    if (!proxies.some((p) => p.id === val)) return "Missing proxy";
    return proxyReachabilityProblem(val, proxies, reachReq) ?? undefined;
  }

  return (
    <>
      <PresetParamControls
        preset={draft.preset}
        presets={presets}
        presetProblem={presetProblem}
        presetError={fieldErrors.preset}
        previewError={previewError}
        onRetryPreview={onRetryPreview}
        onChange={onPresetChange}
      />
      {presetMembers.length > 0 && (
        <Section title="Preset address slots">
          {presetMembers.map((m) => {
            const included = !draft.exclude.includes(m.slot);
            return (
              <Toggle
                key={m.slot}
                label={m.label}
                value={included}
                onChange={(v) => toggleSlot(m.slot, v)}
              />
            );
          })}
        </Section>
      )}
      <Section title="Extra upstreams">
        <GroupMembershipControls
          upstreams={draft.upstreams}
          activePresetCount={activePresetIds.length}
          effStrategy={effStrategy}
          standaloneUpstreams={standaloneUpstreams}
          onChangeUpstreams={(next) => onChange({ upstreams: next })}
        />
        {fieldErrors.upstreams && (
          <span className="field-error" role="alert">
            {fieldErrors.upstreams}
          </span>
        )}
      </Section>

      <InheritedField
        inline
        label="Selection strategy"
        source={sourceLabel}
        reset={draft.strategy !== undefined ? () => onChange({ strategy: undefined }) : undefined}
      >
        <Choice
          label="Selection strategy"
          value={effStrategy}
          edited={draft.strategy !== undefined}
          options={[
            { value: "fastest", label: "Fastest" },
            { value: "failover", label: "Failover (in order)" },
          ]}
          onChange={(v) => onChange({ strategy: v as GroupStrategy })}
        />
      </InheritedField>

      <InheritedField
        inline
        label="Optimistic mode"
        help="Serve an expired positive cached answer immediately while refreshing it in the background."
        source={sourceLabel}
        reset={draft.optimistic !== undefined ? () => onChange({ optimistic: undefined }) : undefined}
      >
        <Toggle
          inline
          label="Optimistic mode"
          value={effOptimistic}
          edited={draft.optimistic !== undefined}
          onChange={(optimistic) => onChange({ optimistic })}
        />
      </InheritedField>

      {Boolean(proxiesError) && (
        <Note
          severity="warning"
          title="Could not load proxies"
          action={
            onRetryProxies && (
              <button type="button" className="text-link" onClick={onRetryProxies}>
                Retry
              </button>
            )
          }
        >
          <p>{errorMessage(proxiesError)}</p>
        </Note>
      )}
      <InheritedField
        inline
        label="Outbound proxy"
        source="Direct"
        reset={draft.proxy !== undefined ? () => onChange({ proxy: undefined }) : undefined}
      >
        <Choice
          label="Outbound proxy"
          value={effProxy}
          edited={draft.proxy !== undefined}
          options={proxyOptions}
          unavailable={proxyUnavailable}
          create={
            transport === "plain"
              ? undefined
              : {
                  page: "proxies",
                  open: setNestedReq,
                  ...(requireCoreProxy ? { coreRequired: true } : {}),
                  ...(requireEdgeProxy ? { edgesRequired: true } : {}),
                }
          }
          onChange={(v) => onChange({ proxy: v || null })}
        />
      </InheritedField>
      {fieldErrors.proxy && (
        <span className="field-error" role="alert">
          {fieldErrors.proxy}
        </span>
      )}
      {routeErrors.length > 0 && (
        <div role="alert">
          <Note severity="critical" title="Invalid route">
            {routeErrors.map((err) => (
              <p key={err}>{escapeControl(err)}</p>
            ))}
          </Note>
        </div>
      )}
      {guidance.warnings.length > 0 && (
        <Note severity="warning" title="Routing advisory">
          {guidance.warnings.map((warn) => (
            <p key={warn}>{escapeControl(warn)}</p>
          ))}
        </Note>
      )}
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
  );
}

function validateGroupMembersError(
  memberCount: number,
  transport: ReturnType<typeof groupTransport>,
  encryptedRequired: boolean,
  maxMembers?: number,
): string | undefined {
  if (memberCount === 0) return "Add at least one upstream to this group.";
  if (transport === "unknown") return "One or more listed upstreams no longer exist.";
  if (transport === "mixed") return "Mixes plain DNS and encrypted upstreams; a group must use one or the other.";
  if (encryptedRequired && transport === "plain") return "Requires DoH or DoT.";
  if (maxMembers && memberCount > maxMembers) return `Maximum ${maxMembers} upstreams.`;
  return undefined;
}

function validateGroupProxyError(
  effProxy: string,
  ignoreMissingProxy: boolean,
  transport: ReturnType<typeof groupTransport>,
  proxies: readonly ProxyDef[],
  reachReq: ProxyReachRequirement,
): string | undefined {
  if (!effProxy || ignoreMissingProxy) return undefined;
  if (!proxies.some((p) => p.id === effProxy)) {
    return `Selected proxy “${escapeControl(effProxy)}” does not exist.`;
  }
  if (transport === "plain") {
    return "Proxied groups require DoT or DoH upstreams; plain DNS cannot be routed through a proxy.";
  }
  const reachErr = proxyReachabilityProblem(effProxy, proxies, reachReq);
  return reachErr ? `${reachErr}.` : undefined;
}

function validateGroupEditSave(params: {
  draft: GroupDraftState;
  effective: Record<string, unknown>;
  allUpstreams: readonly UpstreamDef[];
  proxies: readonly ProxyDef[];
  edges: readonly EdgeView[];
  encryptedRequired: boolean;
  coreRequired: boolean;
  edgesRequired: boolean;
  maxMembers?: number;
  ignoreMissingProxy: boolean;
}): Record<string, string> {
  const {
    draft,
    effective,
    allUpstreams,
    proxies,
    edges,
    encryptedRequired,
    coreRequired,
    edgesRequired,
    maxMembers,
    ignoreMissingProxy,
  } = params;
  const activeMembers = extractPresetMembers(effective).filter((m) => !draft.exclude.includes(m.slot));
  const combinedMembers = [...activeMembers.map((m) => m.id), ...draft.upstreams];
  const combinedUpstreams = [
    ...allUpstreams,
    ...activeMembers.flatMap((m) => (m.upstream ? [m.upstream] : [])),
  ];
  const transport = groupTransport(combinedMembers, combinedUpstreams);
  const effProxy = draft.proxy !== undefined ? (draft.proxy ?? "") : asString(effective.proxy);
  const reachReq: ProxyReachRequirement = {
    core: coreRequired || encryptedRequired,
    edges: edgesRequired && edges.length > 0 ? edges : [],
  };

  const fields: Record<string, string> = {};
  const memberErr = validateGroupMembersError(combinedMembers.length, transport, encryptedRequired, maxMembers);
  if (memberErr) fields.upstreams = memberErr;
  const proxyErr = validateGroupProxyError(effProxy, ignoreMissingProxy, transport, proxies, reachReq);
  if (proxyErr) fields.proxy = proxyErr;
  return fields;
}

function GroupSettingsForm({
  group,
  resolved,
  presets,
  upstreams,
  proxies,
  edges = [],
  proxiesError,
  onRetryProxies,
  encryptedRequired = false,
  coreRequired = false,
  edgesRequired = false,
  maxMembers,
  onReload,
}: Readonly<{
  group: UpstreamGroupDef;
  resolved: ResolvedView;
  presets: UpstreamPresetInfo[];
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  edges?: readonly EdgeView[];
  proxiesError?: unknown;
  onRetryProxies?: () => void;
  encryptedRequired?: boolean;
  coreRequired?: boolean;
  edgesRequired?: boolean;
  maxMembers?: number;
  onReload: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveGroup = useSaveEntity("upstream-groups");
  const previewTask = useLatestAsync();
  const groupId = group.id ?? "";
  const initialDraft = useMemo<GroupDraftState>(() => {
    const stored = asRecord(resolved.stored);
    const ownedSet = new Set(group.members ?? []);
    const storedOwn = Array.isArray(stored.upstreams)
      ? stored.upstreams.filter((x): x is string => typeof x === "string")
      : (group.upstreams ?? []).filter((id) => !ownedSet.has(id));
    const storedExclude = Array.isArray(stored.exclude)
      ? stored.exclude.filter((x): x is string => typeof x === "string")
      : (group.exclude ?? []);
    const strategy =
      stored.strategy === "fastest" || stored.strategy === "failover" ? stored.strategy : undefined;
    const optimistic = typeof stored.optimistic === "boolean" ? stored.optimistic : undefined;
    let proxy: string | null | undefined;
    if (Object.hasOwn(stored, "proxy")) {
      proxy = typeof stored.proxy === "string" ? stored.proxy : null;
    }
    return {
      name: group.name || groupId,
      preset: parsePresetRef(stored.preset ?? group.preset),
      exclude: storedExclude,
      upstreams: storedOwn,
      strategy,
      optimistic,
      proxy,
    };
  }, [group, groupId, resolved.stored]);

  const initialPresetKey = JSON.stringify(initialDraft.preset);
  const [draftOverride, setDraftOverride] = useState<GroupDraftState | null>(null);
  /** What editing began from: the stored intent, and the body that saves the form unchanged. */
  const [editBase, setEditBase] = useState<{ stored: Record<string, unknown>; body: Record<string, unknown> } | null>(null);
  const [effectiveOverride, setEffectiveOverride] = useState<Record<string, unknown> | null>(null);
  const [resolvedPresetKey, setResolvedPresetKey] = useState<string>(initialPresetKey);
  const [presetProblemOverride, setPresetProblemOverride] = useState<string | null | undefined>(undefined);
  const [previewError, setPreviewError] = useState("");
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const { saveError, setSaveError, savedWarnings, setSavedWarnings, staleEntity, setStaleEntity, clearSaveNotices } =
    useSaveNotices();
  const standaloneUpstreams = useMemo(() => upstreams.filter((u) => !u.owner), [upstreams]);
  const draft = draftOverride ?? initialDraft;
  const effective = effectiveOverride ?? asRecord(resolved.effective);
  const presetProblem = presetProblemOverride !== undefined ? presetProblemOverride : (resolved.preset_problem ?? null);
  const presetMembers = extractPresetMembers(effective);
  const dirty = draftOverride !== null;

  function snapshotBaseIfClean() {
    if (editBase === null) {
      setEditBase({ stored: comparableGroupStored(resolved.stored), body: buildGroupPayload(groupId, initialDraft) });
    }
  }

  function refreshPreview(next: GroupDraftState) {
    const presetKey = JSON.stringify(next.preset);
    setPreviewError("");
    if (!next.preset) {
      previewTask.cancel();
      setEffectiveOverride({ strategy: "fastest", optimistic: true, preset_members: [] });
      setResolvedPresetKey("null");
      setPresetProblemOverride(null);
      return;
    }
    void previewTask.run(
      (signal) => resolveUpstreamGroupDraft(buildGroupPayload(groupId, next), signal),
      (view) => {
        const nextEffective = asRecord(view.effective);
        const nextProblem = view.preset_problem ?? null;
        setEffectiveOverride(nextEffective);
        setResolvedPresetKey(presetKey);
        setPresetProblemOverride(nextProblem);
        setPreviewError("");
        setDraftOverride((prev) => {
          if (!prev) return prev;
          const pruned = pruneExcludedSlots(prev.exclude, nextEffective, nextProblem);
          return pruned === prev.exclude ? prev : { ...prev, exclude: pruned };
        });
      },
      (err) => {
        setPreviewError(errorMessage(err));
      },
    );
  }

  function updateDraft(patch: Partial<GroupDraftState>) {
    snapshotBaseIfClean();
    clearSaveNotices();
    setFieldErrors((prev) => clearErrorKeys(prev, Object.keys(patch)));
    setDraftOverride((prev) => ({ ...(prev ?? initialDraft), ...patch }));
  }

  function handlePresetChange(nextPreset: PresetRef | null) {
    snapshotBaseIfClean();
    previewTask.cancel();
    clearSaveNotices();
    setFieldErrors({});
    setPreviewError("");
    const samePreset = draft.preset !== null && nextPreset !== null && draft.preset.id === nextPreset.id;
    const next: GroupDraftState = {
      ...draft,
      preset: nextPreset,
      exclude: samePreset ? draft.exclude : [],
    };
    setDraftOverride(next);
    refreshPreview(next);
  }

  function resetForm() {
    previewTask.cancel();
    setDraftOverride(null);
    setEditBase(null);
    setEffectiveOverride(null);
    setResolvedPresetKey(initialPresetKey);
    setPresetProblemOverride(undefined);
    setPreviewError("");
    setFieldErrors({});
    setSaveError("");
    setSavedWarnings([]);
    setStaleEntity(null);
  }

  async function resolvePresetForSave(): Promise<{
    effective: Record<string, unknown>;
    problem: string | null;
    exclude: string[];
  }> {
    const presetKey = JSON.stringify(draft.preset);
    if (!draft.preset || resolvedPresetKey === presetKey) {
      return { effective, problem: presetProblem, exclude: draft.exclude };
    }
    const view = await resolveUpstreamGroupDraft(buildGroupPayload(groupId, draft));
    const nextEffective = asRecord(view.effective);
    const nextProblem = view.preset_problem ?? null;
    const nextExclude = pruneExcludedSlots(draft.exclude, nextEffective, nextProblem);
    setEffectiveOverride(nextEffective);
    setResolvedPresetKey(presetKey);
    setPresetProblemOverride(nextProblem);
    return { effective: nextEffective, problem: nextProblem, exclude: nextExclude };
  }

  async function applySave(overwrite: boolean) {
    setSaveError("");
    setSavedWarnings([]);
    setFieldErrors({});
    setStaleEntity(null);
    if (!draft.name.trim()) {
      setFieldErrors({ name: "Enter a name for the upstream group." });
      return;
    }

    let resolvedDraft: {
      effective: Record<string, unknown>;
      problem: string | null;
      exclude: string[];
    };
    try {
      resolvedDraft = await resolvePresetForSave();
    } catch (e) {
      const msg = errorMessage(e);
      setPreviewError(msg);
      setSaveError(msg);
      throw new Error(msg, { cause: e });
    }
    const currentEffective = resolvedDraft.effective;
    const currentProblem = resolvedDraft.problem;
    const finalExclude = resolvedDraft.exclude;

    if (currentProblem) {
      setFieldErrors({ preset: currentProblem });
      return;
    }

    const finalDraft: GroupDraftState = { ...draft, exclude: finalExclude };
    const effProxy = finalDraft.proxy !== undefined ? (finalDraft.proxy ?? "") : asString(currentEffective.proxy);
    const ignoreMissingProxy = Boolean(
      proxiesError && effProxy && !proxies.some((p) => p.id === effProxy) && finalDraft.proxy === initialDraft.proxy,
    );
    const validationFields = validateGroupEditSave({
      draft: finalDraft,
      effective: currentEffective,
      allUpstreams: upstreams,
      proxies,
      edges,
      encryptedRequired,
      coreRequired,
      edgesRequired,
      maxMembers,
      ignoreMissingProxy,
    });
    if (Object.keys(validationFields).length > 0) {
      setFieldErrors(validationFields);
      return;
    }

    const body = buildGroupPayload(groupId, finalDraft) as unknown as UpstreamGroupDef;
    const base = editBase;
    try {
      const outcome = await saveGroup.mutateAsync({
        id: groupId,
        body,
        check:
          !overwrite && base !== null
            ? async () => {
                const current = await unwrap(
                  client.GET("/api/ui/v1/upstream-groups/{id}/resolved", { params: { path: { id: groupId } } }),
                );
                if (!sameJson(comparableGroupStored(current.stored), base.stored)) {
                  throw new StaleEntity(current);
                }
              }
            : undefined,
        over: overwrite ? (current) => overIntent(base?.body, body, current, UPSTREAM_GROUP_LAYERS) : undefined,
      });
      const warnings = outcomeWarningMessages(outcome);
      previewTask.cancel();
      setDraftOverride(null);
      setEditBase(null);
      setEffectiveOverride(null);
      setPresetProblemOverride(undefined);
      setPreviewError("");
      setSavedWarnings(warnings);
      notify(formatSavedNotice("Upstream group saved", warnings));
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleEntity) {
        setStaleEntity(mapped.staleEntity);
        return;
      }
      setSaveError(mapped.message);
      throw new Error(mapped.message, { cause: e });
    }
  }

  return (
    <>
      <SavedWarningsNote warnings={savedWarnings} onDismiss={() => setSavedWarnings([])} />
      <InlineEdit
        noValidate
        dirty={dirty}
        error={saveError}
        cancel={resetForm}
        saving={saveGroup.isPending}
        apply={() => applySave(false)}
        footerNote={
          staleEntity && (
            <EntityConflictBanner
              title="Upstream group changed elsewhere"
              message={staleEntity.message}
              busy={saveGroup.isPending}
              onReload={() => {
                resetForm();
                onReload();
              }}
              onOverwrite={() => void applySave(true).catch((err: unknown) => setSaveError(errorMessage(err)))}
            />
          )
        }
      >
        <div className="field">
          <label htmlFor="group-name">Name</label>
          <input
            id="group-name"
            aria-label="Name"
            required
            value={draft.name}
            onChange={(e) => updateDraft({ name: e.target.value })}
          />
          {fieldErrors.name && (
            <span className="field-error" role="alert">
              {fieldErrors.name}
            </span>
          )}
        </div>
        <GroupEditorFields
          draft={draft}
          effective={effective}
          presetMembers={presetMembers}
          presets={presets}
          standaloneUpstreams={standaloneUpstreams}
          allUpstreams={upstreams}
          proxies={proxies}
          edges={edges}
          proxiesError={proxiesError}
          onRetryProxies={onRetryProxies}
          presetProblem={presetProblem}
          previewError={previewError}
          onRetryPreview={draft.preset ? () => refreshPreview(draft) : undefined}
          fieldErrors={fieldErrors}
          encryptedRequired={encryptedRequired}
          coreRequired={coreRequired}
          edgesRequired={edgesRequired}
          onChange={updateDraft}
          onPresetChange={handlePresetChange}
        />
      </InlineEdit>
    </>
  );
}

function checkProposedGroupEligibility(
  checkNeeded: boolean,
  draft: GroupDraftState,
  currentEffective: Record<string, unknown>,
  allUpstreams: readonly UpstreamDef[],
  dnsGroups: ReturnType<typeof classifyLiveDnsGroups>,
  requirements: ProposedGroupRequirements | undefined,
): string | null {
  const currentMembers = extractPresetMembers(currentEffective).filter((m) => !draft.exclude.includes(m.slot));
  const proposedMemberIds = [...currentMembers.map((m) => m.id), ...draft.upstreams];
  if (proposedMemberIds.length === 0 && !checkNeeded) {
    return "Add at least one upstream to this group.";
  }
  if (!checkNeeded) return null;
  const proposedUpstreams = [
    ...allUpstreams,
    ...currentMembers.flatMap((m) => (m.upstream ? [m.upstream] : [])),
  ];
  return dnsGroups.validateProposedGroup(
    { upstreams: proposedMemberIds, proxy: draft.proxy ?? null },
    proposedUpstreams,
    requirements ?? {},
  );
}

function eligibilityErrorFields(message: string): Record<string, string> {
  if (/proxy/i.test(message)) return { proxy: message };
  return { upstreams: message };
}

function validateGroupFormIdentity(name: string, computedId: string): { nameError?: string; idError?: string } {
  if (!name.trim()) return { nameError: "Enter a name for the upstream group." };
  if (!isSlug(computedId) || computedId.includes("--")) {
    return { idError: 'Group ID must be a lowercase slug without "--".' };
  }
  return {};
}

export function UpstreamGroupCreateForm({
  requirements,
  submitLabel = "Create upstream group",
  formClassName,
  footerClassName = "live-conflict-actions",
  isActive,
  onCreated,
  onCancel,
}: Readonly<{
  requirements?: ProposedGroupRequirements;
  submitLabel?: string;
  formClassName?: string;
  footerClassName?: string;
  isActive?: () => boolean;
  onCreated: (id: string) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const fieldPrefix = useId();
  const submittingRef = useRef(false);
  const [submitting, setSubmitting] = useState(false);
  const coreRequired = Boolean(requirements?.encrypted || requirements?.lookup || requirements?.requireCore);
  const edgesRequired = Boolean(requirements?.requireEdges);
  const needsContext = coreRequired || Boolean(requirements?.independent) || edgesRequired;
  const needsIndependence = Boolean(requirements?.independent);
  const upstreamsQuery = useEntities("upstreams");
  const proxiesQuery = useEntities("proxies");
  const edgesQuery = useEdges();
  const groupsQuery = useEntities("upstream-groups", { enabled: needsIndependence });
  const profilesQuery = useEntities("profiles", { enabled: needsIndependence });
  const zonesQuery = useEntities("forward-zones", { enabled: needsIndependence });
  const presetsQuery = useUpstreamGroupPresets();
  const saveGroup = useSaveEntity("upstream-groups");
  const previewTask = useLatestAsync();

  const [idOverride, setIdOverride] = useState("");
  const [draft, setDraft] = useState<GroupDraftState>({
    name: "",
    preset: null,
    exclude: [],
    upstreams: [],
  });
  const [effective, setEffective] = useState<Record<string, unknown>>({ strategy: "fastest", optimistic: true });
  const [resolvedPresetKey, setResolvedPresetKey] = useState<string>("null");
  const [presetProblem, setPresetProblem] = useState<string | null>(null);
  const [previewError, setPreviewError] = useState("");
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState("");

  const allUpstreams = useMemo(() => upstreamsQuery.data ?? [], [upstreamsQuery.data]);
  const proxies = useMemo(() => proxiesQuery.data ?? [], [proxiesQuery.data]);
  const edges = useMemo(() => edgesQuery.data ?? [], [edgesQuery.data]);
  const standaloneUpstreams = useMemo(() => allUpstreams.filter((u) => !u.owner), [allUpstreams]);
  const computedId = idOverride.trim() || slugify(draft.name);
  const presetMembers = extractPresetMembers(effective);
  const baseDataLoaded =
    upstreamsQuery.data !== undefined &&
    proxiesQuery.data !== undefined &&
    (!edgesRequired || edgesQuery.data !== undefined);
  const independenceDataLoaded =
    !needsIndependence ||
    (groupsQuery.data !== undefined && profilesQuery.data !== undefined && zonesQuery.data !== undefined);
  const dataReady = !needsContext || (baseDataLoaded && independenceDataLoaded);
  const dataFailed =
    (upstreamsQuery.data === undefined && upstreamsQuery.isError) ||
    (proxiesQuery.data === undefined && proxiesQuery.isError) ||
    (edgesRequired && edgesQuery.data === undefined && edgesQuery.isError) ||
    (needsIndependence &&
      ((groupsQuery.data === undefined && groupsQuery.isError) ||
        (profilesQuery.data === undefined && profilesQuery.isError) ||
        (zonesQuery.data === undefined && zonesQuery.isError)));

  const dnsGroups = useMemo(
    () =>
      classifyLiveDnsGroups({
        groups: groupsQuery.data ?? [],
        upstreams: allUpstreams,
        proxies,
        profiles: profilesQuery.data ?? [],
        zones: zonesQuery.data ?? [],
        edges,
      }),
    [groupsQuery.data, allUpstreams, proxies, profilesQuery.data, zonesQuery.data, edges],
  );

  function retryDependencies() {
    if (upstreamsQuery.isError) void upstreamsQuery.refetch();
    if (proxiesQuery.isError) void proxiesQuery.refetch();
    if (edgesQuery.isError) void edgesQuery.refetch();
    if (needsIndependence && groupsQuery.isError) void groupsQuery.refetch();
    if (needsIndependence && profilesQuery.isError) void profilesQuery.refetch();
    if (needsIndependence && zonesQuery.isError) void zonesQuery.refetch();
    if (presetsQuery.isError) void presetsQuery.refetch();
  }

  function refreshPreview(next: GroupDraftState) {
    const presetKey = JSON.stringify(next.preset);
    setPreviewError("");
    if (!next.preset) {
      previewTask.cancel();
      setEffective({ strategy: "fastest", optimistic: true });
      setResolvedPresetKey("null");
      setPresetProblem(null);
      return;
    }
    void previewTask.run(
      (signal) =>
        resolveUpstreamGroupDraft(
          buildGroupPayload(computedId || "new-group", { ...next, name: next.name || "New group" }),
          signal,
        ),
      (view) => {
        const nextEffective = asRecord(view.effective);
        const nextProblem = view.preset_problem ?? null;
        setEffective(nextEffective);
        setResolvedPresetKey(presetKey);
        setPresetProblem(nextProblem);
        setPreviewError("");
        setDraft((prev) => {
          const pruned = pruneExcludedSlots(prev.exclude, nextEffective, nextProblem);
          return pruned === prev.exclude ? prev : { ...prev, exclude: pruned };
        });
      },
      (err) => {
        setPreviewError(errorMessage(err));
      },
    );
  }

  const stillActive = () => !isActive || isActive();

  async function resolvePresetForSubmit(): Promise<{
    effective: Record<string, unknown>;
    problem: string | null;
    exclude: string[];
  } | null> {
    const presetKey = JSON.stringify(draft.preset);
    if (!draft.preset || resolvedPresetKey === presetKey) {
      return { effective, problem: presetProblem, exclude: draft.exclude };
    }
    const view = await resolveUpstreamGroupDraft(buildGroupPayload(computedId, draft));
    if (!stillActive()) return null;
    const nextEffective = asRecord(view.effective);
    const nextProblem = view.preset_problem ?? null;
    const nextExclude = pruneExcludedSlots(draft.exclude, nextEffective, nextProblem);
    setEffective(nextEffective);
    setResolvedPresetKey(presetKey);
    setPresetProblem(nextProblem);
    return { effective: nextEffective, problem: nextProblem, exclude: nextExclude };
  }

  async function handleSubmit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    e.stopPropagation();
    if (submittingRef.current || saveGroup.isPending || !dataReady) return;
    setError("");
    setFieldErrors({});
    const identity = validateGroupFormIdentity(draft.name, computedId);
    if (identity.nameError) {
      setFieldErrors({ name: identity.nameError });
      return;
    }
    if (identity.idError) {
      setFieldErrors({ id: identity.idError });
      return;
    }

    submittingRef.current = true;
    setSubmitting(true);
    try {
      const resolved = await resolvePresetForSubmit();
      if (!resolved) return;
      const finalDraft: GroupDraftState = { ...draft, exclude: resolved.exclude };
      if (resolved.problem) {
        setFieldErrors({ preset: resolved.problem });
        return;
      }
      const eligibilityError = checkProposedGroupEligibility(
        needsContext || baseDataLoaded,
        finalDraft,
        resolved.effective,
        allUpstreams,
        dnsGroups,
        {
          ...requirements,
          requireCore: coreRequired,
          requireEdges: edgesRequired && edges.length > 0,
        },
      );
      if (eligibilityError) {
        setFieldErrors(eligibilityErrorFields(eligibilityError));
        return;
      }

      const body = buildGroupPayload(computedId, finalDraft) as unknown as UpstreamGroupDef;
      const outcome = await saveGroup.mutateAsync({ body });
      if (!stillActive()) return;
      const warnings = outcomeWarningMessages(outcome);
      notify(formatSavedNotice("Upstream group created", warnings));
      onCreated(computedId);
    } catch (err) {
      if (!stillActive()) return;
      const mapped = mapWriteError(err);
      setFieldErrors(mapped.fields);
      setError(mapped.message);
    } finally {
      submittingRef.current = false;
      setSubmitting(false);
    }
  }

  const dirty =
    idOverride !== "" ||
    draft.name !== "" ||
    draft.preset !== null ||
    draft.exclude.length > 0 ||
    draft.upstreams.length > 0 ||
    draft.strategy !== undefined ||
    draft.optimistic !== undefined ||
    draft.proxy !== undefined;

  return (
    <form className={formClassName} data-unsaved={dirty || undefined} noValidate onSubmit={(e) => void handleSubmit(e)}>
      <SavingFields saving={submitting}>
        <div className="field">
          <label htmlFor={`${fieldPrefix}-name`}>Name</label>
          <input
            id={`${fieldPrefix}-name`}
            aria-label="Name"
            required
            placeholder="e.g. Quad9 encrypted"
            value={draft.name}
            onChange={(e) => {
              setError("");
              setFieldErrors((prev) => clearErrorKeys(prev, ["name", "id"]));
              setDraft((prev) => ({ ...prev, name: e.target.value }));
            }}
          />
          {fieldErrors.name && (
            <span className="field-error" role="alert">
              {fieldErrors.name}
            </span>
          )}
        </div>
        <div className="field">
          <label htmlFor={`${fieldPrefix}-id`}>ID</label>
          <input
            id={`${fieldPrefix}-id`}
            aria-label="ID"
            placeholder={computedId}
            value={idOverride}
            onChange={(e) => {
              setIdOverride(e.target.value);
              setError("");
              setFieldErrors((prev) => clearErrorKeys(prev, ["id"]));
            }}
          />
          {fieldErrors.id && (
            <span className="field-error" role="alert">
              {fieldErrors.id}
            </span>
          )}
        </div>
        <GroupEditorFields
          draft={draft}
          effective={effective}
          presetMembers={presetMembers}
          presets={presetsQuery.data ?? []}
          standaloneUpstreams={standaloneUpstreams}
          allUpstreams={allUpstreams}
          proxies={proxies}
          edges={edges}
          proxiesError={proxiesQuery.isError ? proxiesQuery.error : undefined}
          onRetryProxies={() => void proxiesQuery.refetch()}
          presetProblem={presetProblem}
          previewError={previewError}
          onRetryPreview={draft.preset ? () => refreshPreview(draft) : undefined}
          fieldErrors={fieldErrors}
          encryptedRequired={Boolean(requirements?.encrypted)}
          coreRequired={coreRequired}
          edgesRequired={edgesRequired && edges.length > 0}
          showEmptyError={false}
          onChange={(patch) => {
            setError("");
            setFieldErrors((prev) => clearErrorKeys(prev, Object.keys(patch)));
            setDraft((prev) => ({ ...prev, ...patch }));
          }}
          onPresetChange={(nextPreset) => {
            setError("");
            setFieldErrors({});
            setPreviewError("");
            previewTask.cancel();
            const samePreset = draft.preset !== null && nextPreset !== null && draft.preset.id === nextPreset.id;
            const next: GroupDraftState = {
              ...draft,
              preset: nextPreset,
              exclude: samePreset ? draft.exclude : [],
            };
            setDraft(next);
            refreshPreview(next);
          }}
        />
      </SavingFields>
      {dataFailed && (
        <div role="alert">
          <Note
            severity="warning"
            title="Could not load group requirements"
            action={
              <button type="button" className="text-link" onClick={retryDependencies}>
                Retry
              </button>
            }
          >
            <p>Part of the DNS configuration could not be loaded.</p>
          </Note>
        </div>
      )}
      {error && (
        <div role="alert">
          <Note severity="warning" title="Could not create upstream group">
            <p>{error}</p>
          </Note>
        </div>
      )}
      <div className={footerClassName}>
        <button type="button" className="action secondary" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" className="action primary" disabled={saveGroup.isPending || !dataReady}>
          {saveGroup.isPending ? "Creating…" : submitLabel}
        </button>
      </div>
    </form>
  );
}

export function NewUpstreamGroupDialog({
  open,
  onOpenChange,
  onCreated,
}: Readonly<{
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (id: string) => void;
}>) {
  const active = useShellOverlay();
  const {
    popupRef,
    bodyRef,
    guard,
    reset: resetDiscard,
    beginClose,
    dialog: discardDialog,
    onFocusCapture,
  } = useScopedDiscardDialog();

  useEffect(() => {
    if (!open) resetDiscard();
  }, [open, resetDiscard]);

  function closeNow() {
    beginClose();
    onOpenChange(false);
  }

  return (
    <Dialog.Root
      open={open && active}
      onOpenChange={(next, details) => {
        if (!active) return;
        if (next) {
          resetDiscard();
          onOpenChange(true);
          return;
        }
        if (!guard(closeNow)) {
          details.cancel();
        }
      }}
    >
      <Dialog.Portal keepMounted={open}>
        <Dialog.Backdrop forceRender className="scrim" />
        <Dialog.Popup
          ref={popupRef}
          className="popup editor"
          inert={!active || undefined}
          finalFocus={active ? undefined : false}
          onFocusCapture={onFocusCapture}
        >
          <div className="editor-head">
            <Dialog.Title>New upstream group</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close dialog">
              <X />
            </Dialog.Close>
          </div>
          <div ref={bodyRef}>
            {open && (
              <UpstreamGroupCreateForm
                submitLabel="Create group"
                footerClassName="editor-footer"
                onCreated={(id) => {
                  closeNow();
                  onCreated(id);
                }}
                onCancel={closeNow}
              />
            )}
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
      {discardDialog}
    </Dialog.Root>
  );
}

export function LiveUpstreamGroupsPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  go,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  go: Go;
}>) {
  const groupsQuery = useEntities("upstream-groups");
  const upstreamsQuery = useEntities("upstreams");
  const proxiesQuery = useEntities("proxies");
  const [creating, setCreating] = useState(false);

  const groups = groupsQuery.data ?? [];
  const upstreams = upstreamsQuery.data ?? [];
  const proxies = proxiesQuery.data ?? [];
  const needle = search.trim().toLowerCase();
  const visible = groups.filter((g) => {
    if (!needle) return true;
    return [g.name, g.id, g.strategy, g.proxy]
      .filter((v): v is string => typeof v === "string")
      .some((v) => v.toLowerCase().includes(needle));
  });

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.groups)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => setCreating(true)}>
          <Plus size={14} /> New upstream group
        </button>
      </div>
      {groupsQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load upstream groups">
            <p>{errorMessage(groupsQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void groupsQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Upstream groups" className="grid groups">
          <thead>
            <tr>
              <th>Group</th>
              <th>Members</th>
              <th className="col-secondary">Strategy</th>
              <th className="col-secondary">Route</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((g) => {
              const id = g.id ?? "";
              const proxy = proxies.find((p) => p.id === g.proxy);
              const kind = groupTransport(g.upstreams ?? [], upstreams);
              const routeLabel = g.proxy
                ? `Via ${escapeControl(proxy?.name || proxy?.id || g.proxy)}`
                : "Direct";
              return (
                <tr
                  key={id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Globe size={16} />
                      <span>{escapeControl(g.name || id)}</span>
                    </a>
                  </td>
                  <td>
                    {fmt(g.upstreams?.length ?? 0)} ({kind})
                  </td>
                  <td className="col-secondary">{strategyLabel(g.strategy)}</td>
                  <td className="col-secondary">{routeLabel}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {groupsQuery.isPending && <p className="log-empty">Loading upstream groups…</p>}
        {!groupsQuery.isPending && !groupsQuery.error && visible.length === 0 && (
          <p className="log-empty">
            {groups.length > 0 ? "No matching upstream groups." : "No upstream groups configured."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveListCount(visible.length, groups.length, "group", "groups")}</output>
      </footer>
      <NewUpstreamGroupDialog
        open={creating}
        onOpenChange={setCreating}
        onCreated={(id) => go("groups", id)}
      />
    </>
  );
}

export function LiveUpstreamGroupInspector({
  groupId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  groupId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const groupsQuery = useEntities("upstream-groups");
  const upstreamsQuery = useEntities("upstreams");
  const profilesQuery = useEntities("profiles");
  const zonesQuery = useEntities("forward-zones");
  const lookupsQuery = useEntities("lookup-providers");
  const proxiesQuery = useEntities("proxies");
  const settingsQuery = useSettings();
  const presetsQuery = useUpstreamGroupPresets();
  const edgesQuery = useEdges();
  const resolvedQuery = useUpstreamGroupResolved(groupId);
  const refsQuery = useReferences("upstream_group", groupId);
  const deleteGroup = useDeleteEntity("upstream-groups");

  const groups = groupsQuery.data ?? [];
  const upstreams = upstreamsQuery.data ?? [];
  const proxies = proxiesQuery.data ?? [];
  const edges = useMemo(() => edgesQuery.data ?? [], [edgesQuery.data]);
  const group = groups.find((g) => g.id === groupId);

  const consumerReqs = useMemo(
    () =>
      groupConsumerRequirements(groupId, {
        profiles: profilesQuery.data ?? [],
        zones: zonesQuery.data ?? [],
        lookups: lookupsQuery.data ?? [],
        settings: settingsQuery.data?.settings,
        edges,
      }),
    [groupId, profilesQuery.data, zonesQuery.data, lookupsQuery.data, settingsQuery.data?.settings, edges],
  );

  function renderBody() {
    if (groupsQuery.isPending) return <div className="tab-body"><p>Loading upstream group…</p></div>;
    if (groupsQuery.isError && !group) {
      return (
        <div className="tab-body">
          <InspectorErrorState
            title="Could not load upstream group"
            error={groupsQuery.error}
            onRetry={() => void groupsQuery.refetch()}
          />
        </div>
      );
    }
    if (!group) {
      return (
        <div className="tab-body">
          <Note severity="warning" title="Upstream group not found">
            <p>Core has no upstream group named {escapeControl(groupId)}.</p>
          </Note>
        </div>
      );
    }

    const overview = (
      <>
        <Identity icon={<Globe size={22} />} title={escapeControl(group.name || groupId)}>
          <span>{strategyLabel(group.strategy)}</span>
          {" · "}
          <span>{fmt(group.upstreams?.length ?? 0)} members</span>
        </Identity>
        <GroupHealthSection groupId={groupId} edges={edges} go={go} />
        <LiveReferences
          kind="upstream_group"
          id={groupId}
          go={go}
          emptyUsedBy="Not referenced by any profile, forward zone, setting, or lookup provider."
        />
        <LiveDeleteSection
          noun="upstream group"
          name={group.name || groupId}
          references={refsQuery.data}
          referencesPending={refsQuery.isPending}
          referencesError={refsQuery.isError}
          onRetryReferences={() => void refsQuery.refetch()}
          disabledReason={group.system ? "System upstream groups cannot be deleted." : undefined}
          onDelete={async () => {
            await deleteGroup.mutateAsync(groupId);
            go("groups");
            notify("Upstream group deleted");
          }}
        />
      </>
    );

    let settings: ReactNode;
    if (resolvedQuery.data) {
      settings = (
        <GroupSettingsForm
          key={groupId}
          group={group}
          resolved={resolvedQuery.data}
          presets={presetsQuery.data ?? []}
          upstreams={upstreams}
          proxies={proxies}
          edges={edges}
          proxiesError={proxiesQuery.isError ? proxiesQuery.error : undefined}
          onRetryProxies={() => void proxiesQuery.refetch()}
          encryptedRequired={consumerReqs.requiresEncrypted}
          coreRequired={consumerReqs.requiresCore}
          edgesRequired={consumerReqs.requiresEdges}
          maxMembers={consumerReqs.maxMembers}
          onReload={() => void resolvedQuery.refetch()}
        />
      );
    } else if (resolvedQuery.error) {
      settings = (
        <InspectorErrorState
          title="Could not load upstream group settings"
          error={resolvedQuery.error}
          onRetry={() => void resolvedQuery.refetch()}
        />
      );
    } else {
      settings = <p>Loading upstream group settings…</p>;
    }

    return (
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          { label: "Settings", content: settings },
        ]}
      />
    );
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(group?.name || groupId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{renderBody()}</div>
    </>
  );
}
