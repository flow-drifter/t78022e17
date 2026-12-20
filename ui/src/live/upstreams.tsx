import { useEffect, useId, useMemo, useRef, useState, type ReactNode, type SyntheticEvent } from "react";
import { Autocomplete } from "@base-ui/react/autocomplete";
import { Dialog } from "@base-ui/react/dialog";
import { ArrowDown, ArrowUp, ChevronDown, Globe, Layers, Plus, Server, X } from "lucide-react";
import { errorMessage } from "@/api/errors";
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
import { useSettings } from "@/api/queries/core";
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
import {
  forwardingGroupProblem,
  groupTransport,
  groupUsers,
  lookupGroupOf,
  resolverGroupOf,
  upstreamUsers,
} from "@/features/network/references";
import { isSlug } from "@/lib/ids";
import { escapeControl } from "@/lib/text";
import {
  Action,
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
} from "../../console/primitives";
import { useDiscardPrompt } from "../../console/drafts";
import { useShellOverlay } from "../../console/overlay-context";
import { fmt, lowerLabel, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import {
  classifyLiveDnsGroups,
  encryptedGroupUnavailableReason,
  isProxyReachableFromCore,
  lookupGroupUnavailableReason,
  type ProposedGroupRequirements,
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

function strategyLabel(strategy: string | undefined): string {
  if (strategy === "failover") return "Failover";
  if (strategy === "round_robin") return "Round-robin";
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
        <Note severity="warning" title="Could not load endpoint health">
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
  } else if (typeof out.operator === "string") {
    const normalized = normalizeOperator(out.operator);
    if (normalized) out.operator = normalized;
    else delete out.operator;
  }
  return out;
}

function upstreamStoredOverrides(resolved: ResolvedView): Record<string, unknown> {
  const stored = asRecord(resolved.stored);
  const copy = { ...stored };
  const hasPreset = parsePresetRef(stored.preset) !== null;
  delete copy.id;
  delete copy.name;
  delete copy.preset;
  delete copy.owner;
  if (hasPreset) delete copy.operator;
  return copy;
}

interface SchemaParamSpec {
  key: string;
  label: string;
  description?: string;
  enumValues?: string[];
  defaultValue?: string;
}

function resolveSchemaDef(root: Record<string, unknown>, prop: Record<string, unknown>): Record<string, unknown> {
  const ref = asString(prop.$ref);
  if (!ref) return prop;
  const name = ref.split("/").pop() ?? "";
  const defs = asRecord(root.$defs ?? root.definitions);
  return { ...asRecord(defs[name]), ...prop };
}

function schemaParamsOf(presetInfo: UpstreamPresetInfo | undefined): SchemaParamSpec[] {
  const schema = asRecord(presetInfo?.params_schema);
  const props = asRecord(schema.properties);
  const out: SchemaParamSpec[] = [];
  for (const [key, rawProp] of Object.entries(props)) {
    const prop = resolveSchemaDef(schema, asRecord(rawProp));
    const enumRaw = Array.isArray(prop.enum)
      ? prop.enum.filter((v): v is string => typeof v === "string")
      : undefined;
    const defaultValue = typeof prop.default === "string" ? prop.default : enumRaw?.[0];
    const label = key
      .replaceAll("_", " ")
      .replace(/^[a-z]/, (c) => c.toUpperCase());
    out.push({
      key,
      label,
      description: asString(prop.description) || undefined,
      enumValues: enumRaw && enumRaw.length > 0 ? enumRaw : undefined,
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

function formatEnumOption(key: string, val: string): string {
  if (key === "transport" && val === "dot") return "DNS over TLS (DoT)";
  if (key === "transport" && val === "doh") return "DNS over HTTPS (DoH)";
  if (key === "address") return val.toUpperCase();
  return val;
}

function PresetParamControls({
  preset,
  presets,
  onChange,
}: Readonly<{
  preset: PresetRef | null;
  presets: UpstreamPresetInfo[];
  onChange: (next: PresetRef | null) => void;
}>) {
  const paramIdPrefix = useId();
  const presetOptions = [
    { value: "", label: "Custom (no preset)" },
    ...presets.map((p) => ({ value: p.id, label: escapeControl(p.title) })),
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
      </div>
      {preset &&
        paramSpecs.map((spec) => {
          const current = asString(preset.params[spec.key]) || (spec.defaultValue ?? "");
          if (spec.enumValues) {
            return (
              <div className="field" key={spec.key}>
                <span>{spec.label}</span>
                <Choice
                  label={spec.label}
                  value={current}
                  options={spec.enumValues.map((v) => ({ value: v, label: formatEnumOption(spec.key, v) }))}
                  onChange={(v) => onChange({ ...preset, params: { ...preset.params, [spec.key]: v } })}
                />
              </div>
            );
          }
          return (
            <div className="field" key={spec.key}>
              <label htmlFor={`${paramIdPrefix}-${spec.key}`}>{spec.label}</label>
              <input
                id={`${paramIdPrefix}-${spec.key}`}
                aria-label={spec.label}
                placeholder={spec.description}
                value={asString(preset.params[spec.key])}
                onChange={(e) => onChange({ ...preset, params: { ...preset.params, [spec.key]: e.target.value } })}
              />
            </div>
          );
        })}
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
          options={[
            { value: "", label: "Public roots (Mozilla)" },
            ...trustStores.map((ts) => ({ value: ts.id, label: escapeControl(ts.name || ts.id) })),
          ]}
          create={{ page: "stores", open: setNestedReq }}
          onChange={(v) => onPatchOverrides({ trust_store: v || null })}
        />
      </InheritedField>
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
    const patch: Record<string, unknown> = { protocol: nextProto };
    if (!hasPreset && (!isOverridden("port") || Number(rawPort) === defaultPortForProtocol(protocol))) {
      patch.port = defaultPortForProtocol(nextProto);
    }
    onPatchOverrides(patch);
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

function UpstreamSettingsForm({
  upstream,
  resolved,
  presets,
  upstreams,
  trustStores,
}: Readonly<{
  upstream: UpstreamDef;
  resolved: ResolvedView;
  presets: UpstreamPresetInfo[];
  upstreams: UpstreamDef[];
  trustStores: TrustStoreDef[];
}>) {
  const { notify } = useLiveSession();
  const saveUpstream = useSaveEntity("upstreams");
  const previewTask = useLatestAsync();
  const initialDraft = useMemo<UpstreamDraftState>(
    () => ({
      name: upstream.name || upstream.id || "",
      preset: parsePresetRef(asRecord(resolved.stored).preset),
      overrides: upstreamStoredOverrides(resolved),
    }),
    [upstream, resolved],
  );
  const [draftOverride, setDraftOverride] = useState<UpstreamDraftState | null>(null);
  const [previewOverride, setPreviewOverride] = useState<Record<string, unknown> | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const operators = useMemo(() => knownOperators(upstreams), [upstreams]);
  const draft = draftOverride ?? initialDraft;
  const preview = previewOverride ?? asRecord(resolved.effective);
  const dirty = draftOverride !== null;

  function refreshPreview(next: UpstreamDraftState) {
    void previewTask.run(
      (signal) => resolveUpstreamDraft(buildUpstreamPayload(upstream.id ?? "", next), signal),
      (view) => setPreviewOverride(asRecord(view.effective)),
    );
  }

  function handlePresetChange(nextPreset: PresetRef | null) {
    previewTask.cancel();
    // Switching presets clears stale custom overrides so preset defaults apply cleanly.
    const nextProto = asString(preview.protocol) || "dot";
    const nextOverrides: Record<string, unknown> = nextPreset
      ? {}
      : {
          protocol: nextProto,
          ip: preview.ip ?? "",
          ...(preview.port !== undefined && Number(preview.port) !== defaultPortForProtocol(nextProto)
            ? { port: preview.port }
            : {}),
        };
    const next: UpstreamDraftState = {
      name: draft.name,
      preset: nextPreset,
      overrides: nextOverrides,
    };
    setDraftOverride(next);
    setFieldErrors({});
    setSaveError("");
    if (nextPreset) {
      refreshPreview(next);
    } else {
      setPreviewOverride({
        protocol: nextProto,
        ip: preview.ip ?? "",
        port: preview.port ?? defaultPortForProtocol(nextProto),
      });
    }
  }

  function handlePatchOverrides(patch: Record<string, unknown>) {
    setDraftOverride((prev) => {
      const base = prev ?? initialDraft;
      return { ...base, overrides: { ...base.overrides, ...patch } };
    });
    setFieldErrors((prev) => {
      let next = prev;
      for (const key of Object.keys(patch)) {
        if (Object.hasOwn(next, key)) next = omitKey(next, key);
      }
      return next;
    });
  }

  function handleResetField(key: string) {
    const next: UpstreamDraftState = { ...draft, overrides: omitKey(draft.overrides, key) };
    setDraftOverride(next);
    refreshPreview(next);
  }

  async function handleSave() {
    setSaveError("");
    setFieldErrors({});
    if (draft.preset === null) {
      const opError = validateCustomOperator(draft.overrides.operator);
      if (opError) {
        setFieldErrors({ operator: opError });
        return;
      }
    }
    const body = buildUpstreamPayload(upstream.id ?? "", draft) as unknown as UpstreamDef;
    try {
      await saveUpstream.mutateAsync({ id: upstream.id ?? "", body });
      previewTask.cancel();
      setDraftOverride(null);
      setPreviewOverride(null);
      notify("Upstream saved");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      setSaveError(mapped.message);
      throw new Error(mapped.message, { cause: e });
    }
  }

  return (
    <InlineEdit
      dirty={dirty}
      error={saveError}
      cancel={() => {
        previewTask.cancel();
        setDraftOverride(null);
        setPreviewOverride(null);
        setFieldErrors({});
        setSaveError("");
      }}
      apply={handleSave}
    >
      <div className="field">
        <label htmlFor="upstream-name">Name</label>
        <input
          id="upstream-name"
          aria-label="Name"
          required
          value={draft.name}
          onChange={(e) => setDraftOverride((prev) => ({ ...(prev ?? initialDraft), name: e.target.value }))}
        />
        {fieldErrors.name && <span className="field-error" role="alert">{fieldErrors.name}</span>}
      </div>
      <PresetParamControls preset={draft.preset} presets={presets} onChange={handlePresetChange} />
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
  const [overrides, setOverrides] = useState<Record<string, unknown>>({ protocol: "dot" });
  const [preview, setPreview] = useState<Record<string, unknown>>({ protocol: "dot", port: 853 });
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const operators = useMemo(() => knownOperators(upstreams), [upstreams]);
  const computedId = idOverride.trim() || slugify(name);

  function resetForm() {
    previewTask.cancel();
    setName("");
    setIdOverride("");
    setPreset(null);
    setOverrides({ protocol: "dot" });
    setPreview({ protocol: "dot", port: 853 });
    setFieldErrors({});
    setError("");
  }

  function refreshPreview(nextPreset: PresetRef | null, nextOverrides: Record<string, unknown>) {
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
      (view) => setPreview(asRecord(view.effective)),
    );
  }

  async function handleSubmit(e: SyntheticEvent) {
    e.preventDefault();
    setError("");
    setFieldErrors({});
    if (preset === null) {
      const opError = validateCustomOperator(overrides.operator);
      if (opError) {
        setFieldErrors({ operator: opError });
        return;
      }
    }
    const proto = asString(overrides.protocol ?? preview.protocol) || "dot";
    const finalOverrides =
      preset === null && !Object.hasOwn(overrides, "port")
        ? { ...overrides, port: defaultPortForProtocol(proto) }
        : overrides;
    const body = buildUpstreamPayload(computedId, { name, preset, overrides: finalOverrides }) as unknown as UpstreamDef;
    try {
      await saveUpstream.mutateAsync({ body });
      notify("Upstream created");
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
          <form onSubmit={(e) => void handleSubmit(e)}>
            <div className="field">
              <label htmlFor="new-upstream-name">Name</label>
              <input
                id="new-upstream-name"
                aria-label="Name"
                required
                placeholder="e.g. Quad9 primary"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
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
            setFieldErrors((prev) => omitKey(prev, "id"));
          }}
              />
              {fieldErrors.id && <span className="field-error" role="alert">{fieldErrors.id}</span>}
            </div>
            <PresetParamControls
              preset={preset}
              presets={presets}
              onChange={(nextPreset) => {
                previewTask.cancel();
                const nextOverrides: Record<string, unknown> = nextPreset ? {} : { protocol: "dot" };
                setPreset(nextPreset);
                setOverrides(nextOverrides);
                setFieldErrors({});
                setError("");
                if (nextPreset) {
                  refreshPreview(nextPreset, nextOverrides);
                } else {
                  setPreview({ protocol: "dot", port: 853 });
                }
              }}
            />
            <UpstreamFields
              draft={{ name, preset, overrides }}
              effective={preview}
              fieldErrors={fieldErrors}
              operators={operators}
              trustStores={trustStores}
              onPatchOverrides={(patch) => {
                setOverrides((prev) => ({ ...prev, ...patch }));
                setFieldErrors((prev) => {
                  let next = prev;
                  for (const key of Object.keys(patch)) {
                    if (Object.hasOwn(next, key)) next = omitKey(next, key);
                  }
                  return next;
                });
              }}
              onResetField={(k) => {
                const copy = omitKey(overrides, k);
                setOverrides(copy);
                refreshPreview(preset, copy);
              }}
            />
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
  const groupsQuery = useEntities("upstream-groups");
  const trustStoresQuery = useEntities("trust-stores");
  const presetsQuery = useUpstreamPresets();
  const edgesQuery = useEdges();
  const resolvedQuery = useUpstreamResolved(upstreamId);
  const deleteUpstream = useDeleteEntity("upstreams");

  const upstreams = upstreamsQuery.data ?? [];
  const upstream = upstreams.find((u) => u.id === upstreamId);
  const users = useMemo(
    () => upstreamUsers(upstreamId, groupsQuery.data ?? []),
    [upstreamId, groupsQuery.data],
  );

  function renderBody() {
    if (upstreamsQuery.isPending) return <div className="tab-body"><p>Loading upstream…</p></div>;
    if (upstreamsQuery.isError && !upstream) {
      return (
        <div className="tab-body">
          <Note severity="critical" title="Could not load upstream">
            <p>{errorMessage(upstreamsQuery.error)}</p>
          </Note>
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
        <Section title="Used by">
          {users.length === 0 ? (
            <p>Not referenced by any upstream group.</p>
          ) : (
            users.map((u) => (
              <LinkRow
                key={`${u.kind}:${u.params?.groupId ?? u.label}`}
                go={go}
                page="groups"
                id={u.params?.groupId}
                label={escapeControl(u.label)}
                meta={escapeControl(u.effect)}
                icon={<Layers size={16} />}
              />
            ))
          )}
        </Section>
        {!upstream.owner && (
          <div className="delete-row">
            {users.length > 0 ? (
              <Note title="Cannot delete while in use">
                <p>Remove this upstream from the groups above before deleting it.</p>
              </Note>
            ) : (
              <Action
                danger
                deletesRecord
                label="Delete upstream"
                title="Delete this upstream?"
                submit="Delete upstream"
                apply={async () => {
                  await deleteUpstream.mutateAsync(upstreamId);
                  go("upstreams");
                  notify("Upstream deleted");
                }}
              >
                <p>{escapeControl(upstream.name || upstreamId)}</p>
              </Action>
            )}
          </div>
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
          upstream={upstream}
          resolved={resolvedQuery.data}
          presets={presetsQuery.data ?? []}
          upstreams={upstreams}
          trustStores={trustStoresQuery.data ?? []}
        />
      );
    } else {
      settings = <p>{resolvedQuery.error ? errorMessage(resolvedQuery.error) : "Loading upstream settings…"}</p>;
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
        <Note severity="warning" title="Could not load group health">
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

type GroupStrategy = "fastest" | "failover" | "round_robin";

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

function GroupEditorFields({
  draft,
  effective,
  presetMembers,
  presets,
  standaloneUpstreams,
  allUpstreams,
  proxies,
  fieldErrors,
  encryptedRequired = false,
  coreRequired = false,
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
  fieldErrors: Record<string, string>;
  encryptedRequired?: boolean;
  coreRequired?: boolean;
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
  let groupProblem: string | null = null;
  if (combinedMembers.length > 0) {
    if (encryptedRequired) {
      groupProblem = encryptedGroupUnavailableReason(
        { upstreams: combinedMembers, proxy: effProxy || null },
        combinedUpstreams,
        proxies,
      );
    } else if (coreRequired) {
      groupProblem = lookupGroupUnavailableReason(
        { upstreams: combinedMembers, proxy: effProxy || null },
        combinedUpstreams,
        proxies,
      );
    } else {
      groupProblem = forwardingGroupProblem(combinedMembers, combinedUpstreams);
    }
  }
  const availableToAdd = standaloneUpstreams.filter((u) => u.id && !draft.upstreams.includes(u.id));
  const effStrategyRaw = draft.strategy ?? asString(effective.strategy);
  const effStrategy: GroupStrategy =
    effStrategyRaw === "failover" || effStrategyRaw === "round_robin" ? effStrategyRaw : "fastest";
  const effOptimistic = draft.optimistic ?? (effective.optimistic !== false);
  const sourceLabel = draft.preset ? "Preset" : "Picket default";
  const requireCoreProxy = coreRequired || encryptedRequired;

  function toggleSlot(slot: string, included: boolean) {
    const nextExclude = included
      ? draft.exclude.filter((s) => s !== slot)
      : [...new Set([...draft.exclude, slot])];
    onChange({ exclude: nextExclude });
  }

  return (
    <>
      <PresetParamControls preset={draft.preset} presets={presets} onChange={onPresetChange} />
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
        {draft.upstreams.length === 0 ? (
          <p>No extra standalone upstreams added.</p>
        ) : (
          draft.upstreams.map((id, i) => {
            const u = standaloneUpstreams.find((x) => x.id === id);
            return (
              <div key={id} className="provider-order">
                <span>
                  {effStrategy === "failover" ? `${activePresetIds.length + i + 1}. ` : ""}
                  {escapeControl(u?.name || id)}
                </span>
                {draft.upstreams.length > 1 && (
                  <>
                    <button
                      type="button"
                      className="icon"
                      aria-label={`Move ${u?.name || id} up`}
                      disabled={i === 0}
                      onClick={() => onChange({ upstreams: moveItem(draft.upstreams, i, i - 1) })}
                    >
                      <ArrowUp size={14} />
                    </button>
                    <button
                      type="button"
                      className="icon"
                      aria-label={`Move ${u?.name || id} down`}
                      disabled={i === draft.upstreams.length - 1}
                      onClick={() => onChange({ upstreams: moveItem(draft.upstreams, i, i + 1) })}
                    >
                      <ArrowDown size={14} />
                    </button>
                  </>
                )}
                <button
                  type="button"
                  className="icon"
                  aria-label={`Remove ${u?.name || id}`}
                  onClick={() => onChange({ upstreams: draft.upstreams.filter((x) => x !== id) })}
                >
                  <X size={14} />
                </button>
              </div>
            );
          })
        )}
        {availableToAdd.length > 0 && (
          <Choice
            label="Add upstream"
            inherited="Add standalone upstream…"
            value=""
            options={availableToAdd.map((u) => ({
              value: u.id ?? "",
              label: `${escapeControl(u.name || u.id || "")} (${formatEndpoint(u.protocol, u.ip, u.port)})`,
            }))}
            onChange={(id) => {
              if (id) onChange({ upstreams: [...draft.upstreams, id] });
            }}
          />
        )}
        {groupProblem && (
          <Note severity="warning" title="Member validation">
            <p>{escapeControl(groupProblem)}</p>
          </Note>
        )}
        {fieldErrors.upstreams && <span className="field-error" role="alert">{fieldErrors.upstreams}</span>}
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
            { value: "round_robin", label: "Round-robin" },
          ]}
          onChange={(v) => onChange({ strategy: v as GroupStrategy })}
        />
      </InheritedField>

      <InheritedField
        inline
        label="Optimistic mode"
        help="Prefer the fastest healthy upstream while periodically probing alternatives."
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
          options={[
            { value: "", label: "Direct (no proxy)" },
            ...proxies.map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
          ]}
          unavailable={(val) => {
            if (!val || val === "$create") return undefined;
            if (transport === "plain") return "Proxied groups require DoT or DoH upstreams";
            if (requireCoreProxy && !isProxyReachableFromCore(val, proxies)) {
              return "Proxy unavailable to Core";
            }
            return undefined;
          }}
          create={
            transport === "plain"
              ? undefined
              : {
                  page: "proxies",
                  open: setNestedReq,
                  ...(requireCoreProxy ? { coreRequired: true } : {}),
                }
          }
          onChange={(v) => onChange({ proxy: v || null })}
        />
      </InheritedField>
      {fieldErrors.proxy && <span className="field-error" role="alert">{fieldErrors.proxy}</span>}
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
  );
}

function GroupSettingsForm({
  group,
  resolved,
  presets,
  upstreams,
  proxies,
  encryptedRequired = false,
  coreRequired = false,
}: Readonly<{
  group: UpstreamGroupDef;
  resolved: ResolvedView;
  presets: UpstreamPresetInfo[];
  upstreams: UpstreamDef[];
  proxies: ProxyDef[];
  encryptedRequired?: boolean;
  coreRequired?: boolean;
}>) {
  const { notify } = useLiveSession();
  const saveGroup = useSaveEntity("upstream-groups");
  const previewTask = useLatestAsync();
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
      stored.strategy === "fastest" || stored.strategy === "failover" || stored.strategy === "round_robin"
        ? stored.strategy
        : undefined;
    const optimistic = typeof stored.optimistic === "boolean" ? stored.optimistic : undefined;
    let proxy: string | null | undefined;
    if (Object.hasOwn(stored, "proxy")) {
      proxy = typeof stored.proxy === "string" ? stored.proxy : null;
    }
    return {
      name: group.name || group.id || "",
      preset: parsePresetRef(stored.preset ?? group.preset),
      exclude: storedExclude,
      upstreams: storedOwn,
      strategy,
      optimistic,
      proxy,
    };
  }, [group, resolved.stored]);

  const [draftOverride, setDraftOverride] = useState<GroupDraftState | null>(null);
  const [effectiveOverride, setEffectiveOverride] = useState<Record<string, unknown> | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const standaloneUpstreams = useMemo(() => upstreams.filter((u) => !u.owner), [upstreams]);
  const draft = draftOverride ?? initialDraft;
  const effective = effectiveOverride ?? asRecord(resolved.effective);
  const presetMembers = extractPresetMembers(effective);
  const dirty = draftOverride !== null;

  function refreshPreview(next: GroupDraftState) {
    void previewTask.run(
      (signal) => resolveUpstreamGroupDraft(buildGroupPayload(group.id ?? "", next), signal),
      (view) => setEffectiveOverride(asRecord(view.effective)),
    );
  }

  function updateDraft(patch: Partial<GroupDraftState>) {
    setDraftOverride((prev) => ({ ...(prev ?? initialDraft), ...patch }));
    setFieldErrors({});
    setSaveError("");
  }

  async function handleSave() {
    setSaveError("");
    setFieldErrors({});
    const body = buildGroupPayload(group.id ?? "", draft) as unknown as UpstreamGroupDef;
    try {
      await saveGroup.mutateAsync({ id: group.id ?? "", body });
      previewTask.cancel();
      setDraftOverride(null);
      setEffectiveOverride(null);
      notify("Upstream group saved");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      setSaveError(mapped.message);
      throw new Error(mapped.message, { cause: e });
    }
  }

  return (
    <InlineEdit
      dirty={dirty}
      error={saveError}
      cancel={() => {
        previewTask.cancel();
        setDraftOverride(null);
        setEffectiveOverride(null);
        setFieldErrors({});
        setSaveError("");
      }}
      apply={handleSave}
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
      </div>
      <GroupEditorFields
        draft={draft}
        effective={effective}
        presetMembers={presetMembers}
        presets={presets}
        standaloneUpstreams={standaloneUpstreams}
        allUpstreams={upstreams}
        proxies={proxies}
        fieldErrors={fieldErrors}
        encryptedRequired={encryptedRequired}
        coreRequired={coreRequired}
        onChange={updateDraft}
        onPresetChange={(nextPreset) => {
          previewTask.cancel();
          const next: GroupDraftState = { ...draft, preset: nextPreset, exclude: [] };
          setDraftOverride(next);
          refreshPreview(next);
        }}
      />
    </InlineEdit>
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
  if (!checkNeeded) return null;
  const currentMembers = extractPresetMembers(currentEffective).filter((m) => !draft.exclude.includes(m.slot));
  const proposedMemberIds = [...currentMembers.map((m) => m.id), ...draft.upstreams];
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

function validateGroupFormIdentity(name: string, computedId: string): { error?: string; idError?: string } {
  if (!name.trim()) return { error: "Enter a name for the upstream group." };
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
  const needsContext = Boolean(requirements?.encrypted || requirements?.independent || requirements?.lookup);
  const needsIndependence = Boolean(requirements?.independent);
  const upstreamsQuery = useEntities("upstreams");
  const proxiesQuery = useEntities("proxies");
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
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState("");

  const allUpstreams = useMemo(() => upstreamsQuery.data ?? [], [upstreamsQuery.data]);
  const proxies = useMemo(() => proxiesQuery.data ?? [], [proxiesQuery.data]);
  const standaloneUpstreams = useMemo(() => allUpstreams.filter((u) => !u.owner), [allUpstreams]);
  const computedId = idOverride.trim() || slugify(draft.name);
  const presetMembers = extractPresetMembers(effective);
  const baseDataLoaded = upstreamsQuery.data !== undefined && proxiesQuery.data !== undefined;
  const independenceDataLoaded =
    !needsIndependence ||
    (groupsQuery.data !== undefined && profilesQuery.data !== undefined && zonesQuery.data !== undefined);
  const dataReady = !needsContext || (baseDataLoaded && independenceDataLoaded);
  const dataFailed =
    needsContext &&
    !dataReady &&
    ((upstreamsQuery.data === undefined && upstreamsQuery.isError) ||
      (proxiesQuery.data === undefined && proxiesQuery.isError) ||
      (needsIndependence &&
        ((groupsQuery.data === undefined && groupsQuery.isError) ||
          (profilesQuery.data === undefined && profilesQuery.isError) ||
          (zonesQuery.data === undefined && zonesQuery.isError))));

  const dnsGroups = useMemo(
    () =>
      classifyLiveDnsGroups({
        groups: groupsQuery.data ?? [],
        upstreams: allUpstreams,
        proxies,
        profiles: profilesQuery.data ?? [],
        zones: zonesQuery.data ?? [],
      }),
    [groupsQuery.data, allUpstreams, proxies, profilesQuery.data, zonesQuery.data],
  );

  function refreshPreview(next: GroupDraftState) {
    const presetKey = JSON.stringify(next.preset);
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
        setEffective(asRecord(view.effective));
        setResolvedPresetKey(presetKey);
        setPresetProblem(view.preset_problem ?? null);
      },
    );
  }

  const stillActive = () => !isActive || isActive();

  async function resolvePresetForSubmit(): Promise<{
    effective: Record<string, unknown>;
    problem: string | null;
  } | null> {
    const presetKey = JSON.stringify(draft.preset);
    if (!draft.preset || resolvedPresetKey === presetKey) {
      return { effective, problem: presetProblem };
    }
    const view = await resolveUpstreamGroupDraft(buildGroupPayload(computedId, draft));
    if (!stillActive()) return null;
    const nextEffective = asRecord(view.effective);
    const nextProblem = view.preset_problem ?? null;
    setEffective(nextEffective);
    setResolvedPresetKey(presetKey);
    setPresetProblem(nextProblem);
    return { effective: nextEffective, problem: nextProblem };
  }

  async function handleSubmit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    e.stopPropagation();
    if (submittingRef.current || saveGroup.isPending || !dataReady) return;
    setError("");
    setFieldErrors({});
    const identity = validateGroupFormIdentity(draft.name, computedId);
    if (identity.error) {
      setError(identity.error);
      return;
    }
    if (identity.idError) {
      setFieldErrors({ id: identity.idError });
      return;
    }

    submittingRef.current = true;
    try {
      const resolved = await resolvePresetForSubmit();
      if (!resolved) return;
      const eligibilityError = checkProposedGroupEligibility(
        needsContext || baseDataLoaded,
        draft,
        resolved.effective,
        allUpstreams,
        dnsGroups,
        requirements,
      );
      const validationError = resolved.problem ?? eligibilityError;
      if (validationError) {
        setError(validationError);
        return;
      }

      const body = buildGroupPayload(computedId, draft) as unknown as UpstreamGroupDef;
      await saveGroup.mutateAsync({ body });
      if (!stillActive()) return;
      notify("Upstream group created");
      onCreated(computedId);
    } catch (err) {
      if (!stillActive()) return;
      const mapped = mapWriteError(err);
      setFieldErrors(mapped.fields);
      setError(mapped.message);
    } finally {
      submittingRef.current = false;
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
      <div className="field">
        <label htmlFor={`${fieldPrefix}-name`}>Name</label>
        <input
          id={`${fieldPrefix}-name`}
          aria-label="Name"
          required
          placeholder="e.g. Quad9 encrypted"
          value={draft.name}
          onChange={(e) => setDraft((prev) => ({ ...prev, name: e.target.value }))}
        />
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
            setFieldErrors((prev) => omitKey(prev, "id"));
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
        fieldErrors={fieldErrors}
        encryptedRequired={Boolean(requirements?.encrypted)}
        coreRequired={Boolean(requirements?.encrypted || requirements?.lookup)}
        onChange={(patch) => {
          setError("");
          setDraft((prev) => ({ ...prev, ...patch }));
        }}
        onPresetChange={(nextPreset) => {
          setError("");
          previewTask.cancel();
          const next: GroupDraftState = { ...draft, preset: nextPreset, exclude: [] };
          setDraft(next);
          refreshPreview(next);
        }}
      />
      {dataFailed && (
        <div role="alert">
          <Note severity="warning" title="Could not load group requirements">
            <p>Part of the DNS configuration could not be loaded. Close this dialog and try again.</p>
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
  const popupRef = useRef<HTMLDivElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const lastFocusedRef = useRef<HTMLElement | null>(null);
  const discardingRef = useRef(false);
  const { guard, clear: clearDiscard, dialog: discardDialog } = useDiscardPrompt(bodyRef, {
    finalFocus: () => {
      if (discardingRef.current) return false;
      const last = lastFocusedRef.current;
      if (last?.isConnected && popupRef.current?.contains(last)) return last;
      return popupRef.current;
    },
  });

  useEffect(() => {
    if (!open) {
      discardingRef.current = false;
      clearDiscard();
    }
  }, [open, clearDiscard]);

  function closeNow() {
    discardingRef.current = true;
    clearDiscard();
    onOpenChange(false);
  }

  return (
    <Dialog.Root
      open={open && active}
      onOpenChange={(next, details) => {
        if (!active) return;
        if (next) {
          discardingRef.current = false;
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
          onFocusCapture={(e) => {
            if (e.target instanceof HTMLElement && popupRef.current?.contains(e.target)) {
              lastFocusedRef.current = e.target;
            }
          }}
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
              const routeLabel = proxy ? `Via ${escapeControl(proxy.name || proxy.id || "")}` : "Direct";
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
  const deleteGroup = useDeleteEntity("upstream-groups");

  const groups = groupsQuery.data ?? [];
  const upstreams = upstreamsQuery.data ?? [];
  const proxies = proxiesQuery.data ?? [];
  const group = groups.find((g) => g.id === groupId);

  const settingsData = settingsQuery.data?.settings;
  const lookups = lookupsQuery.data ?? [];
  const encryptedRequired =
    resolverGroupOf(settingsData) === groupId ||
    settingsData?.dnssec?.group === groupId ||
    settingsData?.crosscheck?.group === groupId ||
    lookups.some((p) => p.dns_group === groupId);
  const coreRequired = encryptedRequired || lookups.some((p) => lookupGroupOf(p) === groupId);

  const users = useMemo(
    () =>
      groupUsers(groupId, profilesQuery.data ?? [], zonesQuery.data ?? [], {
        settings: settingsQuery.data?.settings,
        lookupProviders: lookupsQuery.data ?? [],
      }),
    [groupId, profilesQuery.data, zonesQuery.data, settingsQuery.data, lookupsQuery.data],
  );

  function renderBody() {
    if (groupsQuery.isPending) return <div className="tab-body"><p>Loading upstream group…</p></div>;
    if (groupsQuery.isError && !group) {
      return (
        <div className="tab-body">
          <Note severity="critical" title="Could not load upstream group">
            <p>{errorMessage(groupsQuery.error)}</p>
          </Note>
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
        <GroupHealthSection groupId={groupId} edges={edgesQuery.data ?? []} go={go} />
        <Section title="Used by">
          {users.length === 0 ? (
            <p>Not referenced by any profile, forward zone, setting, or lookup provider.</p>
          ) : (
            <FactList
              rows={users.map((u) => ({
                label: `${u.kind} · ${escapeControl(u.label)}`,
                value: escapeControl(u.effect),
              }))}
            />
          )}
        </Section>
        <div className="delete-row">
          {users.length > 0 ? (
            <Note title="Cannot delete while in use">
              <p>Update the references listed above before deleting this upstream group.</p>
            </Note>
          ) : (
            <Action
              danger
              deletesRecord
              label="Delete group"
              title="Delete this upstream group?"
              submit="Delete group"
              apply={async () => {
                await deleteGroup.mutateAsync(groupId);
                go("groups");
                notify("Upstream group deleted");
              }}
            >
              <p>{escapeControl(group.name || groupId)}</p>
            </Action>
          )}
        </div>
      </>
    );

    const settings = resolvedQuery.data ? (
      <GroupSettingsForm
        group={group}
        resolved={resolvedQuery.data}
        presets={presetsQuery.data ?? []}
        upstreams={upstreams}
        proxies={proxies}
        encryptedRequired={encryptedRequired}
        coreRequired={coreRequired}
      />
    ) : (
      <p>{resolvedQuery.error ? errorMessage(resolvedQuery.error) : "Loading upstream group settings…"}</p>
    );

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
