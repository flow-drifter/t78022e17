import { RelatedList } from "./table";
import { dnsGroups, groupSettings, validateDnsGroups } from "./dns-groups";
import { timestamp, relativeTime } from "./time";
import { EndpointHealth, Failover, ServerList } from "./upstreams";
import { validateConnection, ProxyHealth, QueueHealth } from "./connections";
import { ProviderFiles, ProviderOverview } from "./providers";
import { parseDuration } from "../src/lib/format";
import { parseCron } from "../src/lib/cron";
import { Schedule } from "./schedule";
import { hasTransport, groupServers, presetsFor, presetLabel, supportsPresets } from "./layers";
import { createElement, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { LookupOverview, VerdictRules, validateHeader, validateLookup } from "./lookup";
import { presetOperators } from "../src/test/net-model";
import { Autocomplete } from "@base-ui/react/autocomplete";
import { ChevronDown, Database, Plus, X, Settings, FlaskConical, ListFilter, KeyRound, ListOrdered } from "lucide-react";
import { icons } from "./icons";
import { MAX_TTL_S, scopeRefusal } from "../src/features/lookup-providers/policy";
import { derFingerprint, rootCertificate } from "../src/lib/pem";
import { escapeControl } from "../src/lib/text";
import { required } from "../demo/required";
import { pemProblem } from "../src/lib/pem";
import { isIpAddress } from "../src/lib/ip";
import { useDraftId, Duplicate, DeleteResource, InlineEdit, MembershipChoices, NameCard } from "./actions";
import {
  Choice,
  ClearErrorContext,
  type ChoiceOption,
  type Dependency,
  InheritedField,
  SettingInput,
  SettingLabel,
  OverrideFilter,
  editMark,
  FactList,
  GatewayLabel,
  LinkRow,
  Note,
  Panels,
  ProfileLabel,
  Section,
  SettingsGroup,
  Toggle,
  withUniqueKeys,
} from "./shared";
import { catalogPages, fieldName, newKind, ruleId, specs, yes, type Area, type Field, type Entry, type Values } from "./catalog";
import type { DetailProps } from "./inventory";

const providerName = /^[a-z0-9._-]{1,64}$/;

const fieldSections = {
  "Connection details": icons.upstreams,
  "File selection": ListFilter,
  "Authentication and routing": KeyRound,
  "Lookup scope": ListFilter,
  "Self-test": FlaskConical,
  "Verdict cache": Database,
  Advanced: Settings,
} as const;

function PresetFields({
  page,
  values,
  source,
  edited,
  select,
  children,
}: {
  page: Area;
  values: Values;
  source?: ReactNode;
  edited: boolean;
  select: (id?: string) => void;
  children: ReactNode;
}) {
  const presets = presetsFor(page, values);
  if (!source && !presets.length) return null;
  return (
    <fieldset aria-label="Inheritance" className="preset-fields">
      {source}
      {presets.length > 0 && (
        <div className={source ? "field" : "field preset-wide"}>
          <SettingLabel label="Preset" help="Use the preset’s defaults and customise individual settings as needed. Reset an override to follow the preset again." />
          <Choice
            label="Preset"
            value={String(values.preset ?? "")}
            edited={edited}
            onChange={(value) => select(value || undefined)}
            options={[{ value: "", label: "Picket defaults" }, ...presets.map((p) => ({ value: p.id, label: p.title }))]}
          />
        </div>
      )}
      {values.preset && children}
    </fieldset>
  );
}

export type KeyedRow = { id: number; text: string };
export type KeyedRowState = { nextId: number; items: KeyedRow[] };

export function createKeyedRows(rows: readonly string[]): KeyedRowState {
  return { nextId: rows.length, items: rows.map((text, id) => ({ id, text })) };
}

export function spliceKeyedRows(state: KeyedRowState, index: number, next: readonly string[]): KeyedRowState {
  let nextId = state.nextId;
  const existing = state.items[index];
  const inserted: KeyedRow[] = next.map((text, offset) =>
    offset === 0 && existing ? { id: existing.id, text } : { id: nextId++, text },
  );
  return {
    nextId,
    items: [...state.items.slice(0, index), ...inserted, ...state.items.slice(index + 1)],
  };
}

export function reconcileKeyedRows(state: KeyedRowState, rows: readonly string[]): KeyedRowState {
  if (state.items.length === rows.length && state.items.every((item, idx) => item.text === rows[idx])) {
    return state;
  }
  const available = new Map<string, number[]>();
  for (const item of state.items) {
    const queue = available.get(item.text);
    if (queue) queue.push(item.id);
    else available.set(item.text, [item.id]);
  }
  let nextId = state.nextId;
  const items = rows.map((text) => {
    const id = available.get(text)?.shift() ?? nextId++;
    return { id, text };
  });
  return { nextId, items };
}

function focusAfterRowRemoval(fieldset: HTMLFieldSetElement | null, removedIndex: number) {
  if (!fieldset) return;
  const removes = fieldset.querySelectorAll<HTMLButtonElement>(".row button.icon");
  const target = removes.length > 0
    ? removes[Math.min(removedIndex, removes.length - 1)]
    : fieldset.querySelector<HTMLButtonElement>("button.text-link");
  target?.focus();
}

function pastePatternLines(text: string, row: string, input: HTMLInputElement): string[] | null {
  if (!/[\r\n]/.test(text)) return null;
  const lines = text
    .split(/[\r\n]+/)
    .map((v) => v.trim())
    .filter(Boolean);
  if (!lines.length) return [];
  const overwrite = !row || (input.selectionStart === 0 && input.selectionEnd === row.length);
  return overwrite ? lines : [row, ...lines];
}

export function PatternRows({
  field,
  rows,
  saved,
  change,
}: {
  field: Field;
  rows: string[];
  saved?: string[];
  change: (rows: string[]) => void;
}) {
  const list = useRef<HTMLFieldSetElement>(null);
  const [keyed, setKeyed] = useState<KeyedRowState>(() => createKeyedRows(rows));
  const synced = reconcileKeyedRows(keyed, rows);
  if (synced !== keyed) setKeyed(synced);
  const label = field.key === "pattern" ? "pattern" : "exclusion";
  function replace(i: number, ...next: string[]) {
    const updated = spliceKeyedRows(synced, i, next);
    setKeyed(updated);
    change(updated.items.map((item) => item.text));
    if (!next.length) requestAnimationFrame(() => focusAfterRowRemoval(list.current, i));
  }
  function add() {
    const updated = spliceKeyedRows(synced, synced.items.length, [""]);
    setKeyed(updated);
    change(updated.items.map((item) => item.text));
    requestAnimationFrame(() => list.current?.querySelectorAll("input")[synced.items.length]?.focus());
  }
  return (
    <fieldset className="field pattern-rows" aria-label={field.label} ref={list}>
      <SettingLabel label={field.label} help={field.help} />
      {synced.items.map(({ id, text: row }, i) => (
        <div className="row" key={id}>
          <input
            aria-label={`${field.label} ${(i + 1)}`}
            {...editMark(!!saved && !saved.includes(row))}
            spellCheck={false}
            value={row}
            onChange={(e) => replace(i, e.target.value)}
            onPaste={(e) => {
              const pasted = pastePatternLines(e.clipboardData.getData("text"), row, e.currentTarget);
              if (pasted === null) return;
              e.preventDefault();
              if (pasted.length) replace(i, ...pasted);
            }}
          />
          <button type="button" className="icon" aria-label={`Remove ${label} ${(i + 1)}`} onClick={() => replace(i)}>
            <X />
          </button>
        </div>
      ))}
      <button type="button" className="text-link" onClick={add}>
        <Plus /> Add {label}
      </button>
      {field.hint && <small>{field.hint}</small>}
    </fieldset>
  );
}

function fileSummary(values: Values) {
  const count = (key: "pattern" | "omit", label: string) => {
    const n = values[key]?.filter((v) => v.trim()).length ?? 0;
    return `${n} ${label}${(n === 1 ? "" : "s")}`;
  };
  return count("pattern", "pattern") + " · " + count("omit", "exclusion");
}

type Props = { page: Area; ctx: DetailProps; item: Entry };

function defaultPortForTransport(transport: string) {
  if (transport === "DoH") return "443";
  if (transport === "DoT") return "853";
  return "53";
}

function applyPresetUpdate(page: Area, own: Values, next: Values, value?: string | string[]) {
  if (page === "upstreams" && value) {
    delete next.operator;
    if (!own.preset) {
      for (const field of ["transport", "ip", "port", "host", "path", "trust"]) {
        Reflect.deleteProperty(next, field);
      }
    }
  }
  if (page === "lookups" && value === "cloudflare-security") next.group = "cloudflare-security";
  if (page === "lookups" && value === "quad9" && own.preset === "cloudflare-security" && own.group === "cloudflare-security") {
    next.group = "quad9";
  }
  delete next.configuration;
  delete next.serviceProtocol;
  delete next.addressSlot;
  delete next.exclude;
}

function applySourceUpdate(next: Values, value?: string | string[]) {
  if (value === "GitHub") next.pattern = ["*.txt"];
  for (const field of ["preset", "url", "repo", "branch"]) Reflect.deleteProperty(next, field);
}

function applyTransportUpdate(next: Values, own: Values, baseline: Values, value?: string | string[]) {
  if (typeof value !== "string" || !value || own.preset) return;
  next.port = defaultPortForTransport(value);
  if (next.port === baseline.port) delete next.port;
  if (value === "DoH" && !next.path) next.path = "/dns-query";
}

function applyCatalogFieldUpdate(
  page: Area,
  own: Values,
  baseline: Values,
  key: string,
  value?: string | string[],
) {
  const next = { ...own };
  if (value === undefined) Reflect.deleteProperty(next, key);
  else next[key] = value;
  if (key === "trigger" && value === undefined) {
    delete next.cron;
    delete next.queue;
  } else if (key === "kind") {
    delete next.value;
  } else if (key === "module" && value !== "dns") {
    delete next.preset;
  } else if (key === "source") {
    applySourceUpdate(next, value);
  } else if (key === "serviceProtocol" || key === "configuration") {
    delete next.exclude;
  } else if (key === "preset") {
    applyPresetUpdate(page, own, next, value);
  } else if (key === "transport") {
    applyTransportUpdate(next, own, baseline, value);
  }
  return next;
}

function resolvePinFingerprint(
  value: string | string[] | undefined,
  set: (updater: (current: Values) => Values) => void,
) {
  if (typeof value !== "string" || !value.includes("-----BEGIN") || pemProblem(value, false)) return;
  const certificate = rootCertificate(value);
  if (!("der" in certificate) || certificate.der[0] !== 0x30) return;
  void derFingerprint(certificate.der).then((hash) => {
    if (hash) set((current) => (current.pin === value ? { ...current, pin: hash.slice("SHA256:".length) } : current));
  });
}

function validateHttpJsonLookup(draft: Values) {
  const template = String(draft.url).trim();
  const url = URL.parse(template);
  if (
    !url ||
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    !/^https:\/\/[^/?#{}]+[/?][^#]*\{domain\}/.test(template)
  ) {
    throw Error("Enter an HTTPS URL with {domain} in the path or query.");
  }
  const verdictPath = String(draft.path ?? "").trim();
  if (!verdictPath.startsWith("$")) throw Error("Start the verdict path with $.");
  if (![draft.block, draft.clean].some((v) => String(v ?? "").trim())) throw Error("Enter a Block if or Clean if condition.");
}

function validateFieldFormat(field: Field, value: unknown, data: DetailProps["data"]) {
  if (field.key === "operator" && !providerName.test(String(value).trim().toLowerCase())) {
    throw Error("Use 1 to 64 letters, digits, dots, underscores or hyphens for DNS provider.");
  }
  if (field.key === "blockTTL" || field.key === "cleanTTL") {
    const seconds = parseDuration(String(value));
    if (seconds === null || !Number.isInteger(seconds) || seconds > MAX_TTL_S) {
      throw Error(field.label + " must be a whole number of seconds from 0s to 30d, e.g. 6h.");
    }
  }
  if ((field.key === "schedule" || field.key === "cron") && !parseCron(String(value))) {
    throw Error("Enter a valid five-field UTC schedule.");
  }
  if (field.ref && value && ![value].flat().every((k) => data[required(field.ref, "reference")].some((r) => r.id === k))) {
    throw Error("Select an existing " + field.label + ".");
  }
}

function validatePatternField(field: Field, value: Values[string] | undefined, values: Values) {
  const rows = Array.isArray(value) ? value.map((v) => v.trim()).filter(Boolean) : [];
  if (!field.optional && !rows.length) throw Error("Add at least one file pattern.");
  values[field.key] = [...new Set(rows)];
}

function isMissingRequiredValue(field: Field, value: Values[string] | undefined) {
  if (field.type === "toggle" || field.optional) return false;
  if (Array.isArray(value)) return !value.length;
  return !value || !value.trim();
}

function validateCatalogFieldValue(params: {
  field: Field;
  draft: Values;
  own: Values;
  values: Values;
  includedCount: number;
  data: DetailProps["data"];
}) {
  const { field, draft, own, values, includedCount, data } = params;
  if (field.when && !field.when(draft)) {
    Reflect.deleteProperty(values, field.key);
    return;
  }
  const value = draft[field.key];
  if (field.type === "patterns") {
    validatePatternField(field, value, values);
    return;
  }
  if (field.key === "members" && includedCount && !value?.length) return;
  if (isMissingRequiredValue(field, value)) throw Error("Enter a value for " + field.label + ".");
  validateFieldFormat(field, value, data);
  if (typeof value === "string" && Object.hasOwn(own, field.key)) {
    if (field.key === "branch" && !value.trim()) delete values.branch;
    else values[field.key] = value.trim();
  }
}

function validateProviderSave(values: Values, draft: Values) {
  validateHeader(values);
  if (draft.source === "HTTP") {
    const url = URL.parse(String(draft.url));
    if (!url || url.protocol !== "https:" || url.username || url.password) {
      throw Error("Enter an HTTPS download URL without credentials.");
    }
    return;
  }
  if (!/^[^/\s]+\/[^/\s]+$/.test(String(draft.repo))) {
    throw Error("Enter a GitHub repository as owner/repository.");
  }
}

function validateConsoleSecretSave(values: Values) {
  const url = URL.parse(String(values.url));
  if (!url || url.protocol !== "https:" || url.href !== url.origin + "/") {
    throw Error("Use https://host with an optional port and no path or credentials.");
  }
  values.url = url.origin;
  if (!values.pin) return;
  values.pin = String(values.pin)
    .replace(/^sha-?256[:=]\s*/i, "")
    .replaceAll(":", "")
    .toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(values.pin)) {
    throw Error("Paste one PEM certificate or a SHA-256 fingerprint with 64 hexadecimal digits.");
  }
}

function validateDnsRoutingSave(params: {
  page: Area;
  id: string;
  name: string;
  draft: Values;
  data: DetailProps["data"];
  dependency?: Dependency;
}) {
  const { page, id, name, draft, data, dependency } = params;
  if (page !== "groups" && page !== "upstreams" && page !== "zones" && page !== "proxies") return;
  const proposed = { ...data, [page]: [...data[page].filter((row) => row.id !== id), { id, name, values: draft }] };
  const routes = page === "groups"
    ? { ...proposed, upstreams: [...data.upstreams.filter((u) => u.owner !== id), ...groupServers(id, draft)] }
    : proposed;
  validateDnsGroups(routes, data.settings.settings);
  if (dependency?.lookup && !dnsGroups(routes).lookup.some((g) => g.id === id)) {
    throw Error("Choose a group reachable from Core with up to eight upstreams.");
  }
  if (dependency?.encrypted) {
    const reason = dnsGroups(routes).unavailable(id, dependency.independent);
    if (reason) throw Error(reason + ". Choose an encrypted group reachable from Core.");
  }
}

function buildCatalogFields(params: {
  page: Area;
  draft: Values;
  own: Values;
  membersCount: number;
  hasItem: boolean;
  isConsole: boolean;
}) {
  const { page, draft, own, membersCount, hasItem, isConsole } = params;
  const definitions = specs[page].fields
    .map((f) => (isConsole && f.type === "secret" ? { ...f, label: "API key" } : f))
    .map((f) => (hasItem && f.type === "secret" ? { ...f, optional: true, hint: "Leave blank to keep the current version." } : f));
  const fields = definitions
    .filter((f) => !f.when || f.when(draft))
    .map((f): Field => {
      if (page === "groups" && (f.key === "proxy" || f.key === "optimistic" || (f.key === "members" && membersCount))) {
        return { ...f, section: "Advanced" };
      }
      if (page === "upstreams" && own.preset) return { ...f, section: "Connection details" };
      return f;
    });
  return { definitions, fields };
}

function computeScopedBundles(page: Area, id: string, data: DetailProps["data"]) {
  if (page !== "lookups") return [];
  return data.bundles
    .filter(
      (b) =>
        !scopeRefusal(b) &&
        !data.profiles.some(
          (p) =>
            p.trial_bundles?.includes(b.id) &&
            p.lookup_providers?.some((a) => a.provider === id && a.timing === "before_answer"),
        ),
    )
    .sort((a, b) => Number(b.purpose === "lookup_scope") - Number(a.purpose === "lookup_scope"));
}

function OperatorFieldControl({
  f,
  fieldId,
  value,
  edited,
  data,
  change,
}: {
  f: Field;
  fieldId: string;
  value: string;
  edited: boolean;
  data: DetailProps["data"];
  change: (v: string) => void;
}) {
  // Provider names belong to the upstreams using them. Only presets survive their last use.
  const names = new Set(presetOperators);
  for (const { values } of data.upstreams) {
    const provider = String(values.operator ?? "").trim();
    if (provider) names.add(provider);
  }
  const options = [...names].sort((a, b) => a.localeCompare(b));
  const typed = value.trim();
  const newName = providerName.test(typed) && !names.has(typed) ? typed : undefined;
  if (newName) options.push(newName);
  return (
    <div key={f.key} className="field">
      <SettingLabel label={f.label} help={f.help} htmlFor={fieldId + f.key} />
      <Autocomplete.Root items={options} value={value} onValueChange={(name) => change(name.toLowerCase())} openOnInputClick>
        <Autocomplete.InputGroup className="provider-input">
          <Autocomplete.Input id={fieldId + f.key} aria-required="true" aria-label={f.label} aria-description={f.hint}
            placeholder={f.placeholder} autoCapitalize="none" autoComplete="off" spellCheck={false} {...editMark(edited)} />
          <Autocomplete.Trigger className="icon" aria-label="Show DNS providers"><ChevronDown size={14} /></Autocomplete.Trigger>
        </Autocomplete.InputGroup>
        <Autocomplete.Portal>
          <Autocomplete.Positioner className="floating" sideOffset={6} align="start" collisionPadding={8}>
            <Autocomplete.Popup className="popup choices provider-options">
              <Autocomplete.List>
                {(provider: string) => (
                  <Autocomplete.Item className="option" key={provider} value={provider}>
                    {provider === newName ? <span className="blue">+ Use “{provider}” as a new name</span> : provider}
                  </Autocomplete.Item>
                )}
              </Autocomplete.List>
            </Autocomplete.Popup>
          </Autocomplete.Positioner>
        </Autocomplete.Portal>
      </Autocomplete.Root>
      <small aria-hidden="true">{f.hint}</small>
    </div>
  );
}

function referenceFieldRows(params: {
  f: Field;
  scopedBundles: DetailProps["data"]["bundles"];
  data: DetailProps["data"];
  coreProxy: boolean;
  lookupGroups?: ReturnType<typeof dnsGroups>;
}) {
  const { f, scopedBundles, data, coreProxy, lookupGroups } = params;
  if (f.type === "bundles") return scopedBundles;
  if (!f.ref) return (f.options ?? []).map((id) => ({ id, name: id }));
  return data[f.ref].filter(
    (r) =>
      !r.owner &&
      !(f.ref === "proxies" && coreProxy && r.values.core !== "Yes") &&
      !(f.ref === "secrets" && r.values.kind === "UniFi") &&
      (f.key !== "group" || !lookupGroups || lookupGroups.lookup.includes(r)),
  );
}

const CREATABLE_REFS = new Set(["groups", "proxies", "stores", "secrets", "queues"]);

function buildDependencyCreate(
  f: Field,
  page: Area,
  coreProxy: boolean,
  open: DetailProps["createDependency"],
) {
  const target = f.ref;
  if (!target || !CREATABLE_REFS.has(target)) return undefined;
  return {
    page: target as "groups" | "proxies" | "stores" | "secrets" | "queues",
    open,
    encrypted: f.key === "dnsGroup",
    lookup: page === "lookups" && f.key === "group",
    coreRequired: target === "proxies" && coreProxy,
  };
}

function ReferenceFieldControl({
  f,
  page,
  showLabel,
  value,
  draft,
  edited,
  dirty,
  extraServers,
  coreProxy,
  scopedBundles,
  lookupGroups,
  ctx,
  change,
}: {
  f: Field;
  page: Area;
  showLabel: boolean;
  value: string;
  draft: Values;
  edited: boolean;
  dirty: boolean;
  extraServers: boolean;
  coreProxy: boolean;
  scopedBundles: DetailProps["data"]["bundles"];
  lookupGroups?: ReturnType<typeof dnsGroups>;
  ctx: DetailProps;
  change: (v: string | string[]) => void;
}) {
  const { data, go } = ctx;
  const ref = f.type === "bundles" ? "bundles" : f.ref;
  const create = buildDependencyCreate(f, page, coreProxy, ctx.createDependency);
  const rows = referenceFieldRows({ f, scopedBundles, data, coreProxy, lookupGroups });
  const options: ChoiceOption[] = rows.map((r) => ({ value: r.id, label: r.name }));
  if (f.optional) options.unshift({ value: "", label: f.empty ?? (f.ref === "stores" ? "Mozilla roots" : "None") });
  const emptySummary = draft[f.key]?.length ? undefined : f.empty;
  const openRecord = !dirty && ref ? (key: string) => go.link(ref, key) : undefined;
  const unavailable = f.key === "dnsGroup" ? lookupGroups?.unavailable : undefined;
  const inherited = f.optional ? undefined : (f.empty ?? "Choose…");
  let picker: ReactNode;
  if (f.many) {
    picker = (
      <MembershipChoices
        title={f.label}
        ordered={f.key === "servers"}
        showAll={!!f.options}
        options={rows}
        selected={(draft[f.key] as string[] | undefined) ?? []}
        select={change}
        edited={edited}
        summary={emptySummary}
        openRecord={openRecord}
      />
    );
  } else if (options.length || create) {
    picker = (
      <Choice
        create={create}
        unavailable={unavailable}
        label={f.label}
        value={value}
        options={options}
        onChange={change}
        edited={edited}
        inherited={inherited}
      />
    );
  } else {
    picker = <Note>Create a record in {catalogPages[required(f.ref, "reference")]} first.</Note>;
  }
  return (
    <div key={f.key} className="field">
      {showLabel && <SettingLabel label={f.label} help={f.help} />}
      {picker}
      {extraServers && value && <small>These servers can also receive queries sent to this group.</small>}
    </div>
  );
}

function TextFieldControl({
  f,
  fieldId,
  showLabel,
  value,
  edited,
  change,
}: {
  f: Field;
  fieldId: string;
  showLabel: boolean;
  value: string;
  edited: boolean;
  change: (v: string) => void;
}) {
  const inputType = f.type === "secret" ? "password" : (f.type ?? "text");
  const autoComplete = f.type === "secret" ? "new-password" : "off";
  return (
    <div key={f.key} className={f.key === "configuration" ? "field preset-wide" : "field"}>
      {showLabel && <SettingLabel label={f.label} help={f.help} htmlFor={fieldId + f.key} />}
      {f.type === "textarea" ? (
        <textarea
          id={fieldId + f.key}
          {...editMark(edited)}
          value={value}
          aria-label={f.label}
          placeholder={f.placeholder}
          spellCheck={false}
          onChange={(e) => change(e.target.value)}
        />
      ) : (
        <SettingInput
          id={fieldId + f.key}
          aria-label={f.label}
          aria-description={f.hint}
          {...editMark(edited)}
          type={inputType}
          placeholder={f.placeholder}
          autoComplete={autoComplete}
          min={f.min}
          max={f.max}
          required={!f.optional}
          value={value}
          onChange={(e) => change(e.target.value)}
        />
      )}
      {f.key === "pin" && <small aria-hidden="true">Verify the fingerprint before saving.</small>}
      {f.hint && <small aria-hidden="true">{f.hint}</small>}
    </div>
  );
}

function SourceToggleField({
  f,
  isConsole,
  draft,
  initial,
  update,
  children,
}: {
  f: Field;
  isConsole: boolean;
  draft: Values;
  initial: Values;
  update: (key: string, value?: string | string[]) => void;
  children: ReactNode;
}) {
  const clearError = useContext(ClearErrorContext);
  const key = isConsole ? "trust" : "accessSecret";
  const stored = f.key === key;
  const title = isConsole ? "Console certificate" : f.label;
  return (
    <div className="field">
      <div className="source-heading">
        <SettingLabel label={title} help={isConsole
          ? "PEM pins this specific console certificate. CA uses a trust store to verify the certificate and the name or IP address in the console URL."
          : "Text saves the identifier here. Secret uses the value of a saved credential."} />
        <fieldset className="segments" aria-label={isConsole ? "Certificate verification" : title + " source"}>
          <button
            type="button"
            aria-pressed={!stored}
            onClick={() => {
              if (stored) {
                clearError?.();
              }
              update(key);
            }}
          >
            {isConsole ? "PEM" : "Text"}
          </button>
          <button
            type="button"
            aria-pressed={stored}
            onClick={() => {
              if (!stored) {
                clearError?.();
              }
              update(key, draft[key] ?? initial[key] ?? "");
            }}
          >
            {isConsole ? "CA" : "Secret"}
          </button>
        </fieldset>
      </div>
      {children}
    </div>
  );
}

function formatInheritedBaseline(f: Field, inherited: Values[string] | undefined, data: DetailProps["data"]) {
  if (Array.isArray(inherited)) {
    const names = inherited.map((k) => (f.type === "bundles" ? (data.bundles.find((b) => b.id === k)?.name ?? k) : k));
    return names.join(", ") || (f.empty ?? "None");
  }
  if (inherited) return inherited;
  if (f.empty) return f.empty;
  return f.key === "trust" ? "Mozilla roots" : "Not set";
}

function sectionSummary(page: Area, title: keyof typeof fieldSections, draft: Values) {
  if (title === "Advanced" && page === "lookups") return "Timeouts and failures";
  if (title === "File selection") return fileSummary(draft);
  if (title === "Connection details") return String(draft.ip ?? "");
  if (page === "proxies" && title === "Authentication and routing") {
    if (draft.protocol === "mTLS tunnel") return "mTLS";
    if (draft.secret) return "Password";
    return draft.protocol === "HTTPS" ? "TLS" : "None";
  }
  if (title === "Authentication and routing" && draft.secret) return "Credential";
  return undefined;
}

function PresetOptionsSection({
  page,
  own,
  item,
  problem,
  sourceField,
  different,
  update,
  renderControl,
}: {
  page: Area;
  own: Values;
  item?: Entry;
  problem?: string;
  sourceField?: Field;
  different: (key: string) => boolean;
  update: (key: string, value?: string | string[]) => void;
  renderControl: (f: Field) => ReactNode;
}) {
  return (
    <PresetFields
      page={page}
      values={own}
      source={page === "providers" && sourceField && renderControl(sourceField)}
      edited={!!item && different("preset")}
      select={(value) => update("preset", value)}
    >
      {(page === "upstreams" || page === "groups") && (
        <>
          {own.preset === "nextdns" && renderControl({ key: "configuration", label: "NextDNS configuration ID" })}
          {hasTransport(page, own.preset) && (
            <div className={page === "groups" ? "field preset-wide" : "field"}>
              <SettingLabel label="Preset transport" help="Choose how to connect to this preset’s DNS servers. DoT uses DNS over TLS and DoH uses DNS over HTTPS." />
              <Choice
                label="Preset transport"
                options={[
                  { value: "dot", label: "DoT" },
                  { value: "doh", label: "DoH" },
                ]}
                edited={!!item && different("serviceProtocol")}
                value={String(own.serviceProtocol ?? "dot")}
                onChange={(v) => update("serviceProtocol", v === "dot" ? undefined : v)}
              />
            </div>
          )}
          {page === "upstreams" && (
            <div className="field">
              <SettingLabel label="Address slot" help="Select one of the preset’s IP addresses for this server. The upstream group determines failover order." />
              <Choice
                label="Address slot"
                options={[
                  { value: "v4a", label: "Primary IPv4" },
                  { value: "v4b", label: "Secondary IPv4" },
                  { value: "v6a", label: "Primary IPv6" },
                  { value: "v6b", label: "Secondary IPv6" },
                ]}
                edited={!!item && different("addressSlot")}
                value={String(own.addressSlot ?? "v4a")}
                onChange={(v) => update("addressSlot", v === "v4a" ? undefined : v)}
              />
            </div>
          )}
          {problem && <Note severity="warning">{problem}</Note>}
        </>
      )}
    </PresetFields>
  );
}

function FieldSectionGroup({
  page,
  title,
  group,
  draft,
  filtered,
  renderField,
}: {
  page: Area;
  title: keyof typeof fieldSections;
  group: Field[];
  draft: Values;
  filtered: boolean;
  renderField: (f: Field) => ReactNode;
}) {
  if (!group.length) return null;
  return (
    <SettingsGroup
      title={title}
      icon={fieldSections[title]}
      open={filtered}
      summary={sectionSummary(page, title, draft)}
    >
      {title === "Verdict cache" && <p>Use hours or days, e.g. 6h or 1d. Maximum 30d.</p>}
      {group.map(renderField)}
      {title === "File selection" && <p>Patterns select future files. Use Files to remove existing feeds.</p>}
      {title === "Lookup scope" && (
        <p>Skipped names are never sent to this provider, even if they also match an included bundle.</p>
      )}
      {title === "Authentication and routing" && !!draft.proxy && <p>The proxy resolves the service hostname.</p>}
      {title === "Self-test" && !draft.test && <p>Enter a name to enable scheduled tests and Test now.</p>}
    </SettingsGroup>
  );
}

function validateCatalogPageSave(params: {
  page: Area;
  id: string;
  name: string;
  problem?: string;
  draft: Values;
  own: Values;
  baseline: Values;
  definitions: Field[];
  includedCount: number;
  isConsole: boolean;
  customRules: Entry["rules"];
  presetRules: NonNullable<Entry["rules"]>;
  data: DetailProps["data"];
  dependency?: Dependency;
}) {
  const { page, id, name, problem, draft, own, baseline, definitions, includedCount, isConsole, customRules, presetRules, data, dependency } = params;
  if (problem) throw Error(problem);
  if (page === "upstreams" && !isIpAddress(String(draft.ip))) throw Error("Enter an IPv4 or IPv6 address.");
  if (page === "zones" && data.zones.some((z) => z.id !== id && z.values.zone === draft.zone)) {
    throw Error("That domain already has a forward zone.");
  }
  if (page === "lookups" && draft.module === "http_json") validateHttpJsonLookup(draft);
  const values = { ...own };
  for (const field of definitions) {
    validateCatalogFieldValue({ field, draft, own, values, includedCount, data });
  }
  if (page === "upstreams" && typeof values.operator === "string") {
    values.operator = values.operator.toLowerCase();
  }
  if (page === "providers") validateProviderSave(values, draft);
  if (page === "lookups") validateLookup(data, { ...baseline, ...values }, customRules ?? presetRules);
  if (isConsole) validateConsoleSecretSave(values);
  if (dependency?.coreRequired && draft.core !== "Yes") throw Error("This proxy must be reachable from Core.");
  validateDnsRoutingSave({ page, id, name, draft, data, dependency });
  validateConnection(page, id, values, data);
  delete values.value;
  return values;
}

function CatalogConfigurationSection({
  page,
  own,
  draft,
  item,
  dependency,
  problem,
  layeredPage,
  filtered,
  configuration,
  fields,
  members,
  included,
  excludedServers,
  showServers,
  linked,
  isConsole,
  different,
  update,
  renderControl,
  renderField,
}: {
  page: Area;
  own: Values;
  draft: Values;
  item?: Entry;
  dependency?: Dependency;
  problem?: string;
  layeredPage: boolean;
  filtered: boolean;
  configuration: Field[];
  fields: Field[];
  members: ReturnType<DetailProps["demo"]["layer"]>["members"];
  included: string[];
  excludedServers: boolean;
  showServers: boolean;
  linked?: DetailProps["data"]["edges"][number];
  isConsole: boolean;
  different: (key: string) => boolean;
  update: (key: string, value?: string | string[]) => void;
  renderControl: (f: Field) => ReactNode;
  renderField: (f: Field) => ReactNode;
}) {
  if (filtered && !configuration.length && !showServers) return null;
  const consoleChanged = Boolean(String(draft.value ?? "").trim() || ["url", "pin", "trust"].some(different));
  return (
    <Section title="Configuration" icon={Settings}>
      {!filtered && !layeredPage && <p>{specs[page].description}</p>}
      {layeredPage && !filtered && (
        <PresetOptionsSection
          page={page}
          own={own}
          item={item}
          problem={problem}
          sourceField={fields.find((f) => f.key === "source")}
          different={different}
          update={update}
          renderControl={renderControl}
        />
      )}
      {!!members.length && (!filtered || showServers) && (
        <InheritedField
          label="Preset servers"
          help="Choose which of the preset’s servers this group can use. Excluding a server only affects this group."
          source={"Preset · " + presetLabel(page, own)}
          baseline={`All ${members.length} servers`}
          reset={excludedServers ? () => update("exclude") : undefined}
        >
          <MembershipChoices
            title="Preset servers"
            summary={`${included.length} of ${members.length} included`}
            options={members.map(({ slot, upstream }) => ({ id: slot, name: upstream.name }))}
            selected={included}
            edited={!!item && different("exclude")}
            select={(picked) => {
              const excluded = members.filter((m) => !picked.includes(m.slot)).map((m) => m.slot);
              update("exclude", excluded.length ? excluded : undefined);
            }}
          />
        </InheritedField>
      )}
      {configuration.map(renderField)}
      {linked && consoleChanged && (
        <Note severity="warning">
          Changing the console, key or certificate trust pauses assignments and network policies on {linked.name}. Confirm
          them in Networks after the next read.
        </Note>
      )}
      {isConsole && !linked && !dependency && <p>Select this secret in the gateway’s settings under UniFi Devices.</p>}
    </Section>
  );
}

function computeCatalogDirty(params: {
  item?: Entry;
  name: string;
  isConsole: boolean;
  isDns: boolean;
  customRules: Entry["rules"];
  fields: Field[];
  different: (key: string) => boolean;
}) {
  const { item, name, isConsole, isDns, customRules, fields, different } = params;
  if (!item) return true;
  if (name !== item.name) return true;
  if (isConsole && different("trust")) return true;
  if (isDns && JSON.stringify(customRules) !== JSON.stringify(item.rules)) return true;
  return [...fields.map((f) => f.key), "preset", "configuration", "serviceProtocol", "addressSlot", "exclude"].some(different);
}

function CatalogNameSection({
  page,
  kind,
  filtered,
  item,
  name,
  setName,
  fields,
  renderControl,
}: {
  page: Area;
  kind?: string;
  filtered: boolean;
  item?: Entry;
  name: string;
  setName: (v: string) => void;
  fields: Field[];
  renderControl: (f: Field) => ReactNode;
}) {
  if (!kind) return null;
  if (filtered && (!item || name === item.name)) return null;
  return (
    <NameCard name={name} saved={item?.name} set={setName}>
      {page === "lookups" &&
        (item ? (
          <div className="meta-row">
            <span>Module</span>
            <code>{item.values.module}</code>
          </div>
        ) : (
          renderControl(required(fields.find((f) => f.key === "module"), "module field"))
        ))}
    </NameCard>
  );
}

function computeCatalogViewState(params: {
  page: Area;
  id: string;
  name: string;
  item?: Entry;
  copy?: Entry;
  dependency?: Dependency;
  own: Values;
  initial: Values;
  draft: Values;
  sources: Record<string, string | undefined>;
  members: ReturnType<DetailProps["demo"]["layer"]>["members"];
  customRules: Entry["rules"];
  initialRules: Entry["rules"];
  overridesOnly: boolean;
  data: DetailProps["data"];
}) {
  const { page, id, name, item, copy, dependency, own, initial, draft, sources, members, customRules, initialRules, overridesOnly, data } = params;
  const isDns = page === "lookups" && draft.module === "dns";
  const isConsole = page === "secrets" && draft.kind === "UniFi";
  const { definitions, fields } = buildCatalogFields({ page, draft, own, membersCount: members.length, hasItem: !!item, isConsole });
  const different = (key: string) => JSON.stringify(initial[key]) !== JSON.stringify(own[key]);
  const dirty = computeCatalogDirty({ item, name, isConsole, isDns, customRules, fields, different });
  const overrides = fields.filter((f) => sources[f.key] && Object.hasOwn(own, f.key));
  const excludedServers = !!members.length && !!own.exclude?.length;
  const overrideCount = overrides.length + Number(excludedServers) + Number(isDns && !!customRules);
  const shown = fields.filter(
    (f) => !((item || dependency) && page === "secrets" && f.key === "kind") && f.key !== "source" && f.key !== "module" && f.key !== "cron",
  );
  const filteredFields = shown.filter((f) => overrides.includes(f) || (sources[f.key] && different(f.key)) || (f.key === "queue" && own.trigger));
  const showServers = excludedServers || (!!members.length && different("exclude"));
  const showRules = isDns && !!(customRules || initialRules);
  const layeredPage = supportsPresets(page);
  const showOverrides = layeredPage && !!(item || copy);
  const filtered = showOverrides && overridesOnly;
  const visible = filtered ? filteredFields : shown;
  const initialNewName = copy ? copy.name + " copy" : "";
  const unsaved = item
    ? dirty
    : name !== initialNewName || JSON.stringify(own) !== JSON.stringify(initial) || JSON.stringify(customRules) !== JSON.stringify(initialRules);
  return {
    isDns,
    isConsole,
    definitions,
    fields,
    different,
    dirty,
    excludedServers,
    overrideCount,
    filteredFields,
    showServers,
    showRules,
    layeredPage,
    showOverrides,
    filtered,
    visible,
    configuration: visible.filter((f) => !f.section),
    included: members.filter((m) => !m.left_out).map((m) => m.slot),
    linked: isConsole && item ? data.edges.find((e) => e.connection?.controller.api_key_secret === id) : undefined,
    unsaved,
    canDelete: Boolean(item && newKind(page) && !filtered && !(page === "groups" && ["cloudflare", "cloudflare-security"].includes(item.id))),
  };
}

export function CatalogEditor({
  page,
  ctx,
  item,
  cancelNew,
  dependency,
  onDirty,
}: Omit<Props, "item"> & { item?: Entry; dependency?: Dependency; cancelNew?: () => void; onDirty?: (dirty: boolean) => void }) {
  const { data, demo, changed, go } = ctx;
  const kind = newKind(page);

  const fieldId = useId();
  const [name, setName] = ctx.nameDraft;
  const id = useDraftId(item?.id);
  // Only copy explicit settings. Resolved fields must still follow the preset.
  const copy = ctx.copyFrom && "intent" in ctx.copyFrom ? ctx.copyFrom : undefined;
  const initial = item?.intent ?? item?.values ?? copy?.intent ?? (dependency?.unifi ? { kind: "UniFi" } : specs[page].defaults);
  const [own, set] = useState<Values>(initial);
  const [initialRules] = useState(() => item?.rules ?? copy?.rules?.map((rule) => ({ ...rule, id: ruleId() })));
  const [customRules, setRules] = useState(initialRules);
  const { baseline, sources, problem, members, rules: presetRules } = demo.layer(page, own, id);
  const draft = { ...baseline, ...own };
  const view = computeCatalogViewState({
    page, id, name, item, copy, dependency, own, initial, draft, sources, members, customRules, initialRules,
    overridesOnly: ctx.overridesOnly, data,
  });
  const {
    isDns, isConsole, definitions, fields, different, dirty, excludedServers, overrideCount,
    filteredFields, showServers, showRules, layeredPage, showOverrides, filtered, visible,
    configuration, included, linked, unsaved, canDelete,
  } = view;
  const lookupGroups = page === "lookups" ? dnsGroups(data) : undefined;
  const coreProxy = page === "queues" || page === "providers" || page === "lookups";
  const dependencies = item && kind ? demo.dependencies(page, id) : [];
  useEffect(() => onDirty?.(dirty), [dirty, onDirty]);
  const scopedBundles = computeScopedBundles(page, id, data);
  function update(key: string, value?: string | string[]) {
    if (key === "pin") resolvePinFingerprint(value, set);
    set(applyCatalogFieldUpdate(page, own, baseline, key, value));
  }
  function save() {
    const values = validateCatalogPageSave({
      page, id, name, problem, draft, own, baseline, definitions,
      includedCount: included.length, isConsole, customRules, presetRules, data, dependency,
    });
    const title = name.trim();
    demo.saveEntry(
      page,
      { id, name: title, values, rules: isDns ? customRules : undefined },
      !item,
      !!String(draft.value ?? "").trim(),
    );
    set(values);
    setName(title);
    changed(item ? "Changes saved" : "Created " + title);
    if (dependency) dependency.select(id);
    else if (!item) go(page, id);
  }
  function control(f: Field, showLabel = !sources[f.key]) {
    const extraServers = f.key === "members" && members.length > 0;
    const field = extraServers ? { ...f, label: "Servers outside the preset", empty: "None" } : f;
    const value = String(draft[field.key] ?? "");
    const change = (v: string | string[]) => update(field.key, v);
    const edited = !!item && different(field.key);
    if (field.key === "operator") {
      return <OperatorFieldControl key={field.key} f={field} fieldId={fieldId} value={value} edited={edited} data={data} change={change} />;
    }
    if (field.key === "reachableEdges") {
      return (
        <div key={field.key} className="field">
          {field.label}
          <MembershipChoices
            title={field.label}
            options={data.edges.map((e) => ({ id: e.id, name: e.name, label: <GatewayLabel data={data} edge={e.id} /> }))}
            selected={(draft.reachableEdges as string[] | undefined) ?? []}
            select={change}
            edited={edited}
          />
        </div>
      );
    }
    if (field.key === "pattern" || field.key === "omit") {
      return <PatternRows key={field.key} field={field} rows={draft[field.key] ?? []} saved={item && (initial[field.key] ?? [])} change={change} />;
    }
    if (field.key === "schedule" || field.key === "trigger") {
      const feed = field.key === "trigger";
      return (
        <Schedule
          key={field.key}
          label={field.label}
          value={feed ? String(draft.cron ?? "") : value}
          trigger={feed ? value : undefined}
          edited={edited || (feed && !!item && different("cron"))}
          onChange={(cron, trigger) => {
            if (!feed) change(cron);
            else if (trigger === "Cron") set({ ...own, trigger, cron });
            else change(trigger);
          }}
        />
      );
    }
    if (field.type === "toggle") {
      return (
        <Toggle
          inline={!showLabel}
          help={field.help}
          key={field.key}
          label={field.label}
          value={value === "Yes"}
          onChange={(v) => change(yes(v))}
          edited={edited}
        />
      );
    }
    if (field.ref || field.options || field.type === "bundles") {
      return (
        <ReferenceFieldControl
          key={field.key}
          f={field}
          page={page}
          showLabel={showLabel}
          value={value}
          draft={draft}
          edited={edited}
          dirty={dirty}
          extraServers={extraServers}
          coreProxy={coreProxy}
          scopedBundles={scopedBundles}
          lookupGroups={lookupGroups}
          ctx={ctx}
          change={change}
        />
      );
    }
    return <TextFieldControl key={field.key} f={field} fieldId={fieldId} showLabel={showLabel} value={value} edited={edited} change={change} />;
  }
  function renderField(f: Field) {
    if (f.key === "access" || f.key === "accessSecret" || (isConsole && (f.key === "trust" || f.key === "pin"))) {
      return (
        <SourceToggleField key={isConsole ? "trust" : "accessSecret"} f={f} isConsole={isConsole} draft={draft} initial={initial} update={update}>
          {control(f, false)}
        </SourceToggleField>
      );
    }
    const source = sources[f.key];
    if (!source) return control(f);
    return (
      <InheritedField
        key={f.key}
        label={f.label}
        help={f.help}
        source={source}
        baseline={formatInheritedBaseline(f, baseline[f.key], data)}
        inline={f.type === "toggle"}
        reset={Object.hasOwn(own, f.key) ? () => update(f.key) : undefined}
      >
        {control(f)}
      </InheritedField>
    );
  }
  return (
    <>
      <InlineEdit
        dirty={dirty}
        unsaved={unsaved}
        cancel={
          cancelNew ??
          (() => {
            set(initial);
            setRules(item?.rules);
            setName(item?.name ?? "");
          })
        }
        apply={save}
        submit={item ? "Apply Changes" : "Create " + (kind ?? "record")}
      >
        {showOverrides && <OverrideFilter title={catalogPages[page]} count={overrideCount} pending={!!filteredFields.length || showServers || showRules} ctx={ctx} />}
        <CatalogNameSection page={page} kind={kind} filtered={filtered} item={item} name={name} setName={setName} fields={fields} renderControl={(f) => control(f)} />
        <CatalogConfigurationSection
          page={page}
          own={own}
          draft={draft}
          item={item}
          dependency={dependency}
          problem={problem}
          layeredPage={layeredPage}
          filtered={filtered}
          configuration={configuration}
          fields={fields}
          members={members}
          included={included}
          excludedServers={excludedServers}
          showServers={showServers}
          linked={linked}
          isConsole={isConsole}
          different={different}
          update={update}
          renderControl={(f) => control(f)}
          renderField={renderField}
        />
        {!filtered && page === "groups" && <Failover values={draft} upstreams={data.upstreams}
          preset={members.filter((m) => !m.left_out).map((m) => m.upstream.name)} change={(ids) => update("members", ids)} />}
        {isDns && (!filtered || showRules) && (
          <SettingsGroup title={`Verdict rules (${(customRules ?? presetRules).length})`} icon={ListOrdered} open={filtered}>
            <InheritedField
              label="Order and conditions"
              source={sources.rules}
              baseline={`${presetRules.length} rules`}
              reset={customRules ? () => setRules(undefined) : undefined}
            >
              <VerdictRules key={String(draft.preset)} rules={customRules ?? presetRules} change={setRules} />
            </InheritedField>
          </SettingsGroup>
        )}
        {(Object.keys(fieldSections) as (keyof typeof fieldSections)[]).map((title) => (
          <FieldSectionGroup
            key={title}
            page={page}
            title={title}
            group={visible.filter((f) => f.section === title)}
            draft={draft}
            filtered={filtered}
            renderField={renderField}
          />
        ))}
        {item && supportsPresets(page) && !filtered && <Duplicate page={page} dirty={dirty} link={ctx.duplicate(id)} />}
      </InlineEdit>
      {canDelete && item && (
        <DeleteResource
          page={page}
          item={item}
          ctx={ctx}
          reason={dependencies.length ? "In use by " + dependencies.join(", ") + ". Remove those references first." : undefined}
        />
      )}
    </>
  );
}

function linkedProfilesForCatalog(page: Area, itemId: string, profiles: DetailProps["data"]["profiles"]) {
  if (page === "groups") return profiles.filter((p) => p.upstream_group === itemId);
  if (page === "zones") return profiles.filter((p) => p.forward_zones?.includes(itemId));
  if (page === "lookups") return profiles.filter((p) => p.lookup_providers?.some((x) => x.provider === itemId));
  return [];
}

function CatalogOverview({ page, item, ctx }: Props) {
  const { data, go } = ctx;
  if (page === "queues") return <QueueHealth item={item} ctx={ctx} />;
  if (page === "providers") return <ProviderOverview key={item.id} item={item} ctx={ctx} />;
  const profiles = linkedProfilesForCatalog(page, item.id, data.profiles);
  const settings = page === "groups" ? groupSettings(data.settings.settings, item.id) : [];
  const gateways = page === "secrets" ? data.edges.filter((e) => e.connection?.controller.api_key_secret === item.id) : [];
  const links = (Object.keys(catalogPages) as Area[]).flatMap((area) =>
    data[area]
      .filter((r) => specs[area].fields.some((f) => f.ref === page && (!f.when || f.when(r.values)) && [r.values[f.key]].flat().includes(item.id)))
      .map((r) => ({ area, r })),
  );
  const certificates = withUniqueKeys(item.certificates ?? [], (cert) => (cert ? `${cert.subject}\0${cert.not_after}` : "missing"));
  const rootsNote = item.certificates?.length ? "Also includes Mozilla roots." : "Mozilla roots only.";
  const updatedLabel = typeof item.values.updated === "string" ? relativeTime(item.values.updated) : "—";
  return (
    <>
      {page === "upstreams" && <EndpointHealth item={item} ctx={ctx} />}
      {page === "groups" && <ServerList item={item} ctx={ctx} />}
      {page === "lookups" && <LookupOverview key={item.id} item={item} ctx={ctx} />}
      {page === "proxies" && <ProxyHealth item={item} ctx={ctx} />}
      {page === "stores" && (
        <Section title="Certificates" action={!!item.certificates?.length && <small>Expires</small>}>
          {certificates.map(({ key, item: cert }, index) => (
            <div className="certificate-row" key={key}>
              <bdi>{cert ? escapeControl(cert.subject.replace(/^.*(?:^|, )CN=/, "")) : `Certificate ${index + 1}`}</bdi>
              {cert ? timestamp(cert.not_after, new Date(cert.not_after).toLocaleDateString("en-GB", { dateStyle: "medium" })) : <small>Requires Core</small>}
            </div>
          ))}
          {item.values.roots === "Yes" && <p>{rootsNote}</p>}
          {typeof item.values.updated === "string" && item.values.updated && (
            <FactList rows={[{ label: "Updated", value: updatedLabel }]} />
          )}
        </Section>
      )}
      <Section title="Usage">
        {page !== "lookups" && <p>{specs[page].description}</p>}
        {!profiles.length && !links.length && !gateways.length && !settings.length && <p>No linked records.</p>}
        <RelatedList noun="records">
          {settings.map(({ section, name }) => (
            <LinkRow key={section} go={go} page="settings" id={section} label={name} meta="Global settings" />
          ))}
          {gateways.map((e) => (
            <LinkRow key={e.id} go={go} showType page="unifi" id={e.gatewayId} label={<GatewayLabel data={data} edge={e.id} />} />
          ))}
          {profiles.map((p) => (
            <LinkRow
              key={p.id}
              go={go}
              page="profiles"
              id={p.id}
              label={<ProfileLabel id={p.id} data={data} />}
              showType
            />
          ))}
          {links.map(({ area, r }) => (
            <LinkRow
              key={area + r.id}
              page={area}
              id={r.id}
              label={r.name}
              go={go}
              showType
              icon={createElement(icons[area])}
            />
          ))}
        </RelatedList>
      </Section>
      {page === "secrets" && (
        <Section title="Secret version">
          <FactList
            rows={[
              { label: "Revision", value: item.values.revision },
              { label: "Updated", value: updatedLabel },
            ]}
          />
        </Section>
      )}
    </>
  );
}

export function CatalogDetails(props: Props) {
  const { page, item, ctx } = props;
  const { data, go } = ctx;
  const [editing, setEditing] = useState(false);
  if (item.owner) {
    const owner = required(data.groups.find((g) => g.id === item.owner), "upstream group");
    return (
      <>
        <EndpointHealth item={item} ctx={ctx} />
        <Section title="Provided by upstream group">
          <FactList
            rows={["transport", "ip", "port", "host", "path"]
              .filter((key) => item.values[key])
              .map((key) => ({ label: fieldName(page, key), value: item.values[key] }))}
          />
          <p>
            This server comes from a group preset. You can exclude it from the group or add a separate upstream with your own
            settings.
          </p>
          <a className="text-link" {...go.link("groups", owner.id, "", "Settings")}>
            <Settings /> Edit {owner.name} group
          </a>
        </Section>
      </>
    );
  }
  return (
    <Panels
      tab={ctx.tab}
      setTab={ctx.setTab}
      items={[
        { label: "Overview", content: <CatalogOverview {...props} /> },
        ...(page === "providers"
          ? [{ label: "Files" as const, content: <ProviderFiles editing={editing} key={item.id} item={item} ctx={ctx} /> }]
          : []),
        {
          label: "Settings",
          content: (
            <CatalogEditor
              {...props}
              key={page === "providers" ? JSON.stringify([item.values.pattern, item.values.omit]) : item.id}
              onDirty={page === "providers" ? setEditing : undefined}
            />
          ),
        },
      ]}
    />
  );
}
