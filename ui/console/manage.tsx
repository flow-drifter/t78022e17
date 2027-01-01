import { capitalise, RelatedList } from "./table";
import { dnsGroups, groupSettings, validateDnsGroups } from "./dns-groups";
import { timestamp, relativeTime } from "./time";
import { EndpointHealth, Failover, ServerList } from "./upstreams";
import { validateConnection, ProxyHealth, QueueHealth } from "./connections";
import { DemoPluginSettings, savedPluginValue } from "./plugin-details";
import { ProviderFiles, ProviderOverview } from "./providers";
import { parseCoreDuration } from "../src/lib/duration";
import { Schedule, scheduleProblem } from "./schedule";
import { hasTransport, groupServers, presetsFor, presetLabel, supportsPresets } from "./layers";
import { createElement, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { LookupOverview, VerdictRules, validateHeader, validateLookup } from "./lookup";
import { presetOperators } from "../src/test/net-model";
import { Database, Plus, X, Settings, FlaskConical, ListFilter, KeyRound, ListOrdered } from "lucide-react";
import { icons } from "./icons";
import { MAX_TTL_S, scopeRefusal } from "../src/features/lookup-providers/policy";
import { moduleLabel } from "../src/lib/plugins";
import { escapeControl } from "../src/lib/text";
import { required } from "../demo/required";
import { isIpAddress } from "../src/lib/ip";
import { secretNameOf, secretReference } from "../src/lib/secret-refs";
import { useDraftId, Duplicate, DeleteResource, InlineEdit, MembershipChoices, NameCard, listedAt, showRefused } from "./actions";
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
import { SearchChoice, optionalName } from "./primitives";
import { FieldError } from "./setting-focus";
import { catalogPages, fieldName, isPluginLookup, isPluginSource, LIFETIME_HINT, moduleValue, newKind, ruleId, specs, yes, type Area, type Field, type Entry, type Values } from "./catalog";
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
}: Readonly<{
  page: Area;
  values: Values;
  source?: ReactNode;
  edited: boolean;
  select: (id?: string) => void;
  children: ReactNode;
}>) {
  const presets = presetsFor(page, values);
  if (!source && !presets.length) return null;
  return (
    <fieldset aria-label="Inheritance" className="preset-fields">
      {source}
      {presets.length > 0 && (
        <div className="field preset-wide">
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
}: Readonly<{
  field: Field;
  rows: string[];
  saved?: string[];
  change: (rows: string[]) => void;
}>) {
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

/** The group that a DNS lookup preset is meant for. A group chosen by hand is any other one. */
function suggestedGroup(preset?: string | string[]) {
  return preset === "quad9" || preset === "cloudflare-security" ? preset : specs.lookups.defaults.group;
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
  if (page === "lookups" && own.group === suggestedGroup(own.preset)) next.group = suggestedGroup(value) ?? "";
  delete next.configuration;
  delete next.serviceProtocol;
  delete next.addressSlot;
  delete next.exclude;
}

function applySourceUpdate(next: Values, value?: string | string[]) {
  if (value === "GitHub" || value === "GitLab") next.pattern = ["*.txt"];
  for (const field of ["preset", "url", "repo", "server", "project", "branch", "folder"]) Reflect.deleteProperty(next, field);
}

function applyTransportUpdate(next: Values, own: Values, baseline: Values, value?: string | string[]) {
  if (own.preset) return;
  // A reset goes back to the default protocol, and the port goes with it unless it was typed in.
  const before = String(own.transport ?? baseline.transport);
  const after = String(value ?? baseline.transport);
  if (after === before) return;
  if (String(own.port ?? baseline.port) === defaultPortForTransport(before)) next.port = defaultPortForTransport(after);
  if (next.port === baseline.port) delete next.port;
  if (after === "DoH" && !next.path) next.path = "/dns-query";
}

function applyCatalogFieldUpdate(
  page: Area,
  own: Values,
  baseline: Values,
  key: string,
  value?: string | string[],
) {
  // The current choice picked again changes nothing, least of all the fields that depend on it.
  if (JSON.stringify(own[key]) === JSON.stringify(value)) return own;
  const next = { ...own };
  if (value === undefined) Reflect.deleteProperty(next, key);
  else next[key] = value;
  if (key === "trigger" && value === undefined) {
    delete next.cron;
    delete next.queue;
  } else if (key === "kind") {
    delete next.value;
  } else if (key === "module") {
    delete next.pluginConfig;
    if (value !== "dns") delete next.preset;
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

/** The plugin's module that a provider uses, or nothing for a built-in one. */
function pluginModuleOf(page: Area, draft: Values): string {
  if (page === "lookups") return isPluginLookup(draft) ? String(draft.module) : "";
  return isPluginSource(draft.source) ? String(draft.source) : "";
}

function validateHttpJsonLookup(draft: Values) {
  const template = String(draft.url).trim();
  const url = URL.parse(template);
  if (
    url?.protocol !== "https:" ||
    url.username ||
    url.password ||
    !/^https:\/\/[^/?#{}]+[/?][^#]*\{domain\}/.test(template)
  ) {
    throw new FieldError("HTTPS URL", "Enter an HTTPS URL with {domain} in the path or query.");
  }
  const verdictPath = String(draft.path ?? "").trim();
  if (!verdictPath.startsWith("$")) throw new FieldError("Verdict path", "Start the verdict path with $.");
  if (![draft.block, draft.clean].some((v) => String(v ?? "").trim())) throw new FieldError("Block if", "Enter a Block if or Clean if condition.");
}

function validateFieldFormat(field: Field, value: unknown, data: DetailProps["data"]) {
  if (field.key === "operator" && !providerName.test(String(value).trim().toLowerCase())) {
    throw new FieldError(field.label, "Use 1 to 64 letters, digits, dots, underscores or hyphens for DNS provider.");
  }
  if (field.key === "blockTTL" || field.key === "cleanTTL") {
    const seconds = parseCoreDuration(String(value));
    if (seconds === null || seconds > MAX_TTL_S) {
      throw new FieldError(field.label, "Check " + field.label + ". " + LIFETIME_HINT);
    }
  }
  const schedule = field.key === "schedule" || field.key === "cron" ? scheduleProblem(String(value)) : undefined;
  if (schedule) throw new FieldError("Cron expression", schedule);
  if (field.ref && value && ![value].flat().every((k) => data[required(field.ref, "reference")].some((r) => r.id === k))) {
    throw new FieldError(field.label, "Select an existing " + field.label + ".");
  }
}

function validatePatternField(field: Field, value: Values[string] | undefined, values: Values) {
  const rows = Array.isArray(value) ? value.map((v) => v.trim()).filter(Boolean) : [];
  if (!field.optional && !rows.length) throw new FieldError(field.label, "Add at least one file pattern.");
  values[field.key] = [...new Set(rows)];
}

function isMissingRequiredValue(field: Field, value: Values[string] | undefined) {
  if (field.type === "toggle" || field.optional) return false;
  if (Array.isArray(value)) return !value.length;
  return !value?.trim();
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
  if (isMissingRequiredValue(field, value)) throw new FieldError(field.label, "Enter a value for " + field.label + ".");
  validateFieldFormat(field, value, data);
  if (typeof value === "string" && Object.hasOwn(own, field.key)) {
    if ((field.key === "branch" || field.key === "server") && !value.trim()) Reflect.deleteProperty(values, field.key);
    else values[field.key] = value.trim();
  }
}

function validateHttpsUrl(label: string, raw: string, message: string, forbidQueryOrHash = false) {
  const url = URL.parse(raw);
  if (
    url?.protocol !== "https:" ||
    url.username ||
    url.password ||
    (forbidQueryOrHash && (url.search || url.hash))
  ) {
    throw new FieldError(label, message);
  }
}

function validateEmergingThreats(draft: Values) {
  const version = String(draft.suricataVersion ?? "").trim();
  if (!/^\d+(?:\.\d+){1,3}$/.test(version)) {
    throw new FieldError("Suricata version", "Enter a dotted numeric Suricata version (for example, 8.0.7).");
  }
  const base = String(draft.baseUrl ?? "").trim();
  if (base) {
    validateHttpsUrl("Mirror base URL", base, "Enter an HTTPS mirror base URL without credentials, query or fragment.", true);
  }
}

function validateAlphaMountain(draft: Values) {
  const score = Number(draft.minRiskScore);
  if (!Number.isFinite(score) || score < 0 || score > 10) {
    throw new FieldError("Minimum risk score", "Enter a minimum risk score between 0 and 10.");
  }
  const feedUrl = String(draft.feedUrl ?? "").trim();
  if (feedUrl) {
    validateHttpsUrl("CSV URL", feedUrl, "Enter an HTTPS CSV URL without credentials.");
  }
}

function validateGitLab(draft: Values) {
  const server = String(draft.server ?? "").trim();
  if (server) {
    validateHttpsUrl("GitLab server", server, "Enter an HTTPS server URL without credentials, query or fragment.", true);
  }
  if (!/^[^/\s]+(?:\/[^/\s]+)+$/.test(String(draft.project).trim())) {
    throw new FieldError("Project path", "Enter the project with its groups, such as group/project.");
  }
}

function validateProviderSave(values: Values, draft: Values) {
  validateHeader(values);
  if (isPluginSource(draft.source)) return;
  if (draft.source === "HTTP") {
    validateHttpsUrl("Download URL", String(draft.url), "Enter an HTTPS download URL without credentials.");
    return;
  }
  if (draft.source === "Emerging Threats Open") {
    validateEmergingThreats(draft);
    return;
  }
  if (draft.source === "alphaMountain") {
    validateAlphaMountain(draft);
    return;
  }
  if (draft.source === "MISP") {
    validateHttpsUrl(
      "MISP server URL",
      String(draft.mispUrl),
      "Enter an HTTPS MISP server URL without credentials, query or fragment.",
      true,
    );
    return;
  }
  if (draft.source === "GitLab") {
    validateGitLab(draft);
    return;
  }
  if (!/^[^/\s]+\/[^/\s]+$/.test(String(draft.repo))) {
    throw new FieldError("Repository", "Enter a GitHub repository as owner/repository.");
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
    throw new Error("Choose a group reachable from Core with up to eight upstreams.");
  }
  if (dependency?.encrypted) {
    const reason = dnsGroups(routes).unavailable(id, dependency.independent);
    if (reason) throw new Error(reason + ". Choose an encrypted group reachable from Core.");
  }
}

function buildCatalogFields(params: {
  page: Area;
  draft: Values;
  own: Values;
  membersCount: number;
  hasItem: boolean;
}) {
  const { page, draft, own, membersCount, hasItem } = params;
  const definitions = specs[page].fields
    .map((f) => (hasItem && f.type === "secret" ? { ...f, optional: true, empty: "Current version", hint: "Leave blank to keep the current version." } : f));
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
  value,
  edited,
  data,
  change,
}: Readonly<{
  f: Field;
  value: string;
  edited: boolean;
  data: DetailProps["data"];
  change: (v: string) => void;
}>) {
  // Provider names belong to the upstreams using them. Only presets survive their last use.
  const names = new Set(presetOperators);
  for (const { values } of data.upstreams) {
    const provider = String(values.operator ?? "").trim();
    if (provider) names.add(provider);
  }
  return (
    <div key={f.key} className="field">
      <SettingLabel label={f.label} help={f.help} />
      <SearchChoice
        label={f.label}
        noun="DNS providers"
        value={value}
        inherited={f.placeholder}
        edited={edited}
        options={[...names].sort((a, b) => a.localeCompare(b)).map((name) => ({ value: name, label: name }))}
        other={(text) => (providerName.test(text.toLowerCase()) ? text.toLowerCase() : undefined)}
        onChange={change}
      />
    </div>
  );
}

function referenceFieldRows(params: {
  f: Field;
  scopedBundles: DetailProps["data"]["bundles"];
  data: DetailProps["data"];
  coreProxy: boolean;
  lookupGroups?: ReturnType<typeof dnsGroups>;
  current: string;
}) {
  const { f, scopedBundles, data, coreProxy, lookupGroups, current } = params;
  if (f.type === "bundles") return scopedBundles;
  if (f.key === "source" || f.key === "module") {
    const kind = f.key === "source" ? "download" : "lookup";
    // A plugin that waits can't check a new provider's settings.
    const plugins = data.plugins.filter((p) => p.kind === kind && (!p.waiting || p.module === current));
    return [...(f.options ?? []).map((id) => ({ id, name: id })), ...plugins.map((p) => ({ id: p.module, name: moduleLabel(p.module, true, p.name) }))];
  }
  if (!f.ref) return (f.options ?? []).map((id) => ({ id, name: id }));
  return data[f.ref].filter(
    (r) =>
      !r.owner &&
      !(f.ref === "proxies" && coreProxy && r.values.core !== "Yes") &&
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
}: Readonly<{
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
}>) {
  const { data, go } = ctx;
  const ref = f.type === "bundles" ? "bundles" : f.ref;
  const create = buildDependencyCreate(f, page, coreProxy, ctx.createDependency);
  const rows = referenceFieldRows({ f, scopedBundles, data, coreProxy, lookupGroups, current: value });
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

/** Whether a field is a box that may stay empty. One with a default shows that. */
function marksOptional(f: Field, draft: Values, baseline: Values) {
  // A store without Mozilla's roots needs a certificate.
  if (f.key === "certificates" && draft.roots !== "Yes") return false;
  const box = !f.ref && !f.options && !["plugin", "patterns", "bundles", "toggle"].includes(f.type ?? "");
  return box && !!f.optional && !f.empty && !baseline[f.key];
}

function TextFieldControl({
  f,
  fieldId,
  showLabel,
  value,
  edited,
  optional,
  problem = "",
  change,
}: Readonly<{
  f: Field;
  fieldId: string;
  showLabel: boolean;
  value: string;
  edited: boolean;
  optional: boolean;
  problem?: string;
  change: (v: string) => void;
}>) {
  const inputType = f.type === "secret" ? "password" : (f.type ?? "text");
  const autoComplete = f.type === "secret" ? "new-password" : "off";
  const name = optionalName(f.label, optional);
  return (
    <div key={f.key} className={f.key === "configuration" ? "field preset-wide" : "field"}>
      {showLabel && <SettingLabel label={f.label} help={f.help} htmlFor={fieldId + f.key} optional={optional} />}
      {f.type === "textarea" ? (
        <textarea
          id={fieldId + f.key}
          {...editMark(edited)}
          value={value}
          aria-label={name}
          placeholder={f.placeholder}
          spellCheck={false}
          onChange={(e) => change(e.target.value)}
        />
      ) : (
        <SettingInput
          id={fieldId + f.key}
          aria-label={name}
          aria-description={f.hint}
          {...editMark(edited)}
          type={inputType}
          placeholder={f.placeholder}
          autoComplete={autoComplete}
          min={f.min}
          max={f.max}
          ref={(input) => input?.setCustomValidity(problem)}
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
  draft,
  initial,
  update,
  children,
}: Readonly<{
  f: Field;
  draft: Values;
  initial: Values;
  update: (key: string, value?: string | string[]) => void;
  children: ReactNode;
}>) {
  const clearError = useContext(ClearErrorContext);
  const key = "accessSecret";
  const stored = f.key === key;
  const title = f.label;
  return (
    <div className="field">
      <div className="source-heading">
        <SettingLabel label={title} help="Text saves the identifier here. Secret uses the value of a saved credential." />
        <fieldset className="segments" aria-label={title + " source"}>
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
            Text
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
            Secret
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

const NEXTDNS_CONFIGURATION: Field = { key: "configuration", label: "NextDNS configuration ID" };

/** The other fields of the preset follow from the ID, so it is the one to correct. */
function configurationProblem(value: string) {
  return value === "" || /^[a-z0-9]{1,32}$/i.test(value) ? "" : "Use letters and digits only.";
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
}: Readonly<{
  page: Area;
  own: Values;
  item?: Entry;
  problem?: string;
  sourceField?: Field;
  different: (key: string) => boolean;
  update: (key: string, value?: string | string[]) => void;
  renderControl: (f: Field) => ReactNode;
}>) {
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
          {own.preset === "nextdns" && renderControl(NEXTDNS_CONFIGURATION)}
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
}: Readonly<{
  page: Area;
  title: keyof typeof fieldSections;
  group: Field[];
  draft: Values;
  filtered: boolean;
  renderField: (f: Field) => ReactNode;
}>) {
  if (!group.length) return null;
  return (
    <SettingsGroup
      title={title}
      icon={fieldSections[title]}
      open={filtered}
      summary={sectionSummary(page, title, draft)}
    >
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

function validateLookupSave(
  page: Area,
  data: DetailProps["data"],
  values: Values,
  customRules: Entry["rules"],
  presetRules: NonNullable<Entry["rules"]>,
): Entry["rules"] {
  if (page !== "lookups") return customRules;
  const validated = validateLookup(data, values, customRules ?? presetRules);
  return customRules ? validated : customRules;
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
  customRules: Entry["rules"];
  presetRules: NonNullable<Entry["rules"]>;
  data: DetailProps["data"];
  dependency?: Dependency;
  /** The settings that a plugin describes. */
  schema: unknown;
  isNew: boolean;
}) {
  const { page, id, name, problem, draft, own, baseline, definitions, includedCount, customRules, presetRules, data, dependency, schema, isNew } = params;
  if (problem) throw new Error(problem);
  if (page === "upstreams" && !isIpAddress(String(draft.ip))) throw new FieldError("IP address", "Enter an IPv4 or IPv6 address.");
  if (page === "zones" && data.zones.some((z) => z.id !== id && z.values.zone === draft.zone)) {
    throw new FieldError("Domain", "That domain already has a forward zone.");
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
  if (pluginModuleOf(page, draft)) values.pluginConfig = savedPluginValue(schema, draft.pluginConfig, isNew);
  const rules = validateLookupSave(page, data, { ...baseline, ...values }, customRules, presetRules);
  if (dependency?.coreRequired && draft.core !== "Yes") throw new Error("This proxy must be reachable from Core.");
  validateDnsRoutingSave({ page, id, name, draft, data, dependency });
  validateConnection(page, id, values, data);
  delete values.value;
  return { values, rules };
}

function CatalogConfigurationSection({
  page,
  own,
  draft,
  item,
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
  different,
  update,
  renderControl,
  renderField,
}: Readonly<{
  page: Area;
  own: Values;
  draft: Values;
  item?: Entry;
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
  different: (key: string) => boolean;
  update: (key: string, value?: string | string[]) => void;
  renderControl: (f: Field) => ReactNode;
  renderField: (f: Field) => ReactNode;
}>) {
  if (filtered && !configuration.length && !showServers) return null;
  const secretRotated = Boolean(String(draft.value ?? "").trim());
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
      {linked && secretRotated && (
        <Note severity="warning">
          Rotating this API key pauses assignments and network policies on {linked.name}. Confirm
          them in Networks after the next read.
        </Note>
      )}
    </Section>
  );
}

function computeCatalogDirty(params: {
  item?: Entry;
  name: string;
  isDns: boolean;
  customRules: Entry["rules"];
  fields: Field[];
  different: (key: string) => boolean;
}) {
  const { item, name, isDns, customRules, fields, different } = params;
  if (!item) return true;
  if (name !== item.name) return true;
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
}: Readonly<{
  page: Area;
  kind?: string;
  filtered: boolean;
  item?: Entry;
  name: string;
  setName: (v: string) => void;
  fields: Field[];
  renderControl: (f: Field) => ReactNode;
}>) {
  if (!kind) return null;
  if (filtered && (!item || name === item.name)) return null;
  return (
    <NameCard name={name} saved={item?.name} set={setName}>
      {page === "lookups" &&
        (item ? (
          <div className="meta-row">
            <span>Module</span>
            <span>{moduleValue(page, item, "module")}</span>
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
  const { definitions, fields } = buildCatalogFields({ page, draft, own, membersCount: members.length, hasItem: !!item });
  const different = (key: string) => JSON.stringify(initial[key]) !== JSON.stringify(own[key]);
  const dirty = computeCatalogDirty({ item, name, isDns, customRules, fields, different });
  const overrides = fields.filter((f) => sources[f.key] && Object.hasOwn(own, f.key));
  const excludedServers = !!members.length && !!own.exclude?.length;
  const overrideCount = overrides.length + Number(excludedServers) + Number(isDns && !!customRules);
  const shown = fields.filter(
    (f) => !((item || dependency) && page === "secrets" && f.key === "kind") && f.key !== "source" && f.key !== "module" && f.key !== "cron",
  );
  const filteredFields = shown.filter((f) =>
    overrides.includes(f) || (sources[f.key] && (different(f.key) || isMissingRequiredValue(f, draft[f.key]))) || (f.key === "queue" && own.trigger));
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
    linked: page === "secrets" && item ? data.edges.find((e) => e.connection?.controller.api_key_secret === id) : undefined,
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
  const initial = item?.intent ?? item?.values ?? copy?.intent ?? specs[page].defaults;
  const [own, setOwn] = useState<Values>(initial);
  const [initialRules] = useState(() => item?.rules ?? copy?.rules?.map((rule) => ({ ...rule, id: ruleId() })));
  const [customRules, setCustomRules] = useState(initialRules);
  const { baseline, sources, problem, members, rules: presetRules } = demo.layer(page, own, id);
  const draft = { ...baseline, ...own };
  const view = computeCatalogViewState({
    page, id, name, item, copy, dependency, own, initial, draft, sources, members, customRules, initialRules,
    overridesOnly: ctx.overridesOnly, data,
  });
  const {
    isDns, definitions, fields, different, dirty, excludedServers, overrideCount,
    filteredFields, showServers, showRules, layeredPage, showOverrides, filtered, visible,
    configuration, included, linked, unsaved, canDelete,
  } = view;
  const lookupGroups = page === "lookups" ? dnsGroups(data) : undefined;
  const coreProxy = page === "queues" || page === "providers" || page === "lookups";
  const dependencies = item && kind ? demo.dependencies(page, id) : [];
  useEffect(() => onDirty?.(dirty), [dirty, onDirty]);
  const scopedBundles = computeScopedBundles(page, id, data);
  function update(key: string, value?: string | string[]) {
    setOwn(applyCatalogFieldUpdate(page, own, baseline, key, value));
  }
  function save() {
    const { values, rules } = validateCatalogPageSave({
      page, id, name, problem, draft, own, baseline, definitions,
      includedCount: included.length, customRules, presetRules, data, dependency, schema: demo.plugins.schema(pluginModuleOf(page, draft)), isNew: !item,
    });
    const title = name.trim();
    const savedRules = isDns ? rules : undefined;
    const savedId = item ? id : demo.entryId(page, title, values, id);
    demo.saveEntry(
      page,
      { id: savedId, name: title, values, rules: savedRules },
      !item,
      !!String(draft.value ?? "").trim(),
    );
    setOwn(values);
    if (isDns && rules !== customRules) setCustomRules(rules);
    setName(title);
    changed(item ? "Changes saved" : "Created " + title);
    if (dependency) dependency.select(savedId);
    else if (!item) go(page, savedId);
  }
  function control(f: Field, showLabel = !sources[f.key]) {
    const extraServers = f.key === "members" && members.length > 0;
    const field = extraServers ? { ...f, label: "Servers outside the preset", empty: "None" } : f;
    const value = String(draft[field.key] ?? "");
    const change = (v: string | string[]) => update(field.key, v);
    const edited = !!item && different(field.key);
    if (field.key === "operator") {
      return <OperatorFieldControl key={field.key} f={field} value={value} edited={edited} data={data} change={change} />;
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
    if (field.type === "plugin") {
      return (
        <DemoPluginSettings
          key={field.key}
          isNew={!item}
          module={pluginModuleOf(page, draft)}
          waiting={item?.waiting}
          value={value}
          ctx={ctx}
          renderSecret={({ label, value: reference, optional, onChange }) => (
            <Choice
              label={label}
              value={secretNameOf(reference) ?? ""}
              options={[{ value: "", label: optional ? "None" : "Choose a secret" }, ...data.secrets.map((s) => ({ value: s.id, label: s.name }))]}
              create={{ page: "secrets", open: ctx.createDependency }}
              onChange={(id) => onChange(id && secretReference(id))}
            />
          )}
          onChange={change}
        />
      );
    }
    if (field.key === "schedule") {
      return <Schedule key={field.key} label={field.label} value={value} edited={edited} onChange={change} />;
    }
    if (field.key === "trigger") {
      return (
        <Schedule
          key={field.key}
          label={field.label}
          value={String(draft.cron ?? "")}
          trigger={value}
          edited={edited || (!!item && different("cron"))}
          onChange={(cron, trigger) => {
            if (trigger === "Cron") setOwn({ ...own, trigger, cron });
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
    return <TextFieldControl key={field.key} f={field} fieldId={fieldId} showLabel={showLabel} value={value} edited={edited} optional={marksOptional(field, draft, baseline)} change={change}
      problem={f === NEXTDNS_CONFIGURATION ? configurationProblem(value) : undefined} />;
  }
  function renderField(f: Field) {
    if (f.key === "access" || f.key === "accessSecret") {
      return (
        <SourceToggleField key="accessSecret" f={f} draft={draft} initial={initial} update={update}>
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
        optional={marksOptional(f, draft, baseline)}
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
            setOwn(initial);
            setCustomRules(item?.rules);
            setName(item?.name ?? "");
          })
        }
        apply={() => showRefused(ctx, save)}
        submit={item ? "Apply Changes" : "Create " + (kind ?? "record")}
      >
        {showOverrides && <OverrideFilter title={capitalise(kind ?? "") + " settings"} count={overrideCount} pending={!!filteredFields.length || showServers || showRules} ctx={ctx} />}
        <CatalogNameSection page={page} kind={kind} filtered={filtered} item={item} name={name} setName={setName} fields={fields} renderControl={(f) => control(f)} />
        <CatalogConfigurationSection
          page={page}
          own={own}
          draft={draft}
          item={item}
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
              reset={customRules ? () => setCustomRules(undefined) : undefined}
            >
              <VerdictRules key={String(draft.preset)} rules={customRules ?? presetRules} change={setCustomRules} />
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
          reason={dependencies.length ? "In use by " + listedAt(dependencies, "Overview → Usage") + " Remove those references first." : undefined}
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

function CatalogOverview({ page, item, ctx }: Readonly<Props>) {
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
              disabled={r.values.enabled === "No"}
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

export function CatalogDetails(props: Readonly<Props>) {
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
